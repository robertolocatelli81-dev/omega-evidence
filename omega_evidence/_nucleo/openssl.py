# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""A check made by the openssl program: its answer, or NotRun. The rule is README.md, "A check by openssl".

Unified from ap2-evidence-pack `_run_openssl`, `_crashed`, `_anchors_above` (commit ec5e608), omega-evidence
`_tsa_keyid.anchors_above` (dac3d5b) and agent-payment-chain `apc_registry._signing_cas` (498b715); DIFFERENZE.md."""
import os
import re
import subprocess
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from .programs import run_program, which_absolute

CHAIN = ("-auth_level", "1", "-propquery", "")   # for `verify` and `ts -verify`; rule 2
PATHS = 256   # the paths anchors_above tries, at most: cross-signed CAs multiply them
NOT_RUN = ("absent", "not_started", "timeout", "crashed", "unknown_option", "no_answer")
# LibreSSL 4.4.1 writes its usage alone; without its configuration file, as ld.so, it writes a line of its own first
_UNKNOWN = re.compile(rb"(?:(?:WARNING: can't open config file|ERROR: ld\.so): [^\n]*\n)*"
                      rb"(?:(?:[a-z0-9]+: )?(?:(?:Option )?[Uu]nknown option|Unrecognized flag)\b|usage:)")
_VERDICT = re.compile(rb"^Verification: (?:OK|FAILED)\b", re.M)   # of `ts -verify`, 1.1.1, 3.x and LibreSSL
_OK = re.compile(rb": OK\r?$", re.M)                               # of `verify`, after the file's name, the same
_BLOCK = re.compile(rb"^-----BEGIN (?:X509 )?CERTIFICATE-----[ \t\r]*\n.*?^-----END (?:X509 )?CERTIFICATE-----", re.S | re.M)


class NotRun(Exception):
    """openssl made no check: `reason` is one of NOT_RUN. It says nothing of the input."""

    def __init__(self, reason: str, detail: str):
        super().__init__("openssl: %s" % detail)
        self.reason = reason


def crashed(returncode: int, windows: Optional[bool] = None) -> bool:
    """Ended by a crash, not by an answer: a signal on POSIX; on Windows an NTSTATUS error as the exit code."""
    return returncode < 0 or ((os.name == "nt" if windows is None else windows) and returncode >= 0xC0000000)


def run_openssl(args: Sequence[str], *, env: Mapping[str, str],
                timeout: float) -> "subprocess.CompletedProcess[bytes]":
    """`openssl args`: its answer, whatever the exit status, or NotRun. `args` without the program's name."""
    if isinstance(args, str):
        raise TypeError("args is a list of str")   # unpacked below, it would be one argument for each letter
    what = args[0] if args else ""
    if os.name == "nt" and (which_absolute("openssl") or "").lower().endswith((".bat", ".cmd")):
        raise NotRun("not_started", "found as a batch file, which is not run")
    try:
        r = run_program(["openssl", *args], env=env, timeout=timeout)
    except FileNotFoundError:
        raise NotRun("absent", "not found on an absolute folder of PATH") from None
    except subprocess.TimeoutExpired:
        raise NotRun("timeout", "`%s` gave no answer within %g s" % (what, timeout)) from None
    except OSError as e:
        why = os.strerror(e.errno) if e.errno else type(e).__name__
        raise NotRun("not_started", "`%s` did not start: %s" % (what, why)) from None
    if crashed(r.returncode):
        raise NotRun("crashed", "`%s` ended by a crash (%d)" % (what, r.returncode))
    if r.stderr.startswith(b"Error configuring OpenSSL"):   # LibreSSL on a configuration of OpenSSL 3: nothing done, exit 0
        raise NotRun("not_started", "`%s` did not start: its configuration is not read" % what)
    if os.name != "nt" and r.returncode in (126, 127):   # the system's loader: a library missing, or of another version
        raise NotRun("not_started", "`%s` did not start (exit %d)" % (what, r.returncode))
    if r.returncode != 0 and _UNKNOWN.match(r.stderr):
        raise NotRun("unknown_option", "this version does not know an option of `%s`" % what)
    if (list(args[:2]) == ["ts", "-verify"] and not _VERDICT.search(r.stdout + b"\n" + r.stderr)
            or what == "verify" and r.returncode == 0 and not _OK.search(r.stdout)):
        raise NotRun("no_answer", "`%s` ended (exit %d) without a verdict" % (what, r.returncode))
    return r


WEAK_DIGESTS = {"1.2.840.113549.2.2": "MD2", "1.2.840.113549.2.4": "MD4", "1.2.840.113549.2.5": "MD5",
                "1.3.14.3.2.26": "SHA-1"}
# the digests a token's signature may be made over: a closed list, SHA-2 (FIPS 180-4) and SHA-3 (FIPS 202). Anything else
# is a reason, a name of WEAK_DIGESTS or not: openssl also reads a signature identifier there as its digest
# (sha1WithRSAEncryption as SHA-1, md5WithRSAEncryption as MD5; measured with OpenSSL 3.0.22 on 2026-12-17)
SIGNER_DIGESTS = frozenset("2.16.840.1.101.3.4.2.%d" % n for n in range(1, 11))


def _der_items(buf: bytes) -> List[Tuple[int, bytes]]:
    """Every TLV of `buf`: [(tag, value)]. DER only: low tag numbers, definite length in its shortest form, the elements
    fill `buf` exactly; ValueError otherwise."""
    out, i, n = [], 0, len(buf)
    while i < n:
        if i + 2 > n or buf[i] & 0x1F == 0x1F:
            raise ValueError("not DER")
        tag, ln, i = buf[i], buf[i + 1], i + 2
        if ln & 0x80:
            k = ln & 0x7F
            if k == 0 or k > 4 or i + k > n or buf[i] == 0:
                raise ValueError("not DER")
            ln, i = int.from_bytes(buf[i:i + k], "big"), i + k
            if ln < 0x80:
                raise ValueError("not DER")
        if i + ln > n:
            raise ValueError("not DER")
        out.append((tag, buf[i:i + ln]))
        i += ln
    return out


def _oid(v: bytes) -> str:
    if not v or v[-1] & 0x80:
        raise ValueError("not an OID")
    arcs, x = [], 0
    for b in v:
        if x == 0 and b == 0x80:
            raise ValueError("not an OID")
        x = (x << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(x)
            x = 0
    first = min(arcs[0] // 40, 2)
    return ".".join(str(a) for a in [first, arcs[0] - 40 * first] + arcs[1:])


def weak_token_signature(reply: bytes) -> Optional[str]:
    """Rule 5: why the token's own signature is not taken, or None. A SignerInfo whose digestAlgorithm is not one of
    SIGNER_DIGESTS (MD2, MD4, MD5 and SHA-1 are named) is a reason, and so is a token whose SignerInfos are not read as
    DER here. `reply` is a TimeStampResp
    (RFC 3161 §2.4.2); a reply without a token is left to its status (None)."""
    try:
        top = _der_items(bytes(reply))
        if len(top) != 1 or top[0][0] != 0x30:
            return "the reply is not read"
        kids = _der_items(top[0][1])
        if len(kids) != 2:
            return None if len(kids) == 1 else "the reply is not read"
        ci = _der_items(kids[1][1]) if kids[1][0] == 0x30 else []
        sd = _der_items(ci[1][1]) if len(ci) == 2 and ci[1][0] == 0xA0 else []
        sd = _der_items(sd[0][1]) if len(sd) == 1 and sd[0][0] == 0x30 else []
        sis = _der_items(sd[-1][1]) if sd and sd[-1][0] == 0x31 else []
        if not sis:
            return "the token's SignerInfo is not read"
        for tag, val in sis:
            si = _der_items(val) if tag == 0x30 else []
            alg = _der_items(si[2][1]) if len(si) > 2 and si[2][0] == 0x30 else []
            if not alg or alg[0][0] != 0x06:
                return "the token's SignerInfo is not read"
            oid = _oid(alg[0][1])
            if oid not in SIGNER_DIGESTS:
                return ("the token's signature is made over %s (SignerInfo digestAlgorithm)"
                        % WEAK_DIGESTS.get(oid, "the algorithm " + oid))
    except ValueError:
        return "the token's SignerInfo is not read"
    return None


def _certificates(pem: bytes) -> List[bytes]:
    """The certificates of `pem` when openssl reads these blocks and nothing else, else none (rule 4)."""
    found = _BLOCK.findall(pem)
    return found if pem.count(b"-----BEGIN") == len(found) else []


def anchors_above(cert: str, ca_file: str, options: Sequence[str], folder: str,
                  run: Callable[[List[str]], "subprocess.CompletedProcess[bytes]"]) -> Optional[str]:
    """Rule 3: the file, in `folder`, of one path of certificates of `ca_file` from `cert` (a PEM path) to a root, the
    shortest, through the certificates `options` may give (`-untrusted`, with `-attime`); None when there is none to try.
    `run` takes the arguments of openssl, as run_openssl with the caller's environment and time. `folder` is private."""
    try:
        with open(ca_file, "rb") as f:
            certs = _certificates(f.read())
    except OSError:
        return None   # openssl read it already, and said so
    if len(certs) < 2:
        return None

    # above an anchor openssl reads anchors alone, never again the certificates of -untrusted
    above = [o for i, o in enumerate(options) if o != "-untrusted" and (i == 0 or options[i - 1] != "-untrusted")]

    def verify(anchors: str, leaf: str, opts: Sequence[str], *more: str) -> int:
        return run(["verify", *CHAIN, *more, "-CAfile", anchors, "-no-CApath", "-no-CAstore", *opts, leaf]).returncode

    def put(name: str, data: bytes) -> str:
        path = os.path.join(folder, name)
        with open(path, "wb") as f:
            f.write(data + b"\n")
        return path
    if verify(ca_file, cert, options, "-partial_chain") not in (0, 2):
        return None   # exit 1: openssl cannot load the file (a damaged block); 0 and 2 are its answers
    signers: Dict[Optional[bytes], List[bytes]] = {}   # of `cert` (None), and of each anchor reached
    todo: List[List[bytes]] = [[]]   # the paths up from `cert`, the shortest first; `todo` grows while it is read
    for below in todo:
        top = below[-1] if below else None
        if top not in signers:
            leaf = put("nucleo_below.pem", top) if top else cert
            signers[top] = [c for c in dict.fromkeys(certs)
                            if verify(put("nucleo_one.pem", c), leaf, above if top else options, "-partial_chain") == 0]
        # every path, not the first to each anchor: a pathlen or a name constraint below can refuse one and not the other
        for c in signers[top]:
            if c in below or len(todo) > PATHS:
                continue
            todo.append(below + [c])
            anchors = put("nucleo_anchors.pem", b"\n".join(below + [c]))
            if verify(anchors, cert, options) == 0:   # the path ends at a root
                return anchors if len(below) + 1 < len(certs) else None
    return None
