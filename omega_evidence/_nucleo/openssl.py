# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""A check made by the openssl program: its answer, or NotRun. The rule is README.md, "A check by openssl".

Unified from ap2-evidence-pack `_run_openssl`, `_crashed`, `_anchors_above` (commit ec5e608), omega-evidence
`_tsa_keyid.anchors_above` (dac3d5b) and agent-payment-chain `apc_registry._signing_cas` (498b715); DIFFERENZE.md.
The keys of a path (rule 6, 0.8.0): after pq-scitt `_problema_chiave` (df7d15e), read here from the DER; an EdDSA key is
a point of the subgroup of order L (0.9.0), by ed25519_order and ed448_order; an RSA key passes the tests of NIST
SP 800-89 5.3.3 (0.9.0). `token_time` (rule 7, 0.10.0): after pq-scitt `_accuratezza`, `_tempo`, `_tstinfo` and
omega-sigillo-strati `_read`."""
import base64
import binascii
import datetime
import functools
import math
import os
import re
import subprocess
from typing import Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from . import ed448_order, ed25519_order
from .programs import run_program, which_absolute
from .registry import NEVER, key_size_until

CHAIN = ("-auth_level", "2", "-propquery", "")   # for `verify` and `ts -verify`; rules 2 and 6 (level 1 until 0.7.0)
LOOSE = ("-auth_level", "1", "-propquery", "")   # rule 2 alone: only on certificates rule 6 has judged, and its second run
PATHS = 256   # the paths anchors_above tries, at most: cross-signed CAs multiply them
NOT_RUN = ("absent", "not_started", "timeout", "crashed", "unknown_option", "no_answer")
# LibreSSL 4.4.1 writes its usage alone; without its configuration file, as ld.so, it writes a line of its own first
_UNKNOWN = re.compile(rb"(?:(?:WARNING: can't open config file|ERROR: ld\.so): [^\n]*\n)*"
                      rb"(?:(?:[a-z0-9]+: )?(?:(?:Option )?[Uu]nknown option|Unrecognized flag)\b|usage:)")
_VERDICT = re.compile(rb"^Verification: (?:OK|FAILED)\b", re.M)   # of `ts -verify`, 1.1.1, 3.x and LibreSSL
_OK = re.compile(rb": OK\r?$", re.M)                               # of `verify`, after the file's name, the same
_BLOCK = re.compile(rb"^-----BEGIN (?:X509 )?CERTIFICATE-----[ \t\r]*\n.*?^-----END (?:X509 )?CERTIFICATE-----", re.S | re.M)
_END = re.compile(rb"^-----END (?:X509 )?CERTIFICATE-----", re.M)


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
# (sha1WithRSAEncryption as SHA-1, md5WithRSAEncryption as MD5; measured with OpenSSL 3.0.22 on 2026-12-17).
# identifier -> (name, bits): the name and bits of registry.KEY_SIZES, which give the day each is admitted until (0.8.0)
SIGNER_DIGESTS = {"2.16.840.1.101.3.4.2.%d" % n: v for n, v in (
    (1, ("SHA-256", 256)), (2, ("SHA-384", 384)), (3, ("SHA-512", 512)), (4, ("SHA-224", 224)),
    (5, ("SHA-512/224", 224)), (6, ("SHA-512/256", 256)), (7, ("SHA3-224", 224)), (8, ("SHA3-256", 256)),
    (9, ("SHA3-384", 384)), (10, ("SHA3-512", 512)))}


# rule 8 (0.10.0): an element of 2 octets costs the list below some 70; a token of 16 MiB of them took 595 MiB
DER_ITEMS = 65536   # of one level: a token of up to 128 KiB never has more
OID_OCTETS = 128    # one arc of n octets takes a time growing with n^2 (2.8 s at 128 KiB)


class _Bound(ValueError):
    """Over a bound of rule 8: said apart from bytes that are not DER (0.11.0)"""


def _der_items(buf: bytes) -> List[Tuple[int, bytes]]:
    """Every TLV of `buf`: [(tag, value)]. DER only: low tag numbers, definite length in its shortest form, the elements
    fill `buf` exactly, DER_ITEMS at most; ValueError otherwise."""
    out, i, n = [], 0, len(buf)
    while i < n:
        if len(out) == DER_ITEMS:
            raise _Bound("too many elements")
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
    if len(v) > OID_OCTETS:
        raise _Bound("OID too long")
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


def weak_token_signature(reply: bytes, *, at: str) -> Optional[str]:
    """Rule 5: why the token's own signature is not taken, or None. A SignerInfo whose digestAlgorithm is not one of
    SIGNER_DIGESTS (MD2, MD4, MD5 and SHA-1 are named), or is one not admitted on the day `at` ("YYYY-MM-DD", the day of
    the check or of a proof of existence: SHA-224 before 2029-01-01, SHA-512/224 and SHA3-224 on no day), is a reason,
    and so is a token whose SignerInfos are not read as DER here. `reply` is a TimeStampResp
    (RFC 3161 §2.4.2); a reply without a token is left to its status (None)."""
    _day(at)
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
            until = key_size_until(*SIGNER_DIGESTS[oid])
            if until == NEVER:
                return ("the token's signature is made over %s (SignerInfo digestAlgorithm), admitted on no day"
                        % SIGNER_DIGESTS[oid][0])
            if until is not None and at >= until:
                return ("the token's signature is made over %s (SignerInfo digestAlgorithm), admitted before %s"
                        % (SIGNER_DIGESTS[oid][0], until))
    except ValueError:
        return "the token's SignerInfo is not read"
    return None


# rule 7 (0.10.0): the time a token states, RFC 3161 2.4.2 (updated by RFC 5816, which leaves it as it is)
TIME_REASONS = ("no_token", "not_read", "gen_time", "accuracy")
_SIGNED_DATA, _TST_INFO = "1.2.840.113549.1.7.2", "1.2.840.113549.1.9.16.1.4"
# version, policy, messageImprint, serialNumber, genTime; then accuracy, ordering, nonce, tsa, extensions, each OPTIONAL
_TST_FIELDS = re.compile(rb"\x02\x06\x30\x02\x18\x30?\x01?\x02?\xa0?\xa1?")
_GEN_TIME = re.compile(rb"([0-9]{4})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})(?:\.([0-9]*[1-9]))?Z")


class TokenTimeRefused(ValueError):
    """The time of a token is not read: `reason` is one of TIME_REASONS."""

    def __init__(self, reason: str):
        super().__init__("the time of the token is not read: %s" % reason)
        self.reason = reason


class TokenTime(NamedTuple):
    """Whole microseconds since 1970-01-01T00:00:00Z; accuracy, earliest and latest None when the token states none."""
    gen_time: int
    accuracy: Optional[int]
    earliest: Optional[int]
    latest: Optional[int]


def _inside(item: Tuple[int, bytes], tag: int) -> List[Tuple[int, bytes]]:
    if item[0] != tag:
        raise ValueError("another tag")
    return _der_items(item[1])


def _tst_fields(reply: bytes) -> List[Tuple[int, bytes]]:
    """The fields of the TSTInfo of the token in `reply`, a TimeStampResp; TokenTimeRefused otherwise"""
    try:
        top, = _der_items(bytes(memoryview(reply)))
        status, *token = _inside(top, 0x30)
        if _inside(status, 0x30)[0][0] != 0x02:
            raise ValueError("not a PKIStatusInfo")   # its value is openssl's to judge
        if token:
            token, = token
            kind, content = _inside(token, 0x30)
            signed, = _inside(content, 0xA0)
            ctype, wrapped = _inside(_inside(signed, 0x30)[2], 0x30)
            info, = _inside(wrapped, 0xA0)
            info, = _inside(info, 0x04)
            fields = _inside(info, 0x30)
            if ((kind[0], ctype[0]) != (0x06, 0x06) or (_oid(kind[1]), _oid(ctype[1])) != (_SIGNED_DATA, _TST_INFO)
                    or fields[0][1] != b"\x01" or not _TST_FIELDS.fullmatch(bytes(t for t, _ in fields))):
                raise ValueError("not a TSTInfo of version 1")
    except (ValueError, IndexError):
        raise TokenTimeRefused("not_read") from None
    if not token:
        raise TokenTimeRefused("no_token")
    return fields


def token_imprint(reply: bytes) -> Tuple[str, bytes]:
    """0.11.0: the messageImprint of the token in `reply`, a TimeStampResp: (the identifier of its hash algorithm,
    hashedMessage); TokenTimeRefused (`no_token`, `not_read`) otherwise. A claim until openssl has verified the token."""
    fields = _tst_fields(reply)
    try:
        alg, message = _inside(fields[2], 0x30)
        oid, *params = _inside(alg, 0x30)
        if oid[0] != 0x06 or message[0] != 0x04 or params not in ([], [(0x05, b"")]):
            raise ValueError("not a MessageImprint")
        return _oid(oid[1]), message[1]
    except (ValueError, IndexError):
        raise TokenTimeRefused("not_read") from None


def token_time(reply: bytes) -> TokenTime:
    """Rule 7: genTime and accuracy of the token in `reply`, a TimeStampResp, and the interval genTime - accuracy to
    genTime + accuracy; TokenTimeRefused otherwise. A claim of the token until openssl has verified it."""
    fields = _tst_fields(reply)
    try:
        *when, part = _GEN_TIME.fullmatch(fields[4][1]).groups(b"")
        whole = datetime.datetime(*map(int, when)) - datetime.datetime(1970, 1, 1)
    except (AttributeError, ValueError):   # another form; a day or an hour that is not there, a second 60
        raise TokenTimeRefused("gen_time") from None
    gen = whole // datetime.timedelta(microseconds=1) + int(part[:6].ljust(6, b"0"))
    if len(fields) < 6 or fields[5][0] != 0x30:
        return TokenTime(gen, None, None, None)
    accuracy, last = 0, -1
    try:
        for tag, v in _der_items(fields[5][1]):
            place = (0x02, 0x80, 0x81).index(tag)   # seconds, millis [0], micros [1]
            n = int.from_bytes(v, "big")
            if place <= last or not 1 <= len(v) <= 4 or v[0] & 0x80 or len(v) > 1 and n < 1 << 8 * len(v) - 9:
                raise ValueError("not one INTEGER of its place, not negative, in its shortest form")
            if place and not 1 <= n <= 999:
                raise ValueError("out of range")
            accuracy, last = accuracy + n * 1000 ** (2 - place), place
    except ValueError:
        raise TokenTimeRefused("accuracy") from None
    return TokenTime(gen, accuracy, gen - accuracy, gen + accuracy + (len(part) > 6))   # digits dropped: the last is not 0


def _certificates(pem: bytes) -> List[bytes]:
    """The certificates of `pem` when openssl reads these blocks and nothing else, else none (rule 4)."""
    last = -1
    for m in _END.finditer(pem):
        last = m.start()
    if pem.rfind(b"-----BEGIN") > last:
        return []   # 0.9.1: a BEGIN after the last END opens no block; _BLOCK looked for its END once for each (16000: 35 s)
    found = _BLOCK.findall(pem)
    return found if pem.count(b"-----BEGIN") == len(found) else []


def anchors_above(cert: str, ca_file: str, options: Sequence[str], folder: str,
                  run: Callable[[List[str]], "subprocess.CompletedProcess[bytes]"]) -> Optional[str]:
    """Rule 3: the file, in `folder`, of one path of certificates of `ca_file` from `cert` (a PEM path) to a root, the
    shortest, through the certificates `options` may give (`-untrusted`, with `-attime`); None when there is none to try.
    `run` takes the arguments of openssl, as run_openssl with the caller's environment and time. `folder` is private."""
    try:
        with open(ca_file, "rb") as f:   # classe-ok: C182 the caller's own anchors, which openssl has loaded already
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


# rule 6 (0.8.0): the keys a certificate of a path may hold. ECCG Agreed Cryptographic Mechanisms v3.0 (December 2026),
# sections 4 and 5.2; ETSI TS 119 312 V2.1.1 (2026-06), clause 6.2; RFC 8017, RFC 4055, RFC 5480, RFC 5639, RFC 8410,
# RFC 9881, RFC 9909
_RSA = {"1.2.840.113549.1.1.1": ("RSA", ((0x05, b""),)),     # rsaEncryption: parameters NULL
        "1.2.840.113549.1.1.10": ("RSA-PSS", None)}             # id-RSASSA-PSS: none, or RSASSA-PSS-params
_CURVES = {"1.2.840.10045.3.1.7": 32, "1.3.132.0.34": 48, "1.3.132.0.35": 66,       # P-256, P-384, P-521
           "1.3.36.3.3.2.8.1.1.7": 32, "1.3.36.3.3.2.8.1.1.11": 48, "1.3.36.3.3.2.8.1.1.13": 64}   # brainpool r1
_RAW = {"1.3.101.112": 32, "1.3.101.113": 57,                                         # Ed25519, Ed448
        "2.16.840.1.101.3.4.3.17": 1312, "2.16.840.1.101.3.4.3.18": 1952, "2.16.840.1.101.3.4.3.19": 2592,   # ML-DSA
        # pure SLH-DSA, SHA2 and SHAKE, 192s, 192f, 256s, 256f
        **{"2.16.840.1.101.3.4.3.%d" % n: size for n, size in ((22, 48), (23, 48), (24, 64), (25, 64),
                                                                (28, 48), (29, 48), (30, 64), (31, 64))}}
# 0.9.0: an Ed25519 or Ed448 key off the subgroup of order L. OpenSSL 3.0.22 takes a certificate "signed" under the key
# 01||0^31 by 01||0^63, by anyone (measured 2026-12-22): no proof of existence saves it, unlike weak_key
_POINT = {"1.3.101.112": ("Ed25519", ed25519_order.key_problem), "1.3.101.113": ("Ed448", ed448_order.key_problem)}
# 0.9.0: an RSA key anyone may sign under, or that is no RSA key: NIST SP 800-89 (November 2006) 5.3.3, tests 3 to 5,
# and e = 1. OpenSSL 3.0.22 takes a leaf signed under a root whose modulus is a prime (measured 2026-12-22)
RSA_MAX_BITS = 8192   # over it rsa_key: the time of the tests would be the key maker's to set (1.3 to 1.5 s at 8192)
# the RSA keys one call tests: the sum of (bits / 1024, rounded up)^3, 512 for a key of 8192 bits, 64 for one of 4096;
# over it not_read. 200 keys of 8192 bits in the certificates of one token took 288 s (measured 2026-12-22)
RSA_WORK = 8192
# 0.9.1: the point check of an Ed25519 or Ed448 key (pure Python) takes the same work: 1 for Ed25519, 4 for Ed448
# (1.4 and 9.3 ms a key, a unit of RSA_WORK is about 2.8 ms). Before, 1000 copies of one Ed448 certificate in a token of
# 268 KiB took 10.3 s and the work had no bound (measured 2026-12-25)
EDDSA_WORK = {"1.3.101.112": 1, "1.3.101.113": 4}
_ODD_PRIMES = [q for q in range(3, RSA_MAX_BITS // 9 + 1, 2) if all(q % f for f in range(3, math.isqrt(q) + 1, 2))]
_UNDER_752 = math.prod(q for q in _ODD_PRIMES if q < 752)   # SP 800-89 5.3.3 f): the 132 odd primes from 3 to 751
KEY_REASONS = ("weak_key", "not_read", "eddsa_point", "rsa_key")
NOT_READ = ("not_read", "its key is not read")
ADMITTED = ("RSA of 3000 bits or more (1900 to 2999 bits before 2029-01-01), ECDSA on P-256, P-384, P-521 or "
            "brainpoolP256r1/P384r1/P512r1, Ed25519, Ed448, ML-DSA, or SLH-DSA of 192 or 256 bits")
_WEAK = ("weak_key", "its key is not admitted (%s)" % ADMITTED)
# 0.10.0: the reason stays weak_key, the word on which a work runs its second check; the message names the exponent
_WEAK_EXPONENT = ("weak_key", "its key is not admitted (its RSA exponent is not over 2^16 and under 2^256; %s)" % ADMITTED)


def _rsa_problem(n: int, e: int) -> Optional[str]:
    """None when the RSA key (n, e) passes SP 800-89 5.3.3 tests 3 to 5 and e != 1; else why"""
    if n.bit_length() > RSA_MAX_BITS:
        return "modulus_too_large"
    if e % 2 == 0:
        return "exponent_even"
    if e == 1:
        return "exponent_one"
    if n % 2 == 0:
        return "modulus_even"
    return _modulus_problem(n)


@functools.lru_cache(maxsize=1024)   # the same anchors come back on every check; n of RSA_MAX_BITS at most, never e
def _modulus_problem(n: int) -> Optional[str]:
    """SP 800-89 5.3.3 tests 4 and 5 for an odd n"""
    if math.gcd(n, _UNDER_752) != 1:
        return "modulus_small_factor"
    if n == 1:   # not composite; and n - 1 would have no last bit set
        return "modulus_not_composite"
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    x = pow(2, d, n)   # Miller-Rabin, FIPS 186-5 B.3.1, with the base 2: every prime passes it, a composite rarely
    if x == 1 or x == n - 1:
        return "modulus_not_composite"   # not shown composite: a prime, or a composite refused with the primes
    for _ in range(s - 1):
        x = x * x % n
        if x == n - 1:
            return "modulus_not_composite"
    for c in [2] + _ODD_PRIMES:   # n = b^c: b >= 757 > 2^9, so c <= bits / 9
        if c > n.bit_length() // 9:
            break
        b = 1 << -(-n.bit_length() // c)   # over the root; Newton's steps go down to it
        while True:
            y = ((c - 1) * b + n // b ** (c - 1)) // c
            if y >= b:
                break
            b = y
        if b ** c == n:
            return "modulus_power"
    return None


def _rsa_key(family: str, n: int, e: int, at: str) -> Optional[Tuple[str, str]]:
    """Rule 6 for the RSA key (n, e), not negative, on the day `at`: None, or (reason, what)"""
    why = _rsa_problem(n, e)   # first: on every day
    if why:
        return ("rsa_key", "its %s key is refused (%s)" % (family, why))
    if not 2 ** 16 < e < 2 ** 256:   # TS 119 312 6.2.2.1 (e odd: _rsa_problem)
        return _WEAK_EXPONENT
    until = key_size_until(family, n.bit_length())
    return None if until is None or at < until else _WEAK


_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


def _day(at: str) -> None:
    """`at`, a day "YYYY-MM-DD" of the calendar from 1970; else TypeError (not a str: re says so) or ValueError"""
    if not _DAY.fullmatch(at) or at < "1970-01-01":
        raise ValueError("at is a day, YYYY-MM-DD, from 1970")
    datetime.date.fromisoformat(at)   # ValueError for a day the calendar does not have


def _key(der: bytes, at: str, work: Optional[List[int]] = None) -> Optional[Tuple[str, str]]:
    """Rule 6 for one certificate (DER) on the day `at`: None, or (reason, what). `work`: what is left of RSA_WORK, taken
    by RSA keys and (0.9.1) by Ed25519 and Ed448 keys (EDDSA_WORK)."""
    try:
        cert = _der_items(der)
        tbs = _der_items(cert[0][1]) if len(cert) == 1 and cert[0][0] == 0x30 else []
        tbs = _der_items(tbs[0][1]) if len(tbs) == 3 and tbs[0][0] == 0x30 else []
        pos = 6 if tbs and tbs[0][0] == 0xA0 else 5   # [0] version, serial, signature, issuer, validity, subject
        spki = tbs[pos]   # IndexError when it is not there
        spki = _der_items(spki[1]) if spki[0] == 0x30 else []
        if len(spki) != 2 or spki[0][0] != 0x30 or spki[1][0] != 0x03 or spki[1][1][:1] != b"\x00":
            return NOT_READ
        alg, pub = _der_items(spki[0][1]), spki[1][1][1:]
        if not alg or alg[0][0] != 0x06:
            return NOT_READ
        oid, params = _oid(alg[0][1]), tuple(alg[1:])
    except (ValueError, IndexError):
        return NOT_READ
    if oid in _RSA:
        family, need = _RSA[oid]
        try:
            ne = _der_items(pub)
            ne = _der_items(ne[0][1]) if len(ne) == 1 and ne[0][0] == 0x30 else []   # RSAPublicKey, RFC 8017 A.1.1
        except ValueError:
            ne = []
        if [t for t, _ in ne] != [0x02, 0x02] or not ne[0][1] or not ne[1][1]:
            return NOT_READ
        n, e = int.from_bytes(ne[0][1], "big"), int.from_bytes(ne[1][1], "big")   # without a sign, as openssl reads them
        if work is not None and n.bit_length() <= RSA_MAX_BITS:
            work[0] -= (-(-n.bit_length() // 1024)) ** 3
            if work[0] < 0:
                return NOT_READ   # more RSA keys than one call tests
        bad = _rsa_key(family, n, e, at)   # first: whatever the parameters and the sign
        if not bad and ((ne[0][1][0] | ne[1][1][0]) & 0x80   # a negative INTEGER
                        # rsaEncryption: NULL; RSASSA-PSS: none, or RSASSA-PSS-params (RFC 4055 3.1)
                        or (params != need if need else len(params) > 1 or params and params[0][0] != 0x30)):
            return _WEAK
        return bad
    if oid == "1.2.840.10045.2.1":   # id-ecPublicKey, RFC 5480: a named curve only
        try:
            size = _CURVES.get(_oid(params[0][1])) if len(params) == 1 and params[0][0] == 0x06 else None
        except ValueError:
            return NOT_READ
        if size is None:
            return _WEAK   # another curve, explicit parameters (RFC 5480 2.1.1: MUST NOT), none
        return None if (len(pub) == 1 + 2 * size and pub[:1] == b"\x04"
                        or len(pub) == 1 + size and pub[:1] in (b"\x02", b"\x03")) else _WEAK
    if oid in _RAW:
        if params or len(pub) != _RAW[oid]:
            return _WEAK
        if work is not None and oid in EDDSA_WORK:
            work[0] -= EDDSA_WORK[oid]
            if work[0] < 0:
                return NOT_READ   # more keys than one call tests
        why = oid in _POINT and _POINT[oid][1](pub)
        return ("eddsa_point", "its %s key is refused (%s)" % (_POINT[oid][0], why)) if why else None
    return _WEAK


def rsa_key_problem(n: int, e: int, *, at: str) -> Optional[Tuple[str, str]]:
    """Rule 6 (0.10.0) for an RSA key that is not in a certificate (a JWK, a PEM public key): None when the key (n, e) is
    admitted on the day `at`, else (reason, message) as path_key_problem gives for a certificate that holds it. n and e
    are int, bool excluded (TypeError); a negative one is `not_read`. One call takes at most the tests of a modulus of
    RSA_MAX_BITS; a work that judges many keys sets their number."""
    _day(at)
    if type(n) is not int or type(e) is not int:
        raise TypeError("n and e are int")
    return NOT_READ if n < 0 or e < 0 else _rsa_key("RSA", n, e, at)


def path_key_problem(certs: Sequence[bytes], *, at: str) -> Optional[Tuple[str, str]]:
    """Rule 6: None when the key of every certificate of `certs` (DER, the path from the signer to its anchor, anchor
    included) is admitted; else (reason, message) for the first that is not, reason one of KEY_REASONS: `weak_key`, a key
    outside the list, is indeterminate without a proof of existence (ETSI EN 319 102-1 V1.4.1, 5.2.8.4.1); `not_read`
    a certificate whose key is not read; `eddsa_point` (0.9.0), an Ed25519 or Ed448 key that is not a point of the
    subgroup of order L (not decoded, of small or of mixed order): anyone signs under some of them, on every day;
    `rsa_key` (0.9.0), an RSA key that fails NIST SP 800-89 5.3.3 tests 3 to 5 or has e = 1, on every day. `at`,
    "YYYY-MM-DD", is the day the keys are judged on: the day of the check, or the day of a proof of existence (the time
    of the next link of an omega-renewal/1 chain)."""
    _day(at)
    work = [RSA_WORK]
    for i, c in enumerate(certs):
        if not isinstance(c, (bytes, bytearray)):
            raise TypeError("certs is a sequence of DER bytes")
        bad = _key(bytes(c), at, work)
        if bad:
            return bad[0], "certificate %d of the path: %s" % (i, bad[1])
    return None


def admitted_certificates(pem: bytes, *, at: str) -> Tuple[bytes, List[str]]:
    """Rule 6, on the day `at`: the PEM of the certificates of `pem` whose key is admitted, in their order, and the
    reasons of the blocks left out (one reason and nothing kept, when `pem` holds a block that is not a certificate:
    rule 4)."""
    _day(at)
    blocks = _certificates(pem)
    kept, out, work = [], [], [RSA_WORK]
    if not blocks:
        return b"", ["not a file of certificates alone"]
    for b in blocks:
        try:
            der = base64.b64decode(b"".join(b.split(b"\n")[1:-1]).replace(b"\r", b"").replace(b" ", b"").replace(b"\t", b""),
                                   validate=True)
        except (binascii.Error, ValueError):   # a character outside base64: openssl does not read the block either
            der = b""
        bad = _key(der, at, work)
        if bad:
            out.append(bad[0])
        else:
            kept.append(b)
    return b"\n".join(kept) + (b"\n" if kept else b""), out


def _tlv(tag: int, v: bytes) -> bytes:
    n = len(v)
    if n < 0x80:
        return bytes([tag, n]) + v
    k = (n.bit_length() + 7) // 8
    return bytes([tag, 0x80 | k]) + n.to_bytes(k, "big") + v


def token_with_admitted_certificates(reply: bytes, *, at: str) -> Optional[Tuple[bytes, List[str]]]:
    """Rule 6, on the day `at`: the TimeStampResp `reply` with only the certificates of its token whose key is admitted
    (the field `certificates` of SignedData, RFC 5652 5.1, is under no signature), and the reasons of those left out; a reply
    without a token as it is; None when the reply is not read as DER."""
    _day(at)
    try:
        top = _der_items(bytes(reply))
        if len(top) != 1 or top[0][0] != 0x30:
            return None
        kids = _der_items(top[0][1])
        if len(kids) == 1:
            return bytes(reply), []
        ci = _der_items(kids[1][1]) if len(kids) == 2 and kids[1][0] == 0x30 else []
        sd = _der_items(ci[1][1]) if len(ci) == 2 and ci[1][0] == 0xA0 else []
        sd = _der_items(sd[0][1]) if len(sd) == 1 and sd[0][0] == 0x30 else []
        if len(sd) < 4:
            return None
        out: List[str] = []
        work = [RSA_WORK // 8]   # these certificates are under no signature: anyone adds some
        for i, (tag, val) in enumerate(sd):
            if tag != 0xA0:
                continue
            kept = []
            for t, c in _der_items(val):
                bad = _key(_tlv(t, c), at, work) if t == 0x30 else ("not_read", "")   # other CertificateChoices: no key
                if bad:
                    out.append(bad[0])
                else:
                    kept.append(_tlv(t, c))
            sd[i] = (tag, b"".join(kept))
        sd = [(t, v) for t, v in sd if t != 0xA0 or v]
    except ValueError:
        return None

    def cat(els: List[Tuple[int, bytes]]) -> bytes:
        return b"".join(_tlv(t, v) for t, v in els)
    token = _tlv(0x30, cat(ci[:1]) + _tlv(0xA0, _tlv(0x30, cat(sd))))
    return _tlv(0x30, cat(kids[:1]) + token), out


def token_read_whole(reply: bytes, folder: str,
                     run: Callable[[List[str]], "subprocess.CompletedProcess[bytes]"]) -> bool:
    """Rule 6: whether openssl reads the token of `reply` (a TimeStampResp that holds one) with every certificate it came
    with. token_with_admitted_certificates takes some away unread by openssl, malformed ones too: a work that gives openssl
    what it kept takes no token for which this is False. `run` and `folder` as in anchors_above. ValueError when `reply`
    is not DER or holds no token; NotRun `no_answer` when openssl ends without saying that it did not read its input
    (rule 1: a file it cannot open is exit 2 as well). The other choices of RFC 5652 10.2.2 (an attribute certificate,
    another format) are taken with their octets as they are: `ts` reads none of them, `cms` does not look inside."""
    top = _der_items(bytes(reply))
    kids = _der_items(top[0][1]) if len(top) == 1 and top[0][0] == 0x30 else []
    if len(kids) != 2 or kids[1][0] != 0x30:
        raise ValueError("not a TimeStampResp that holds a token")
    path = os.path.join(folder, "nucleo_whole.der")
    with open(path, "wb") as f:
        f.write(_tlv(*kids[1]))
    r = run(["cms", "-cmsout", "-noout", "-inform", "DER", "-in", path])
    if r.returncode != 0 and b"Error reading" not in r.stderr:
        raise NotRun("no_answer", "`cms` ended (exit %d) without a verdict" % r.returncode)
    return r.returncode == 0
