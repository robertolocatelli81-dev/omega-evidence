# Copyright 2026 Roberto Locatelli
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""
omega_evidence.timestamp — RFC 3161 trusted timestamping via openssl.

Graceful degradation: if openssl is absent, verification returns None
("not verified") — never a false positive. A qualified electronic time stamp
enjoys the presumption of the accuracy of its date and time (eIDAS Art. 41(2)); a
token the TSA declares qualified carries a non-critical qcStatements extension with
esi4-qtstStatement-1 (Implementing Regulation (EU) 2025/1929, Annex, EN 319 422
clause 9.1) and its TSA is on the EU Trusted List. This module checks neither and
never calls a token qualified: judging qualification is left to the consumer.

Capturing CRLs (`extract_validation_material(fetch_crl=True)`, `pack.stamp_pack(capture_ltv=True, fetch_crl=True)`) is
the one place where this module asks a URL it did not get from its caller: a CRL distribution point is written by
whoever made the certificate. The rule, closed by construction (20/11/2026; until 0.12.0 the distribution points of
every certificate of a token nobody had verified were asked, see `_crl_fetch`):

  (a) no URL is asked unless the token verifies (`verify`: signature, chain, imprint) against the trust anchor the
      CALLER gives (`ca_file`) for the digest the caller gives; without them, or when it does not verify or the check
      cannot be run, nothing is asked and `crl_fetch.reason` says why;
  (b) only the certificates of the signer's chain name a URL: the signer certificate and, upwards, each certificate
      carried by the token (or given as `untrusted`) that issued one already in the chain, and each of them must itself
      verify under `ca_file`. Any other certificate the token carries is listed (`crl_distribution_points`) and never
      asked;
  (c) each URL is asked under the rule of `_crl_fetch` (public addresses only, judged as addresses; no redirect, no
      proxy; a bound on bytes and time; only a DER CRL is kept); at most `_crl_fetch.CRL_MAX_URLS` URLs and
      `_crl_fetch.CRL_TOTAL_MAX_BYTES` in all;
  (d) what is refused is recorded per URL (`error`), never dropped in silence.
"""

from __future__ import annotations

import base64
import contextlib
import binascii
import calendar
import datetime
import os
import re
import shutil
import subprocess  # nosec B404 - fixed-arg openssl calls, no shell
import time
from typing import Dict, List, Optional, Tuple

from . import _crl_fetch, _tsa_keyid
from ._nucleo import openssl as _nucleo_openssl, rfc3161
from ._nucleo.files import private_tmpdir
from .ledger import read_input


class CheckNotRun(OSError):
    """An RFC 3161 check asked for (`verify` with `ca_file`) that cannot be RUN here: openssl present but not started
    (fork refused, no descriptor left, the binary gone since `which`), openssl giving no answer within the timeout, or
    no temporary file for the bytes openssl reads. Raised, never returned as `verified: False`, which is a verdict on
    the token (0.11.4; measured 13/10/2026 on 0.11.3 under RLIMIT_NPROC 1: a valid token was `verified: False` and the
    evidence record carrying it `valid: false`). openssl ABSENT is still `verified: None`."""


def _not_run(what: str, e: BaseException) -> CheckNotRun:
    why = os.strerror(e.errno) if isinstance(getattr(e, "errno", None), int) else str(e)
    return CheckNotRun(f"{what}: {type(e).__name__}: {why}")


def _openssl_tmpdir() -> str:
    """private_tmpdir for a check with openssl: a folder that cannot be made is CheckNotRun, with the system's reason"""
    try:
        return private_tmpdir("oe-")   # gettempdir() probes each candidate by writing a file there
    except OSError as e:
        raise _not_run("cannot write a temporary file for openssl", OSError("no usable temporary directory") if isinstance(e, FileNotFoundError) else e) from e


@contextlib.contextmanager
def openssl_folder():
    """private_folder for a check with openssl: CheckNotRun when the folder cannot be made"""
    d = _openssl_tmpdir()
    try:
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)


@contextlib.contextmanager
def private_folder():
    """0.18.0: a temporary folder of its owner alone, removed at the end. Before Python 3.13 the one of tempfile takes, on Windows, the
    access list of the folder above"""
    d = private_tmpdir("oe-")   # classe-ok: C167 not for openssl alone: its caller says what an OSError is (chip_registry: update not read)
    try:
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _rooted(path: str) -> bool:
    return os.path.isabs(path) or path[:1] in ("\\", "/")


def _openssl_exe() -> Optional[str]:
    """openssl from PATH, or None. On Windows `shutil.which` looks in the current folder before PATH (documentation of
    shutil.which; NoDefaultCurrentDirectoryInExePath turns it off from Python 3.12), so an openssl.exe left in the folder
    where a check runs would be the one that answers it. A result that is not a full path is set aside, and openssl.exe is
    then looked for only in the folders of PATH that are full paths."""
    exe = shutil.which("openssl")
    if exe is None or os.name != "nt" or _rooted(exe):
        return exe
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if _rooted(d) and os.path.isfile(os.path.join(d, "openssl.exe")):
            return os.path.join(d, "openssl.exe")
    return None


def _run_openssl(cmd, **kw):
    """subprocess.run of openssl for a check: not started, or no answer within the timeout, is CheckNotRun."""
    try:
        r = subprocess.run(cmd, **kw)  # nosec B603 - fixed args, no shell
    except subprocess.TimeoutExpired as e:
        raise _not_run("cannot run openssl here", OSError(f"no answer within {e.timeout:g} s")) from e
    except OSError as e:
        raise _not_run("cannot run openssl here", e) from e
    if r.returncode < 0 or (os.name == "nt" and r.returncode >= 0xC0000000):   # on Windows a crash is an NTSTATUS exit code
        raise _not_run("cannot run openssl here", OSError(f"it ended by a crash ({r.returncode})"))
    why = _no_verdict(cmd[1:], r.returncode, r.stdout, r.stderr)   # 0.16.0
    if why is not None:
        raise _not_run("openssl gave no verdict here", OSError("; ".join(filter(None, (why, openssl_missing(cmd[0]))))))
    return r


def openssl_missing(exe: Optional[str]) -> Optional[str]:
    """0.20.0: what to install when the openssl `exe` (None: there is none) is not one these checks can use; None when it is, or
    does not say its version. The path is not named: a receipt can carry this text"""
    found = "there is no openssl on PATH"
    if exe is not None:
        try:
            out = subprocess.run([exe, "version"], capture_output=True, timeout=5).stdout or b""  # nosec B603 - fixed args, no shell
        except (OSError, subprocess.TimeoutExpired):
            return None
        m = re.match(rb"(OpenSSL|LibreSSL) ([0-9]{1,3})\.[0-9a-z.]{1,20}", out)
        if m is None or m.group(1) == b"OpenSSL" and int(m.group(2)) >= 3:
            return None
        found = "the openssl on PATH is " + m.group().decode("ascii")
    return (found + ": install OpenSSL 3.0 or later and put its folder first on PATH (macOS, whose own openssl is LibreSSL: "
            "`brew install openssl@3`, then the folder bin of `brew --prefix openssl@3`)")


# the first words on stderr of a usage error (a token's own text can only come later), after a warning of LibreSSL or of the loader
_USAGE = re.compile(rb"(?:(?:WARNING: can't open config file|ERROR: ld\.so): [^\n]*\n)*"
                    rb"(?:(?:[a-z0-9]+: )?(?:(?:Option )?[Uu]nknown option|Unrecognized flag)\b|usage:)")


def _no_verdict(args: List[str], rc: int, out, err) -> Optional[str]:
    """0.16.0: why an openssl that ended with an exit code checked nothing, or None when it answered. Exit 0 is no acceptance
    without the words: LibreSSL 4.4.1 with OPENSSL_CONF on the configuration of OpenSSL 3 does nothing and exits 0 for
    every command (the rule "A check by openssl" of omega-nucleo-comune since 0.3.0). Written here, not taken from
    _nucleo/openssl.py: this one also reads `cms -verify`, and `ts` with `-verify` at any place among the options, which the
    core's run_openssl does not (21/12/2026; both read an answer that ends in CR LF)."""
    out, err = ((x.encode("utf-8", "replace") if isinstance(x, str) else x or b"").replace(b"\r\n", b"\n") for x in (out, err))
    if err.startswith(b"Error configuring OpenSSL"):
        return "it did not read its configuration"
    if os.name != "nt" and rc in (126, 127):
        return f"it did not start (exit {rc})"
    if rc != 0 and _USAGE.match(err):
        return f"this openssl does not know an option of `{args[0]}` (OpenSSL 3.0 or later is needed)"
    if args[0] == "ts" and "-verify" in args:
        answered = re.search(rb"^Verification: (?:OK|FAILED)\b", out + b"\n" + err, re.M)
    elif rc == 0 and args[0] == "verify":
        answered = re.search(rb": OK$", out, re.M)
    elif rc == 0 and args[0] == "cms" and "-verify" in args:
        answered = b"erification successful" in err
    elif rc != 0 and args[0] == "cms" and "-cmsout" in args:   # 0.20.0: a file it cannot open is exit 2 as well
        answered = b"Error reading" in err
    else:
        return None
    return None if answered else f"`{args[0]}` ended (exit {rc}) without saying so"


_MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                                       "Dec"), 1)}
_GEN_TIME = re.compile(r"\ATime stamp: ([A-Z][a-z]{2}) {1,2}(\d{1,2}) (\d\d):(\d\d):(\d\d)(?:\.\d+)? (\d{4}) GMT\Z", re.ASCII)


def _lf_lines(text: str) -> List[str]:
    """The lines openssl itself wrote: cut at LF only. str.splitlines() also cuts at U+0085, U+2028 and U+2029, and
    openssl prints a free-text character U+0080..U+00FF as one raw byte: the characters U+00C2 U+0085 came out as the
    bytes C2 85, which read as UTF-8 are U+0085 (measured 6/12/2026 on f5413e8: a genuine token for ANOTHER digest under
    a granted reply with such a free text was `anchored: True`). The free text of a granted reply holds no LF."""
    return text.split("\n")


def _gen_time_from_text(text: str) -> Optional[int]:
    """genTime (whole seconds since the epoch, fraction dropped) from `openssl ts -reply -text`; None when the reply
    holds no single line of that exact form."""
    hits = [m for m in (_GEN_TIME.match(ln) for ln in _lf_lines(text)) if m]
    if len(hits) != 1 or hits[0].group(1) not in _MONTHS:
        return None
    mon, day, hh, mm, ss, year = hits[0].group(1), *(int(x) for x in hits[0].groups()[1:])
    try:
        return calendar.timegm(datetime.datetime(year, _MONTHS[mon], day, hh, mm, ss).timetuple())
    except ValueError:
        return None


def gen_time_of(tsr_b64: str, timeout: int = 15) -> Optional[int]:
    """The genTime a token CLAIMS (whole seconds since the epoch), read with openssl; None without openssl or for bytes
    that are not a granted reply; for a token whose signer is named by subjectKeyIdentifier, which openssl ts does not
    print, read from the TSTInfo itself (0.12.0). A claim, not a verified time: verify() proves it with a trust anchor."""
    exe = _openssl_exe()
    if not exe or not isinstance(tsr_b64, str) or not tsr_b64:
        return None
    d = _openssl_tmpdir()   # CheckNotRun, as verify: a raw OSError was "token not read" in verify and a traceback in a record
    try:
        p = os.path.join(d, "t.tsr")
        raw = base64.b64decode(tsr_b64)
        if not _tsa_keyid.status_granted(raw):   # the free text of a rejection wrote a "Time stamp:" line of its own
            return None
        with open(p, "wb") as f:
            f.write(raw)
        r = _run_openssl([exe, "ts", "-reply", "-in", p, "-text"],   # classe-ok: C18 granted by the DER, just above
                         capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        g = _gen_time_from_text(r.stdout or "") if r.returncode == 0 else None
        if g is None:   # 0.12.0: a signer named by subjectKeyIdentifier, which openssl ts does not print
            facts = _tsa_keyid.read_reply(raw)
            if facts is not None and facts["granted"]:
                g = _gen_time_of_der(facts["tst_info"])
        return g
    except (ValueError, binascii.Error):
        return None
    finally:
        shutil.rmtree(d, ignore_errors=True)


_HEXDUMP_ROW = re.compile(r"    [0-9a-f]{4} - ((?:[0-9a-f]{2}[ -]){0,15}[0-9a-f]{2})(?: |$)")


def _reply_facts(exe: str, tsr_path: str, timeout: int, run=subprocess.run):
    """(granted, imprint_hex) of an RFC 3161 reply: what the reply CLAIMS, not proof that a real TSA issued it (that needs
    `ts -verify` with a trust anchor). The status is read from the DER (`_tsa_keyid.status_granted`); the imprint from
    `openssl ts -reply -text` only on a granted reply, whose free text then holds no line feed, and the text is cut at
    line feeds only (`_lf_lines`), so the first line "Message data:" is openssl's own (review of 4/12/2026: a rejection's
    free text wrote both)."""
    with open(tsr_path, "rb") as fh:
        raw = fh.read(TSA_REPLY_MAX_BYTES + 1)
    if len(raw) > TSA_REPLY_MAX_BYTES or not _tsa_keyid.status_granted(raw):
        return False, ""
    # UTF-8 with replacement, never the system's encoding: openssl prints a free-text character U+0080..U+00FF as ONE raw
    # byte, so under UTF-8 "é" raised UnicodeDecodeError on a genuine token, and under ISO-8859-1 the byte 0x85 became
    # U+0085, a line break for splitlines(): the free text of a granted reply wrote its own "Message data:" again.
    # The decoding alone did not close it (6/12/2026, see _lf_lines): the lines are cut at LF only
    r = run(  # nosec B603 - decode only, fixed args, no shell
        [exe, "ts", "-reply", "-in", tsr_path, "-text"],   # classe-ok: C18 granted by the DER, just above
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    text = (r.stdout or "") if r.returncode == 0 else ""   # granted is the DER's word; openssl failing leaves no imprint
    # «    0000 - e0 96 e8 6e 45 da e3 f2-0c 6c 1f e0 da 9e ee c7   ...nE....l......»: only these rows, consecutive, right
    # after the one line "Message data:"; the first other line ends the block
    lines, hexbytes = _lf_lines(text), []
    start = lines.index("Message data:") + 1 if "Message data:" in lines else len(lines)
    for ln in lines[start:]:
        m = _HEXDUMP_ROW.match(ln)
        if not m:
            break
        hexbytes.append(m.group(1).replace("-", "").replace(" ", ""))
    return True, "".join(hexbytes)


TSA_REPLY_MAX_BYTES = 1024 * 1024   # an RFC 3161 reply with its certificates is a few kB


def stamp(digest_hex: str, tsa_url: str, timeout: int = 20, hash_name: str = "sha256") -> Dict:
    """Request an RFC 3161 token for digest_hex, a digest of `hash_name` (hashlib's name; 0.19.0), from a TSA. Returns
    {anchored, tsa, tsr_b64} or {anchored: False, note}. `tsa` is the URL without its query and fragment; a URL with
    userinfo (`user:password@`) is refused before openssl runs, and neither it nor the text of a network error is
    repeated in `note` (0.14.1)."""
    try:   # before openssl and the network; the URL is not repeated, a refused one nor an accepted one (0.14.1)
        tsa = _crl_fetch.url_for_record(tsa_url)
    except _crl_fetch.Refused as e:
        return {"anchored": False, "note": f"TSA URL refused: {e}"}
    exe = _openssl_exe()
    if not exe:
        return {"anchored": False, "note": "openssl absent (RFC 3161 optional)"}
    d = _openssl_tmpdir()
    try:
        tsq = os.path.join(d, "q.tsq")
        r = subprocess.run(  # nosec B603
            [exe, "ts", "-query", "-digest", digest_hex, "-" + hash_name.replace("_", "-"), "-cert", "-out", tsq],
            capture_output=True, timeout=timeout)
        if r.returncode != 0 or not os.path.exists(tsq):
            return {"anchored": False, "note": "openssl ts-query failed"}
        with open(tsq, "rb") as fq:
            req = fq.read()
        resp = _crl_fetch.ask(tsa_url, data=req, headers={"Content-Type": "application/timestamp-query"},
                              timeout=timeout, max_bytes=TSA_REPLY_MAX_BYTES)   # no redirect, bounded (_crl_fetch.ask)
        tsr = os.path.join(d, "t.tsr")
        with open(tsr, "wb") as f:
            f.write(resp)
        # anchored only on a reply carrying a token whose imprint is THIS digest (2026-10-03: any HTTP body — an error
        # page, a rejection, a token for another digest — was recorded as anchored: True). A token is present only on a
        # granted status: openssl refuses to parse a non-granted reply that carries one ("token present").
        _, imprint_hex = _reply_facts(exe, tsr, timeout)
        if imprint_hex != digest_hex.lower():
            return {"anchored": False, "tsa": tsa, "note": "TSA reply carries no token for this digest"}
        return {"anchored": True, "tsa": tsa, "tsr_b64": base64.b64encode(resp).decode()}
    except Exception as e:  # noqa: BLE001
        return {"anchored": False, "note": _crl_fetch.reason(e)}
    finally:
        shutil.rmtree(d, ignore_errors=True)


_UNVERIFIED_NOTE = ("read from a token that was not verified against a trust anchor: these are the certificates the "
                    "reply carries, not proof of who issued it")


def extract_validation_material(tsr_b64: str, fetch_crl: bool = False, timeout: int = 20,
                                ca_file: Optional[str] = None, expected_digest_hex: Optional[str] = None,
                                untrusted: Optional[str] = None) -> Dict:
    """Capture the material needed to validate the TSA signature in the FUTURE
    (LTV / RFC 4998 spirit): the TSA certificate chain embedded in the token, and
    — optionally, best-effort — the CRLs its CDP points to at stamping time, so the
    non-revocation state at T is preserved. openssl absent → {available: False}.

    Honest: this captures the chain the TSA embedded and (if fetch_crl) the CRL
    bytes at capture time; it does NOT itself judge revocation nor build a legally
    complete LTV bundle — it preserves the inputs a validator would need later.

    `ca_file` (PEM trust anchor of the TSA) and `expected_digest_hex` (the digest the token must be over), with
    `untrusted` as in `verify`: when both are given the token is verified and the result says so (`token_verified`:
    True or False; None when they are not given, openssl cannot run the check or cannot say). `fetch_crl=True` asks a
    URL only under the rule in the module docstring: a verified token, the signer's chain, the closed URL rule of
    `_crl_fetch`. Otherwise `crls_b64` is empty and `crl_fetch` is `{"fetched": False, "reason": ...}`; when URLs are
    asked it is `{"fetched": True, "chain_certificates": n}` and each entry of `crls_b64` is `{url, crl_b64, bytes}`
    or `{url, error}`. Until 0.12.0 `fetch_crl=True` asked the distribution points of every certificate of the token,
    verified or not, with no bound (measured 20/11/2026: a GET to a loopback address, its answer in the sidecar)."""
    exe = _openssl_exe()
    if not exe:
        return {"available": False, "note": "openssl absent"}
    d = _openssl_tmpdir()
    try:
        tsr = os.path.join(d, "t.tsr")
        with open(tsr, "wb") as fw:
            fw.write(base64.b64decode(tsr_b64))
        tok = os.path.join(d, "tok.der")
        r = subprocess.run(  # nosec B603 - extract token (NOT -token_in: input is a response)
            [exe, "ts", "-reply", "-in", tsr, "-token_out", "-out", tok],
            capture_output=True, timeout=timeout)
        if r.returncode != 0 or not os.path.exists(tok):
            return {"available": False, "note": "could not extract token from TSR"}
        pem = subprocess.run(  # nosec B603
            [exe, "pkcs7", "-inform", "DER", "-in", tok, "-print_certs"],
            capture_output=True, text=True, timeout=timeout).stdout
        certs = _split_pem_certs(pem)
        certs_der_b64, subjects, cdps = [], [], []
        for c in certs:
            der = _pem_cert_to_der_b64(exe, c, d)
            if der:
                certs_der_b64.append(der)
            subjects.append(_cert_field(exe, c, d, "-subject"))
            cdps.extend(_cert_crl_dps(exe, c, d))
        material = {"available": True, "certs_der_b64": certs_der_b64,
                    "cert_count": len(certs_der_b64), "subjects": subjects,
                    "crl_distribution_points": sorted(set(cdps))}
        verified, why = None, "no trust anchor (ca_file) and digest (expected_digest_hex) given"
        if ca_file and isinstance(expected_digest_hex, str) and expected_digest_hex:
            try:
                v = verify(tsr_b64, expected_digest_hex, timeout=timeout, ca_file=ca_file, untrusted=untrusted)
                verified = v.get("verified")
                why = "" if verified is True else str(v.get("reason") or v.get("note") or "not verified")[:160]
            except (CheckNotRun, ValueError) as e:
                why = f"the check could not be run: {str(e)[:500]}"
        material["token_verified"] = verified if isinstance(verified, bool) else None
        if verified is not True:
            material["note"] = _UNVERIFIED_NOTE
        if fetch_crl:
            material["crls_b64"], material["crl_fetch"] = [], {"fetched": False}
            if verified is not True:
                material["crl_fetch"]["reason"] = ("the token is not verified against the caller's trust anchor (" + why
                                                   + "): no URL named by its certificates is asked")
            else:
                try:
                    chain, why = _signer_chain(exe, tok, certs, ca_file, untrusted, d, timeout)
                except CheckNotRun as e:
                    chain, why = None, f"the check could not be run: {str(e)[:500]}"
                if chain is None:
                    material["crl_fetch"]["reason"] = why + ": no URL is asked"
                else:
                    urls = sorted({u for c in chain for u in _cert_crl_dps(exe, _pem_text(c), d)})
                    material["crl_fetch"] = {"fetched": True, "chain_certificates": len(chain)}
                    material["crls_b64"] = _fetch_crls(urls, timeout)
        return material
    except Exception as e:  # noqa: BLE001
        return {"available": False, "note": f"{type(e).__name__}: {str(e)[:80]}"}
    finally:
        shutil.rmtree(d, ignore_errors=True)


_CHAIN_POOL_MAX = 16   # certificates looked at to build the signer's chain (the token's and the caller's untrusted)


def _pem_text(der: bytes) -> str:
    return _tsa_keyid._pem(der).decode("ascii")


def _signer_chain(exe: str, tok: str, certs_pem: List[str], ca_file: str, untrusted: Optional[str], d: str,
                  timeout: int) -> Tuple[Optional[List[bytes]], str]:
    """Rule (b) of the module docstring, for a token `verify` has accepted under `ca_file`: ([signer, issuers...], "")
    as DER, or (None, why). The signer is the certificate whose key `openssl cms -verify` checks the signature with;
    a certificate of the pool joins the chain when it issued one already in it (same Name as that one's issuer, and
    `openssl verify -partial_chain -trusted <it>` accepts that one) AND itself verifies under `ca_file` — a copy of an
    issuer with the same name and key and another distribution point has no valid signature and stays out."""
    def write(path: str, data: bytes) -> None:
        with open(path, "wb") as f:
            f.write(data)
    extra_pem = b""
    if untrusted is not None:
        extra_pem = read_input(untrusted)
    day = _tsa_keyid.day_of(None)   # as `verify`: only certificates whose key is admitted (0.18.0)
    ders = [_tsa_keyid._first_pem_der(b.encode("ascii", "replace")) for b in certs_pem + _split_pem_certs(extra_pem.decode("ascii", "replace"))]
    # one call for all of them: the core's bound on the work (RSA_WORK) is one, and what is over it is left out
    kept, _ = _nucleo_openssl.admitted_certificates(b"".join(_tsa_keyid._pem(c) for c in dict.fromkeys(ders) if c), at=day)
    pool = [c for c in (_tsa_keyid._first_pem_der(b.encode("ascii")) for b in _split_pem_certs(kept.decode("ascii"))) if c]

    ca_file = _tsa_keyid.nearby(exe, ca_file, pool, b"", os.path.join(d, "chain_near.pem"), timeout, _run_openssl, write)
    admitted_ca, _ = _tsa_keyid.admitted(exe, ca_file, day, os.path.join(d, "chain_ca.pem"), timeout, _run_openssl, write)
    if admitted_ca is None:
        return None, "no certificate of ca_file has a key admitted on " + day
    ca_file = admitted_ca
    if len(pool) > _CHAIN_POOL_MAX:
        return None, f"more than {_CHAIN_POOL_MAX} certificates to build the signer's chain from"
    sp, pp = os.path.join(d, "chain_signer.pem"), os.path.join(d, "chain_pool.pem")
    write(pp, b"".join(_tsa_keyid._pem(c) for c in pool))
    r = _run_openssl([exe, "cms", "-verify", "-noverify", "-binary", "-inform", "DER", "-in", tok, "-signer", sp,
                      "-out", os.devnull, "-certfile", pp], capture_output=True, timeout=timeout)
    signer = None
    if r.returncode == 0 and os.path.exists(sp):
        with open(sp, "rb") as f:
            signer = _tsa_keyid._first_pem_der(f.read())
    if signer is None or signer not in pool:
        return None, "the signer certificate of the token was not found among its certificates"

    def anchored(der: bytes, purpose: List[str]) -> bool:
        cp = os.path.join(d, "chain_c.pem")
        write(cp, _tsa_keyid._pem(der))

        def attempt(path: List[bytes], run) -> bool:
            def check(anchors: str) -> bool:
                return run([exe, "verify"] + _tsa_keyid.LOOSE + ["-CAfile", anchors, "-no-CApath", "-no-CAstore", "-untrusted",
                            pp] + purpose + [cp], capture_output=True, timeout=timeout).returncode == 0
            write(pp, b"".join(_tsa_keyid._pem(c) for c in [der] + path))
            if check(ca_file):
                return True
            some = _tsa_keyid.anchors_above(exe, cp, ca_file, ["-untrusted", pp], d, timeout, run, write)
            return some is not None and check(some)
        return attempt(pool, _run_openssl) or _tsa_keyid.another_path(exe, der, pool, [], d, timeout, _run_openssl, write, attempt)
    if not anchored(signer, ["-purpose", "timestampsign"]):
        return None, "the signer certificate does not verify under ca_file"
    chain, todo = [signer], [signer]
    while todo:
        cur = todo.pop()
        for cand in pool:
            if cand not in chain and _tsa_keyid.certified(exe, cand, cur, [], d, timeout, _run_openssl, write) and anchored(cand, []):
                chain.append(cand)
                todo.append(cand)
    return chain, ""


def _ts_signer(exe: str, tsr: str, untrusted_pem: bytes, d: str, timeout: int, write) -> Optional[Tuple[str, str]]:
    """(the file of the signer certificate of a reply, the file of its certificates and the untrusted ones)"""
    tok, sp, pp, up = (os.path.join(d, n) for n in ("a_tok.der", "a_signer.pem", "a_given.pem", "a_below.pem"))
    kw = {"capture_output": True, "timeout": timeout}
    if _run_openssl([exe, "ts", "-reply", "-in", tsr, "-token_out", "-out", tok], **kw).returncode != 0:
        return None
    write(up, (_run_openssl([exe, "pkcs7", "-inform", "DER", "-in", tok, "-print_certs"], **kw).stdout or b"") + untrusted_pem)
    write(pp, untrusted_pem)
    if _run_openssl([exe, "cms", "-verify", "-noverify", "-binary", "-inform", "DER", "-in", tok, "-signer", sp, "-out",
                     os.devnull] + (["-certfile", pp] if untrusted_pem else []), **kw).returncode != 0 or not os.path.exists(sp):
        return None
    return sp, up


def _split_pem_certs(pem_text: str):
    out, cur = [], []
    for ln in pem_text.splitlines():
        if "BEGIN CERTIFICATE" in ln:
            cur = [ln]
        elif "END CERTIFICATE" in ln:
            cur.append(ln)
            out.append("\n".join(cur) + "\n")
            cur = []
        elif cur:
            cur.append(ln)
    return out


def _pem_cert_to_der_b64(exe: str, pem: str, d: str) -> Optional[str]:
    f = os.path.join(d, "c.pem")
    with open(f, "w", encoding="utf-8", newline="\n") as fw:
        fw.write(pem)
    r = subprocess.run(  # nosec B603
        [exe, "x509", "-in", f, "-outform", "DER"], capture_output=True, timeout=15)
    return base64.b64encode(r.stdout).decode() if r.returncode == 0 and r.stdout else None


def _cert_field(exe: str, pem: str, d: str, flag: str) -> str:
    f = os.path.join(d, "c.pem")
    with open(f, "w", encoding="utf-8", newline="\n") as fw:
        fw.write(pem)
    r = subprocess.run(  # nosec B603
        [exe, "x509", "-in", f, "-noout", flag], capture_output=True, text=True, timeout=15)
    return (r.stdout or "").strip()


def _cert_crl_dps(exe: str, pem: str, d: str):
    """URIs listed under 'CRL Distribution Points' only (not the AIA/OCSP URIs)."""
    f = os.path.join(d, "c.pem")
    with open(f, "w", encoding="utf-8", newline="\n") as fw:
        fw.write(pem)
    txt = subprocess.run(  # nosec B603
        [exe, "x509", "-in", f, "-noout", "-text"], capture_output=True, text=True, timeout=15).stdout or ""
    dps, grab = [], False
    for ln in txt.splitlines():
        stripped = ln.strip()
        if "X509v3 CRL Distribution Points" in ln:
            grab = True
            continue
        if grab:
            # a new extension header (a line like 'X509v3 ...:' or 'Authority ...')
            # at the same indent ends the CRL DP section
            if stripped.startswith("X509v3 ") or stripped.startswith("Authority Information Access"):
                grab = False
                continue
            if stripped.startswith("URI:"):
                dps.append(stripped[4:])
    return dps


def _fetch_crls(urls, timeout: int):
    """Rule (c) of the module docstring: each URL asked through `_crl_fetch.fetch`, its refusals recorded."""
    out, total = [], 0
    for n, u in enumerate(urls):
        if n >= _crl_fetch.CRL_MAX_URLS:
            out.append({"url": u, "error": f"not asked: more than {_crl_fetch.CRL_MAX_URLS} distribution points"})
            continue
        left = _crl_fetch.CRL_TOTAL_MAX_BYTES - total
        if left <= 0:
            out.append({"url": u, "error": f"not asked: {_crl_fetch.CRL_TOTAL_MAX_BYTES} bytes of CRLs already captured"})
            continue
        try:
            data = _crl_fetch.fetch(u, timeout, min(_crl_fetch.CRL_MAX_BYTES, left))
        except _crl_fetch.Refused as e:
            out.append({"url": u, "error": f"refused: {str(e)[:120]}"})
            continue
        except Exception as e:  # noqa: BLE001 - best-effort per CDP
            out.append({"url": u, "error": f"{type(e).__name__}: {str(e)[:60]}"})
            continue
        total += len(data)
        out.append({"url": u, "crl_b64": base64.b64encode(data).decode(), "bytes": len(data)})
    return out


_NO_SIGNER = ("the token carries no TSA signer certificate and no certificate given as untrusted is it: pass the TSA's "
              "certificates with untrusted= (as openssl ts -verify -untrusted)")
_POLICIES = {"now": "now", "at_time": "the caller's at_time",
             "gen_time": "the token's own genTime (Sigstore Client Spec 4.2.1: the TSA chain is verified with the signed "
                         "timestamp as the current time; revocation is not checked, so a TSA key compromised later "
                         "could date a token inside its certificate's validity)"}


def _iso(t: int) -> str:
    # by arithmetic: fromtimestamp is gmtime, which on Windows stops at the year 3000 (OSError)
    return (datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=t)).isoformat(timespec="seconds") + "Z"


def _gen_time_of_der(tst) -> Optional[int]:
    """genTime of a TSTInfo read by _tsa_keyid (a GeneralizedTime YYYYMMDDHHMMSS[.f]Z, RFC 3161 section 2.4.2)"""
    try:
        m = re.fullmatch(rb"(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.\d*[1-9])?Z", tst[4][1])
        if not m:
            return None
        return calendar.timegm(datetime.datetime(*(int(x) for x in m.groups())).timetuple())
    except (IndexError, TypeError, ValueError):
        return None


def _as_the_core(out: Dict, raw: bytes, received: bytes, ca_file: str, untrusted_pem: bytes, at: Optional[int], exe: str, d: str,
                 timeout: int, write) -> Dict:
    """0.19.0: rules 9 and 10 of the common core, on a granted reply over the expected digest. A token taken so far is refused
    for what a good signature and a good path do not say (`rfc3161.token_problem`, asked with the paths found here); one
    refused so far is taken when `rfc3161.token_check` verifies it: `openssl ts -verify` does not read every valid token.
    0.20.0: `raw` holds only the certificates whose key is admitted, `received` is the reply as the caller gave it, and nothing is
    taken unless openssl reads its token whole: a certificate left out was otherwise read by nobody, malformed or not"""
    if not (out["granted"] and out["imprint_ok"]):
        return _read_whole(out, received, exe, d, timeout, write)
    pem = read_input(ca_file)
    settings = b"-----BEGIN TRUSTED" in pem   # openssl's own trust settings, which the core does not read
    try:
        token = rfc3161.token_of(raw)
        if out["crypto_verified"]:
            anchors = _tsa_keyid._loaded(exe, ca_file, timeout, _run_openssl) if settings else _tsa_keyid.pem_ders(pem)
            others = _tsa_keyid.reply_certificates(raw) + _tsa_keyid.pem_ders(untrusted_pem)
            some = os.path.join(d, "core_tops.pem")

            def problem(signer: bytes) -> Optional[str]:
                def stands(tops, below) -> bool:
                    write(some, b"".join(map(_tsa_keyid._pem, tops)))
                    return _tsa_keyid.path_problem(exe, signer, below, some, d, timeout, _run_openssl, write, at) is None
                return rfc3161.token_problem(token, signer, anchors, others, stands)
            # the signer is the certificate the token names first, as openssl or _tsa_keyid has checked
            found = [problem(c) for c in dict.fromkeys([*others, *anchors])]
            why = None if None in found else found[0] if found else "not_read"
            if why:
                out.update(verified=False, crypto_verified=False, reason=_CORE_WHY[why])
        elif not settings:
            oid, imprint = _nucleo_openssl.token_imprint(raw)
            got, why = rfc3161.token_check(pem, env=dict(os.environ), timeout=timeout, untrusted=untrusted_pem)(
                token, rfc3161.HASHES.get(oid, ""), imprint, int(time.time()) if at is None else at)
            if why == "not_run":
                raise CheckNotRun("openssl did not run, or gave no answer within the timeout, for the check of the common core")
            if got == rfc3161.VERIFIED:
                out.update(verified=True, crypto_verified=True)
                out.pop("reason", None)
                out.pop("note", None)
    except (ValueError, IndexError):
        if out["crypto_verified"]:
            out.update(verified=False, crypto_verified=False, reason=_CORE_WHY["not_read"])
    return _read_whole(out, received, exe, d, timeout, write)


def _read_whole(out: Dict, received: bytes, exe: str, d: str, timeout: int, write) -> Dict:
    """0.20.0: the signature and the path of a token are not taken (`crypto_verified`) unless openssl reads the token as received,
    whole; also when the imprint is not the one asked. A reply that is not granted holds no token to read (RFC 3161 2.4.2)"""
    if out["crypto_verified"] and out["granted"]:
        whole = os.path.join(d, "whole.der")
        write(whole, rfc3161.token_of(received))
        # cms, not ts: ts does not read the other choices that RFC 5652 10.2.2 allows there
        if _run_openssl([exe, "cms", "-cmsout", "-noout", "-inform", "DER", "-in", whole], capture_output=True,
                        timeout=timeout).returncode != 0:
            out.update(verified=False, crypto_verified=False, reason=_CORE_WHY["certificates"])
    return out


_CORE_WHY = {"certificates": "a certificate the token carries is malformed; the check does not need it and the signature of the TSA "
                             "does not cover it",
             "not_read": "a member of the token is not in the form of RFC 3161",
             "gen_time": "genTime is not in the form of RFC 3161 section 2.4.2 (YYYYMMDDhhmmss[.s...]Z)",
             "critical_extension": "the token has a critical extension",
             "named_certificate": "the certificates the token names are not its signer and the path up from it"}


def verify(tsr_b64: str, expected_digest_hex: str, timeout: int = 15,
           ca_file: Optional[str] = None, at_time: Optional[int] = None, untrusted: Optional[str] = None,
           at_gen_time: bool = False) -> Dict:
    """CRYPTOGRAPHICALLY verify an RFC 3161 token against a TRUST ANCHOR.

    `ca_file` = PEM of the TSA's trusted root/chain. A token whose SignerInfo names its signer by subjectKeyIdentifier
    (RFC 5652 §5.3), which `openssl ts` cannot read, is checked step by step by `_tsa_keyid` (0.12.0; until 0.11.4 such a
    valid token was `verified: False`); its result carries `signer_named_by: "subjectKeyIdentifier"`. WITHOUT it, the token's signature
    and TSA certificate chain CANNOT be validated — decoding a token only reads its
    claimed contents, it does NOT prove a real TSA issued it — so we return
    {verified: None} ("recorded, not verified"), NEVER a green. With `ca_file` we run
    `openssl ts -verify -CAfile <ca> -digest <hex> -in <tsr>` and require 'Verification: OK'.
    openssl absent → {verified: None}. openssl present but not started here, no answer within `timeout`, or no
    temporary file → CheckNotRun is raised (0.11.4): neither verified nor a failed check.

    `untrusted` (0.12.0) = PEM file of certificates that are NOT trust anchors but may build the chain or be the signer
    (`openssl ts -verify -untrusted`): a token that does not carry its TSA certificate — the RFC 3161 tokens of sigstore
    bundles, GitHub's and Sigstore's TSA, measured 18/11/2026 — cannot be verified without it. Such a token checked
    without the certificate is `verified: False` with that `reason`, never a bare False.

    `at_time` (whole seconds since the epoch) checks the TSA certificate chain at that instant (`openssl ts -verify
    -attime`) instead of now: RFC 4998 section 5.3 step 2, "Each Archive Timestamp MUST be valid relative to the time
    of the following Archive Timestamp"; only the last one is checked at the time of verification. Anything but a
    int from 0 to 253402300799 (9999-12-31T23:59:59Z) is refused with ValueError. `at_gen_time=True` (0.12.0) checks it
    at the genTime the token itself claims (Sigstore Client Spec 4.2.1, for its TSA timestamps); a token whose genTime
    cannot be read is `verified: False` with its reason. Both together is ValueError. The result names the instant
    (`validated_at`) and the rule (`validation_time`: "now", "at_time" or "gen_time") and, when the token is refused,
    its reason (`reason`; for openssl, the last informative field of its last error line). Revocation is not checked at
    any instant.

    0.18.0: every key of the path, the signer's, an intermediate's and the root's, and the digest of the token's signature must
    be admitted (rule 6 and rule 5 of the common core, `_nucleo/`) on the day of `at_time`, else today, also with
    `at_gen_time`: genTime is the token's own word. RSA below 3000 bits and SHA-224 are admitted before 2029-01-01, RSA of
    1024 bits and secp256k1 are not. openssl is not given the others; `reason` names them when the token is refused.

    0.19.0: a genTime not in the form of RFC 3161 2.4.2, a critical extension and certificates named that
    are not the path are a refusal (`_as_the_core`).

    0.20.0: a token that openssl does not read whole is a refusal, also when the malformed part is a certificate the check does
    not need. A well-formed certificate more than needed, whatever its key, is not (RFC 5652 5.1, RFC 3161 2.4.1)."""
    if at_time is not None and (isinstance(at_time, bool) or not isinstance(at_time, int) or not 0 <= at_time <= 253402300799):
        raise ValueError("at_time must be an int of seconds since the epoch, 0 to 9999-12-31T23:59:59Z, not %r" % (at_time,))
    if not isinstance(at_gen_time, bool):
        raise ValueError("at_gen_time must be True or False, not %r" % (at_gen_time,))
    if at_gen_time and at_time is not None:
        raise ValueError("at_time and at_gen_time=True name two instants: give one")
    if untrusted is not None and (not isinstance(untrusted, str) or not untrusted):
        raise ValueError("untrusted must be the path of a PEM file, not %r" % (untrusted,))
    policy = "gen_time" if at_gen_time else ("now" if at_time is None else "at_time")
    exe = _openssl_exe()
    # what the caller holds: a token string, or none at all (absent, empty or not a string) — never claimed otherwise
    tok = "token recorded" if isinstance(tsr_b64, str) and tsr_b64 else "no token recorded (tsr_b64 missing, empty or not a string)"
    if not exe:
        return {"verified": None, "note": f"openssl absent — {tok}, NOT verified"}
    if not ca_file:
        return {"verified": None, "note": f"no TSA trust anchor (ca_file) — {tok}, not decoded or "
                                          "verified; supply the TSA roots to verify"}
    if not os.path.exists(ca_file):
        return {"verified": False, "note": f"ca_file not found: {ca_file}", "reason": "ca_file not found"}
    try:
        read_input(ca_file)
    except OSError as e:   # a FIFO, a directory, more than 64 MiB: the caller's file, not the token
        return {"verified": False, "note": f"ca_file not readable: {ca_file}", "reason": f"ca_file not readable: {type(e).__name__}"}
    untrusted_pem = b""
    if untrusted is not None:
        try:
            untrusted_pem = read_input(untrusted)
        except OSError as e:
            return {"verified": False, "note": f"untrusted not readable: {untrusted}",
                    "reason": f"untrusted file not readable: {type(e).__name__}"}
        if b"-----BEGIN CERTIFICATE-----" not in untrusted_pem:
            return {"verified": False, "note": f"untrusted holds no PEM certificate: {untrusted}",
                    "reason": "untrusted file holds no PEM certificate"}
    d = _openssl_tmpdir()
    try:
        tsr = os.path.join(d, "t.tsr")
        raw = received = base64.b64decode(tsr_b64)   # a token that is not base64 is the input's fault: verified False, as before

        def _write(path, data):
            try:
                with open(path, "wb") as fw:
                    fw.write(data)
            except OSError as e:
                raise _not_run("cannot write a temporary file for openssl", e) from e
        day = _tsa_keyid.day_of(at_time)
        weak = _tsa_keyid.weak_signer_digest(raw, day)
        if weak is not None:
            return {"verified": False, "crypto_verified": False, "reason": weak}
        near = _tsa_keyid.nearby(exe, ca_file, _tsa_keyid.reply_certificates(raw), untrusted_pem,
                                 os.path.join(d, "near_ca.pem"), timeout, _run_openssl, _write)
        kept = _nucleo_openssl.token_with_admitted_certificates(raw, at=day)   # 0.18.0: every key of the path, rule 6 of the core
        admitted_ca, left = _tsa_keyid.admitted(exe, near, day, os.path.join(d, "admitted_ca.pem"), timeout, _run_openssl, _write)
        if kept is None or admitted_ca is None:
            return {"verified": False, "crypto_verified": False, "reason": _tsa_keyid.left_out(
                "the token's certificates are not read" if kept is None else "ca_file holds no certificate to trust", day, left)}
        ca_file = admitted_ca
        if kept[1]:
            raw, left = kept[0], left + kept[1]
        if untrusted is not None:
            some, more = _tsa_keyid.admitted(exe, untrusted, day, os.path.join(d, "admitted_untrusted.pem"), timeout, _run_openssl,
                                                  _write)
            left += more
            if more:
                untrusted_pem = b""
                if some is not None:
                    with open(some, "rb") as f:
                        untrusted_pem = f.read()
        _write(tsr, raw)
        facts = _tsa_keyid.read_reply(raw)
        when = at_time
        if at_gen_time:
            when = _gen_time_of_der(facts["tst_info"]) if facts is not None else gen_time_of(base64.b64encode(raw).decode(), timeout)
            if when is None or not 0 <= when <= 253402300799:
                return {"verified": False, "crypto_verified": False, "validation_time": policy,
                        "reason": "at_gen_time: the token's genTime could not be read"}
        stamp_out = {"validation_time": policy, "validated_at": "now" if when is None else _iso(when)}
        if at_gen_time:
            stamp_out["validation_time_rule"] = _POLICIES["gen_time"]
        if facts is not None:   # 0.12.0: a signer named by subjectKeyIdentifier, which openssl ts cannot read
            k = _tsa_keyid.check(exe, facts, ca_file, d, timeout, _run_openssl, _write,
                                 untrusted_pem=untrusted_pem, at_time=when)
            imprint_ok = facts["imprint_hex"] == expected_digest_hex.lower()
            crypto_ok = k["signature_ok"] and k["anchor_ok"]
            out = {"verified": bool(crypto_ok and facts["granted"] and imprint_ok), "crypto_verified": crypto_ok,
                   "granted": facts["granted"], "imprint_ok": imprint_ok, "signer_named_by": "subjectKeyIdentifier"}
            out.update(stamp_out)
            if k["why"]:
                out["note"] = out["reason"] = _tsa_keyid.left_out(k["why"], day, left)
            elif not facts["granted"]:
                out["reason"] = "the TSA did not grant the request"
            elif not imprint_ok:
                out["reason"] = "message imprint differs from the expected digest"
            return _as_the_core(out, raw, received, ca_file, untrusted_pem, when, exe, d, timeout, _write)
        at = [] if when is None else ["-attime", str(when)]
        opts: List[str] = []
        if untrusted is not None:
            up = os.path.join(d, "untrusted.pem")
            _write(up, untrusted_pem)
            opts = ["-untrusted", up]

        def ts_verify(anchors: str, tsr: str = tsr, opts: List[str] = opts, run=_run_openssl):   # LOOSE is -auth_level 1 (0.16.0): no certificate of the chain signed with MD5 or SHA-1
            # and -propquery "": OpenSSL 1.1.1 accepts SHA-1 at level 1 and does not know this option
            return run([exe, "ts", "-verify"] + _tsa_keyid.LOOSE + ["-in", tsr, "-digest", expected_digest_hex.lower(),
                        "-CAfile", anchors] + opts + at, capture_output=True, text=True, timeout=timeout)
        vr = ts_verify(ca_file)
        signer = _ts_signer(exe, tsr, untrusted_pem, d, timeout, _write) if vr.returncode != 0 else None
        if signer is not None:
            some = _tsa_keyid.anchors_above(exe, signer[0], ca_file, ["-untrusted", signer[1]] + at, d, timeout, _run_openssl, _write)
            vr = ts_verify(some) if some else vr
        if signer is not None and vr.returncode != 0:   # 0.18.0: the same check on each path up from the signer, by itself
            with open(signer[0], "rb") as f:
                cert = _tsa_keyid._first_pem_der(f.read())
            bare, given = os.path.join(d, "bare.tsr"), ["-untrusted", os.path.join(d, "path.pem")]
            _write(bare, _tsa_keyid.without_certificates(raw))
            passed = []

            def attempt(path: List[bytes], run) -> bool:
                _write(given[1], b"".join(_tsa_keyid._pem(c) for c in [cert] + path))
                r = ts_verify(ca_file, bare, given, run)
                if r.returncode != 0:
                    some = _tsa_keyid.anchors_above(exe, signer[0], ca_file, given + at, d, timeout, run, _write)
                    r = ts_verify(some, bare, given, run) if some else r
                passed.append(r)
                return r.returncode == 0
            if _tsa_keyid.another_path(exe, cert, _tsa_keyid.reply_certificates(raw) + _tsa_keyid.pem_ders(untrusted_pem), at, d,
                                       timeout, _run_openssl, _write, attempt):
                vr = passed[-1]
        vtext = (vr.stdout or "") + (vr.stderr or "")
        crypto_ok = vr.returncode == 0 and "Verification: OK" in vtext
        granted, imprint_hex = _reply_facts(exe, tsr, timeout, run=_run_openssl)
        imprint_ok = imprint_hex == expected_digest_hex.lower()
        out = {"verified": bool(crypto_ok and granted and imprint_ok),
               "crypto_verified": crypto_ok, "granted": granted, "imprint_ok": imprint_ok}
        out.update(stamp_out)
        if not granted:   # first: openssl's error text of a rejection repeats the TSA's own free text (4/12/2026)
            out["reason"] = "the TSA did not grant the request"
        elif not crypto_ok:
            errs = [ln.strip() for ln in vtext.splitlines() if "error" in ln.lower()]
            # the last field of the last error line that is not empty, a source file or a line number: an OpenSSL 3
            # line ends "...:<reason>:<file>.c:<line>:<data>", and <data> is empty for a CA file it cannot load
            fields = [x.strip() for x in (errs[-1].split(":") if errs else [])]
            fields = [x for x in fields if x and not x.isdigit() and not x.endswith(".c")]
            out["reason"] = (fields[-1] if fields else "openssl ts -verify did not print OK")[:160]
            if "signer certificate not found" in vtext:
                out["reason"] = _NO_SIGNER
            out["reason"] = _tsa_keyid.left_out(out["reason"], day, left)
        elif not imprint_ok:
            out["reason"] = "message imprint differs from the expected digest"
        return _as_the_core(out, raw, received, ca_file, untrusted_pem, when, exe, d, timeout, _write)
    except CheckNotRun:
        raise
    except Exception as e:  # noqa: BLE001
        return {"verified": False, "note": f"{type(e).__name__}: {str(e)[:80]}",
                "reason": f"token not read: {type(e).__name__}"}
    finally:
        shutil.rmtree(d, ignore_errors=True)
