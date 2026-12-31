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
omega_evidence._tsa_keyid — an RFC 3161 token whose SignerInfo names its signer by subjectKeyIdentifier (0.12.0).

RFC 5652 §5.3 allows the SignerInfo `sid` to be issuerAndSerialNumber or subjectKeyIdentifier. `openssl ts` reads the
token as PKCS #7, whose SignerInfo has only issuerAndSerialNumber, and refuses the second form with an ASN.1 error: until
0.12.0 `timestamp.verify` reported a valid token of that kind as `verified: False` (measured on 0.11.4 with OpenSSL
3.0.22, tests/test_tsa_signer_key_id_20261117.py). For that form the checks `openssl ts -verify` makes are made here one
by one, as cryptovalid-opencore does in its SPEC §11 step 7 (same author; ported, not imported):

  (0) the reply, read strictly as DER: status granted (0) or grantedWithMods (1), one token, eContentType id-ct-TSTInfo,
      the messageImprint's hash algorithm in a closed list with its digest length;
  (1) `openssl cms -verify -noverify`: the CMS signature and the messageDigest attribute, with the certificate the
      SignerInfo names, looked up among the token's certificates and the caller's `untrusted` ones (0.12.0);
  (2) the ESS signingCertificate (RFC 2634 §5.4) or signingCertificateV2 (RFC 5035) attribute: each one present checked,
      at least one present, exactly one ESSCertID whose certHash is the hash of the signer certificate and whose
      issuerSerial, when present, names its issuer and serial number;
  (3) the TSTInfo `tsa` field, when present: the signer's subject or one of its subjectAltName;
  (4) `openssl verify -purpose timestampsign -CAfile <ca_file> -no-CApath -no-CAstore -untrusted <token certificates>`
      on the signer certificate: extended key usage timeStamping (present, critical, the only one), the chain to the
      caller's trust anchors and the validity now or at the caller's instant (`-attime`, 0.12.0), as `openssl ts
      -verify -CAfile` builds it in `timestamp.verify`.

Names (the tsa field, the ESS issuerSerial) are compared as OpenSSL's X509_NAME_cmp compares them: each string value in
UTF-8, white space trimmed and folded, ASCII letters lowercased; RDNs in order, the attributes of an RDN in any order.
A reply that is not strict DER, or whose signer is named by issuerAndSerialNumber, is not read here: `timestamp.verify`
keeps its `openssl ts -verify` path for it, unchanged.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, Optional, Tuple

from ._nucleo import openssl as _nucleo_openssl
from .ledger import read_input

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TSTINFO = "1.2.840.113549.1.9.16.1.4"
OID_SIGNING_CERTIFICATE = "1.2.840.113549.1.9.16.2.12"      # RFC 2634 §5.4, ESSCertID with SHA-1
OID_SIGNING_CERTIFICATE_V2 = "1.2.840.113549.1.9.16.2.47"   # RFC 5035, ESSCertIDv2
OID_SUBJECT_ALT_NAME = "2.5.29.17"
HASH_ALGORITHMS = {   # the messageImprint's algorithm: a closed list (name, digest length); SHA-1 and others are not read
    "2.16.840.1.101.3.4.2.1": ("sha256", 32), "2.16.840.1.101.3.4.2.2": ("sha384", 48),
    "2.16.840.1.101.3.4.2.3": ("sha512", 64), "2.16.840.1.101.3.4.2.8": ("sha3-256", 32),
    "2.16.840.1.101.3.4.2.9": ("sha3-384", 48), "2.16.840.1.101.3.4.2.10": ("sha3-512", 64)}
ESS_HASHES = {"1.3.14.3.2.26": "sha1", "2.16.840.1.101.3.4.2.4": "sha224", "2.16.840.1.101.3.4.2.1": "sha256",
              "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512", "2.16.840.1.101.3.4.2.8": "sha3_256",
              "2.16.840.1.101.3.4.2.9": "sha3_384", "2.16.840.1.101.3.4.2.10": "sha3_512"}


class DerError(ValueError):
    """the bytes are not the strict DER this module reads"""


def _items(buf: bytes, where: str) -> List[Tuple[int, bytes]]:
    """Every TLV of `buf`, in order: [(tag, value)]. DER only: definite length in the shortest form, low tag numbers,
    the elements fill `buf` exactly."""
    out, i, n = [], 0, len(buf)
    while i < n:
        tag = buf[i]
        if tag & 0x1F == 0x1F:
            raise DerError(f"{where}: high tag number")
        if i + 1 >= n:
            raise DerError(f"{where}: truncated")
        first, j = buf[i + 1], i + 2
        if first < 0x80:
            ln = first
        elif first == 0x80:
            raise DerError(f"{where}: indefinite length")
        else:
            k = first & 0x7F
            if k > 4 or j + k > n:
                raise DerError(f"{where}: length of {k} bytes")
            ln = int.from_bytes(buf[j:j + k], "big")
            if buf[j] == 0 or ln < 0x80:
                raise DerError(f"{where}: length not in the shortest form")
            j += k
        if j + ln > n:
            raise DerError(f"{where}: element runs past the end")
        out.append((tag, bytes(buf[j:j + ln])))
        i = j + ln
    return out


def _one(buf: bytes, where: str, tag: int) -> bytes:
    items = _items(buf, where)
    if len(items) != 1 or items[0][0] != tag:
        raise DerError(f"{where}: expected one element of tag 0x{tag:02x}")
    return items[0][1]


def _uint(v: bytes, where: str) -> int:
    if not v or (len(v) > 1 and ((v[0] == 0 and v[1] < 0x80) or (v[0] == 0xFF and v[1] >= 0x80))) or v[0] & 0x80:
        raise DerError(f"{where}: not a non-negative INTEGER in minimal form")
    return int.from_bytes(v, "big")


def _oid(v: bytes, where: str) -> str:
    if not v or v[-1] & 0x80:
        raise DerError(f"{where}: OBJECT IDENTIFIER truncated")
    arcs, cur, start = [], 0, True
    for b in v:
        if start and b == 0x80:
            raise DerError(f"{where}: OBJECT IDENTIFIER arc not in minimal form")
        cur = (cur << 7) | (b & 0x7F)
        start = not (b & 0x80)
        if start:
            arcs.append(cur)
            cur = 0
    first = min(arcs[0] // 40, 2)
    return ".".join(str(a) for a in [first, arcs[0] - 40 * first] + arcs[1:])


def _tlv(tag: int, v: bytes) -> bytes:
    n = len(v)
    ln = bytes([n]) if n < 0x80 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + ln + v


def status_granted(tsr: bytes) -> bool:
    """True only for a TimeStampResp whose PKIStatusInfo (RFC 3161 §2.4.2) reads, as strict DER: status granted (0) or
    granted with modifications (1), at most a statusString of UTF8Strings without control characters, no failInfo.
    Read from the bytes, never from `openssl ts -reply -text`, which prints the TSA's free text as it is: a rejection
    whose text held a line break wrote "Status: Granted." and a "Message data" block of its own (review of 4/12/2026)."""
    try:
        kids = _items(_one(bytes(tsr), "TimeStampResp", 0x30), "TimeStampResp")
        if not kids or kids[0][0] != 0x30:
            return False
        st = _items(kids[0][1], "PKIStatusInfo")
        if not st or st[0][0] != 0x02 or _uint(st[0][1], "PKIStatus") not in (0, 1):
            return False
        rest = st[1:]
        if rest and rest[0][0] == 0x30:
            texts = _items(rest[0][1], "PKIFreeText")
            if not texts or any(tag != 0x0C or any(c < 0x20 or c == 0x7F for c in v) for tag, v in texts):
                return False
            rest = rest[1:]
        return not rest
    except DerError:
        return False


# 0.17.0: the rule of the token's own signature is rule 5 of the common core (omega-nucleo-comune, _nucleo/openssl.py),
# not a copy written here: the same closed list (SHA-2, SHA-3), the same verdict as 0.16.0's code on every reply compared on 21/12/2026
# (README, 0.17.0: built replies, replies of openssl, and changed bytes of each). Its reasons are worded as the core words them: without the
# suffix ": not taken since 0.16.0"; a token with no SignerInfo, and some replies 0.16.0 called a SignerInfo not read,
# now "the token's SignerInfo is not read" and "the reply is not read".
WEAK_DIGESTS = _nucleo_openssl.WEAK_DIGESTS
SIGNER_DIGESTS = _nucleo_openssl.SIGNER_DIGESTS


def weak_signer_digest(tsr: bytes, day: Optional[str] = None) -> Optional[str]:
    """Why the token's own signature is not taken (0.16.0), or None: `-auth_level 1` looks at the certificates of the
    chain, not at the token's signature (RFC 5652 §5.3, every SignerInfo, any sid form). 0.18.0: on `day` (see day_of; the
    day of the check when None), SHA-224 before 2029-01-01, SHA-512/224 and SHA3-224 on none."""
    return _nucleo_openssl.weak_token_signature(tsr, at=day or day_of(None))


def day_of(at_time: Optional[float]) -> str:
    """The day ("YYYY-MM-DD", UTC) the keys and digests of a check are judged on: that of the instant the caller asks the
    check at, today when None. The genTime of a token is not a day to judge its own key on: who holds a broken key writes it"""
    t = datetime.now(timezone.utc) if at_time is None else datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=at_time)
    return "%04d-%02d-%02d" % (t.year, t.month, t.day)


# 0.18.0: rule 6 of the common core ("A check by openssl"): the key of every certificate of a path is judged on a day, and openssl gets
# only those admitted, with LOOSE (-auth_level 1 -propquery ""): level 1 takes RSA of 1024 bits, level 2 secp256k1
LOOSE = list(_nucleo_openssl.LOOSE)


def key_problem(der: bytes, day: str) -> Optional[str]:
    """why the key of this certificate (DER) is not admitted on `day` (one of the core's KEY_REASONS), or None"""
    p = _nucleo_openssl.path_key_problem([der], at=day)
    return p[0] if p else None


def admitted(exe: str, path: str, day: str, out: str, timeout: int, run: Callable, write: Callable[[str, bytes], None]
             ) -> Tuple[Optional[str], List[str]]:
    """(the file to give openssl for the certificates of the PEM file `path`, the reasons of those left out). `path` itself
    when every key is admitted on `day`; else `out`, written with the others; None when nothing can be given so"""
    pem = read_input(path)
    if not _nucleo_openssl.admitted_certificates(pem, at=day)[1]:
        return path, []
    # the certificates are those openssl reads in the file, and none when it cannot load one of its blocks: the core reads no
    # file that holds another block
    ders = _loaded(exe, path, timeout, run)
    if not ders:
        return None, ["not_read"]
    problems = [key_problem(c, day) for c in ders]
    left = [p for p in problems if p]
    if not left:
        return path, []
    # openssl's trust settings (x509 -addreject): a subset would drop a refusal
    kept = b"" if b"-----BEGIN TRUSTED CERTIFICATE-----" in pem else b"".join(_pem(c) for c, p in zip(ders, problems) if not p)
    if not kept:
        return None, left
    write(out, kept)
    return out, left


FEW = 8   # certificates of a file judged without looking at their names first


def _names_of(der: bytes) -> Tuple[bytes, bytes]:
    """(issuer, subject) of a certificate, each as the DER of its Name; DerError or IndexError when it is not read"""
    cert = _items(_one(der, "certificate", 0x30), "certificate")
    tbs = _items(cert[0][1], "tbsCertificate")
    k = 1 if tbs[0][0] == 0xA0 else 0
    return _tlv(0x30, tbs[k + 2][1]), _tlv(0x30, tbs[k + 4][1])


def pem_ders(pem: bytes) -> List[bytes]:
    """the certificates (DER) of a PEM file, those with openssl's trust settings and those not in base64 left out"""
    out = []
    for block in _pem_blocks(pem):
        try:
            if not block.startswith(b"-----BEGIN TRUSTED"):
                out.append(base64.b64decode(b"".join(block.split(b"\n")[1:-1]).translate(None, b" \t\r"), validate=True))
        except ValueError:
            pass   # openssl does not read it either
    return out


def nearby(exe: str, path: str, below: List[bytes], untrusted_pem: bytes, out: str, timeout: int, run: Callable,
           write: Callable[[str, bytes], None]) -> str:
    """0.18.0: the file of the certificates of `path` that a chain from one of `below` (DER) or of `untrusted_pem` can hold: those with its name,
    with the name of its issuer, and so on up. To judge an RSA modulus of 4096 bits takes tenths of a second, a system store has
    dozens. `path` itself when it is short, when openssl does not load the whole of it, or when a name is not read; with
    none that a chain can hold, its first ones, for openssl to refuse"""
    pem = read_input(path)
    given = pem_ders(untrusted_pem)
    if pem.count(b"-----BEGIN") <= FEW or b"-----BEGIN TRUSTED" in pem or untrusted_pem.count(b"-----BEGIN") != len(given):
        return path
    ders = _loaded(exe, path, timeout, run)
    try:
        names = [tuple(map(_name_canon, _names_of(c))) for c in ders]
        wanted = {n for c in below + given for n in map(_name_canon, _names_of(c))}
    except (ValueError, IndexError):   # DerError included
        return path
    while True:
        more = {issuer for issuer, subject in names if subject in wanted} - wanted
        if not more:
            break
        wanted |= more
    some = [c for c, (_, subject) in zip(ders, names) if subject in wanted] or ders[:FEW]
    if not some:
        return path
    write(out, b"".join(_pem(c) for c in some))
    return out


def _loaded(exe: str, path: str, timeout: int, run: Callable) -> List[bytes]:
    """the certificates (DER) openssl reads in a PEM file; none when it cannot load one of its blocks"""
    r = run([exe, "crl2pkcs7", "-nocrl", "-certfile", path, "-outform", "DER"], capture_output=True, timeout=timeout)
    try:
        sd = _items(_one(_items(_one(r.stdout or b"", "ContentInfo", 0x30), "ContentInfo")[1][1], "SignedData", 0x30), "SignedData")
        return [_tlv(t, v) for tag, val in sd[3:] if tag == 0xA0 for t, v in _items(val, "certificates")] if r.returncode == 0 else []
    except (DerError, IndexError):
        return []   # classe-ok: C9 admitted answers not_read, nearby gives the file as it is


def left_out(why: str, day: str, left: List[str]) -> str:
    """the reason of a refusal, with the keys openssl was not given"""
    return "%s; left out, key not admitted on %s: %s" % (why, day, ", ".join(sorted(set(left)))) if left else why


# signature algorithm identifiers -> the name under which the registry of the common core dates them (NIST IR 8547).
# rsaEncryption and RSASSA-PSS do not say their digest in the identifier: they stand under RS256 and PS256, which the
# registry dates like every other RSA name. Sources (rfc-editor.org, read on 2026-12-18): RFC 4055, RFC 5754, RFC 8410,
# RFC 9882 (ML-DSA in CMS), RFC 9814 (SLH-DSA in CMS). An identifier outside this list has no name: the caller refuses it
SIGNATURE_NAMES = {"1.2.840.113549.1.1.1": "RS256", "1.2.840.113549.1.1.10": "PS256", "1.2.840.113549.1.1.11": "RS256",
                   "1.2.840.113549.1.1.12": "RS384", "1.2.840.113549.1.1.13": "RS512", "1.2.840.10045.4.3.2": "ES256",
                   "1.2.840.10045.4.3.3": "ES384", "1.2.840.10045.4.3.4": "ES512", "1.3.101.112": "Ed25519",
                   "1.3.101.113": "Ed448", "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
                   "2.16.840.1.101.3.4.3.19": "ML-DSA-87"}
SIGNATURE_NAMES.update(("2.16.840.1.101.3.4.3.%d" % (20 + n), "SLH-DSA-%s-%s%s" % (h, bits, v)) for n, (h, bits, v) in enumerate(
    (h, bits, v) for h in ("SHA2", "SHAKE") for bits in ("128", "192", "256") for v in ("s", "f")))


def signature_algorithms(tsr: bytes) -> Optional[Dict]:
    """What the signatures a token rests on are made with, READ from the reply and not verified: {"token": [one
    identifier per SignerInfo], "certificates": [one per certificate the token carries]}, each a dotted OID (its name is
    SIGNATURE_NAMES.get(oid)). None for a reply that has no token or is not read here as strict DER."""
    try:
        kids = _items(_one(bytes(tsr), "TimeStampResp", 0x30), "TimeStampResp")
        if len(kids) != 2 or kids[1][0] != 0x30:
            return None
        ci = _items(kids[1][1], "ContentInfo")
        if len(ci) != 2 or ci[1][0] != 0xA0:
            return None
        sd = _items(_one(ci[1][1], "SignedData", 0x30), "SignedData")
        if len(sd) < 4 or sd[-1][0] != 0x31:
            return None
        token, certs = [], []
        for tag, val in _items(sd[-1][1], "signerInfos"):
            si = [x for x in (_items(val, "SignerInfo") if tag == 0x30 else []) if x[0] != 0xA0]   # without signedAttrs
            alg = _items(si[3][1], "signatureAlgorithm") if len(si) > 4 and si[3][0] == 0x30 and si[4][0] == 0x04 else []
            if not alg or alg[0][0] != 0x06:
                return None
            token.append(_oid(alg[0][1], "signatureAlgorithm"))
        for tag, val in sd[3:-1]:
            for t, v in (_items(val, "certificates") if tag == 0xA0 else []):
                cert = _items(v, "Certificate") if t == 0x30 else []
                alg = _items(cert[1][1], "signatureAlgorithm") if len(cert) == 3 and cert[1][0] == 0x30 else []
                if not alg or alg[0][0] != 0x06:
                    return None
                certs.append(_oid(alg[0][1], "signatureAlgorithm"))
        return {"token": token, "certificates": certs} if token else None
    except DerError:
        return None   # classe-ok: C9 None is "not read here", never "no signatures": renewal_calendar answers no_trusted_time, due


def read_reply(tsr: bytes) -> Optional[Dict]:
    """The facts of a TimeStampResp whose token's signer is named by subjectKeyIdentifier, read as strict DER:
    {"granted", "hash_algorithm", "imprint_hex", "token_der", "certificates", "signer_info", "tst_info"}; None for a reply
    this module does not read (not strict DER, no token, a signer named by issuerAndSerialNumber, an imprint algorithm
    outside the list): the caller then keeps its `openssl ts` path."""
    try:
        kids = _items(_one(bytes(tsr), "TimeStampResp", 0x30), "TimeStampResp")
        if not kids or kids[0][0] != 0x30:
            return None
        status = _items(kids[0][1], "PKIStatusInfo")
        if not status or status[0][0] != 0x02:
            return None
        granted = status_granted(tsr)   # 0.20.0: as for a signer named by issuerAndSerialNumber, not the first member alone
        if len(kids) != 2 or kids[1][0] != 0x30:
            return None
        tok = _tlv(0x30, kids[1][1])
        ci = _items(kids[1][1], "ContentInfo")
        if len(ci) != 2 or ci[0][0] != 0x06 or ci[1][0] != 0xA0 or _oid(ci[0][1], "contentType") != OID_SIGNED_DATA:
            return None
        sd = _items(_one(ci[1][1], "SignedData", 0x30), "SignedData")
        if len(sd) < 4 or [t for t, _ in sd[:3]] != [0x02, 0x31, 0x30] or sd[-1][0] != 0x31:
            return None
        if [t for t, _ in sd[3:-1]] not in ([], [0xA0], [0xA1], [0xA0, 0xA1]):
            return None
        sis = _items(sd[-1][1], "signerInfos")
        if len(sis) != 1 or sis[0][0] != 0x30:
            return None
        si = _items(sis[0][1], "SignerInfo")
        if [t for t, _ in si[:6]] != [0x02, 0x80, 0x30, 0xA0, 0x30, 0x04] or [t for t, _ in si[6:]] not in ([], [0xA1]):
            return None   # sid [0] subjectKeyIdentifier, signedAttrs present (RFC 5652 §5.3); anything else: not here
        eci = _items(sd[2][1], "encapContentInfo")
        if len(eci) != 2 or eci[0][0] != 0x06 or eci[1][0] != 0xA0 or _oid(eci[0][1], "eContentType") != OID_TSTINFO:
            return None
        tst = _items(_one(_one(eci[1][1], "eContent", 0x04), "TSTInfo", 0x30), "TSTInfo")
        if len(tst) < 5 or [t for t, _ in tst[:5]] != [0x02, 0x06, 0x30, 0x02, 0x18] or _uint(tst[0][1], "version") != 1:
            return None
        mi = _items(tst[2][1], "messageImprint")
        if len(mi) != 2 or mi[0][0] != 0x30 or mi[1][0] != 0x04:
            return None
        alg = _items(mi[0][1], "hashAlgorithm")
        if not alg or alg[0][0] != 0x06 or not (len(alg) == 1 or (len(alg) == 2 and alg[1] == (0x05, b""))):
            return None
        name_size = HASH_ALGORITHMS.get(_oid(alg[0][1], "hashAlgorithm"))
        if name_size is None or len(mi[1][1]) != name_size[1]:
            return None
        certs = [_tlv(t, v) for tag, val in sd[3:-1] if tag == 0xA0 for t, v in _items(val, "certificates") if t == 0x30]
        return {"granted": granted, "hash_algorithm": name_size[0], "imprint_hex": mi[1][1].hex(), "token_der": tok,
                "certificates": certs, "signer_info": si, "tst_info": tst}
    except DerError:
        return None


# OpenSSL's canonical form of a Name (crypto/x509/x_name.c x509_name_canon, asn1_string_canon): the comparison that
# X509_NAME_cmp makes and `openssl ts -verify` uses for the tsa field and the ESS issuerSerial
_CANON_STRING = {0x0C: "utf-8", 0x13: "latin-1", 0x14: "latin-1", 0x16: "latin-1", 0x1A: "latin-1",
                 0x1E: "utf-16-be", 0x1C: "utf-32-be"}
_C_SPACE = b" \t\n\v\f\r"


def _canon_value(tag: int, value: bytes):
    enc = _CANON_STRING.get(tag)
    if enc is None:
        return ("raw", tag, value)
    b = value.decode(enc).encode("utf-8").strip(_C_SPACE)   # ValueError when not decodable: the names are not equal
    out, i = bytearray(), 0
    while i < len(b):
        c = b[i]
        if c >= 0x80:
            out.append(c)
            i += 1
        elif c in _C_SPACE:
            out.append(0x20)
            while i < len(b) and b[i] in _C_SPACE:
                i += 1
        else:
            out.append(c + 32 if 0x41 <= c <= 0x5A else c)
            i += 1
    return ("str", bytes(out))


def _name_canon(name_tlv: bytes):
    rdns = []
    for t, rdn in _items(_one(name_tlv, "Name", 0x30), "Name"):
        if t != 0x31:
            raise DerError("Name: an RDN is not a SET")
        attrs = []
        for t2, atv in _items(rdn, "RDN"):
            a = _items(atv, "AttributeTypeAndValue")
            if t2 != 0x30 or len(a) != 2 or a[0][0] != 0x06:
                raise DerError("Name: AttributeTypeAndValue")
            attrs.append((a[0][1], _canon_value(a[1][0], a[1][1])))
        rdns.append(tuple(sorted(attrs, key=repr)))
    return tuple(rdns)


def names_equal(a_tlv: bytes, b_tlv: bytes) -> bool:
    try:
        return _name_canon(a_tlv) == _name_canon(b_tlv)
    except ValueError:   # DerError included
        return False


def _general_names_equal(a: tuple, b: tuple) -> bool:
    """GENERAL_NAME_cmp: the same type; a directoryName compared as a Name, any other type by its bytes"""
    if a[0] != b[0]:
        return False
    return names_equal(a[1], b[1]) if a[0] == 0xA4 else a[1] == b[1]


def reply_certificates(reply: bytes) -> List[bytes]:
    """the certificates (DER) of the token of a TimeStampResp; none when it is not read"""
    try:
        token = _items(_one(reply, "TimeStampResp", 0x30), "TimeStampResp")[1][1]
        sd = _items(_one(_items(token, "ContentInfo")[1][1], "SignedData", 0x30), "SignedData")
        return [_tlv(t, v) for tag, val in sd[3:] if tag == 0xA0 for t, v in _items(val, "certificates") if t == 0x30]
    except (DerError, IndexError):
        return []   # classe-ok: C9 a token not read is refused by token_with_admitted_certificates


def without_certificates(reply: bytes) -> bytes:
    """the TimeStampResp with no certificate in its token (the field is under no signature, RFC 5652 §5.1)"""
    status, token = _items(_one(reply, "TimeStampResp", 0x30), "TimeStampResp")
    oid, content = _items(token[1], "ContentInfo")
    sd = _items(_one(content[1], "SignedData", 0x30), "SignedData")
    sd = b"".join(_tlv(t, v) for t, v in sd if t != 0xA0)
    return _tlv(0x30, _tlv(*status) + _tlv(0x30, _tlv(*oid) + _tlv(0xA0, _tlv(0x30, sd))))


def _attributes_and_tsa(facts: Dict, signer_der: bytes) -> Optional[str]:
    """steps (2) and (3): None when they hold, else why not"""
    si, tst = facts["signer_info"], facts["tst_info"]
    try:
        cert = _items(_one(signer_der, "certificate", 0x30), "certificate")
        tbs = _items(cert[0][1], "tbsCertificate")
        k = 1 if tbs[0][0] == 0xA0 else 0
        serial, issuer, subject = tbs[k][1], _tlv(0x30, tbs[k + 2][1]), _tlv(0x30, tbs[k + 4][1])
        san = []
        for tag, v in tbs[k + 6:]:
            if tag == 0xA3:
                for _t, ev in _items(_one(v, "extensions", 0x30), "extensions"):
                    e = _items(ev, "Extension")
                    if _oid(e[0][1], "extnID") == OID_SUBJECT_ALT_NAME:
                        san = [_tlv(gt, gv) for gt, gv in _items(_one(e[-1][1], "subjectAltName", 0x30), "GeneralNames")]
        attrs: Dict[str, list] = {}
        for _t, av in _items(si[3][1], "signedAttrs"):
            a = _items(av, "Attribute")
            attrs.setdefault(_oid(a[0][1], "attrType"), []).append(a[1][1])
        found = [o for o in (OID_SIGNING_CERTIFICATE, OID_SIGNING_CERTIFICATE_V2) if o in attrs]
        if not found:
            return "no signingCertificate or signingCertificateV2 attribute (ESS)"
        for o in found:
            vals = attrs[o]
            if len(vals) != 1 or len(_items(vals[0], "attrValues")) != 1:
                return f"ESS attribute {o}: not exactly one value"
            sc = _items(_one(vals[0], "SigningCertificate", 0x30), "SigningCertificate")
            ids = _items(sc[0][1], "certs")
            if len(ids) != 1:
                return f"ESS attribute {o}: {len(ids)} ESSCertIDs (exactly one is evaluated here)"
            cid = _items(ids[0][1], "ESSCertID")
            alg = "sha1"
            if o == OID_SIGNING_CERTIFICATE_V2:
                alg = "sha256"
                if cid and cid[0][0] == 0x30:
                    ai = _items(cid[0][1], "hashAlgorithm")
                    alg = ESS_HASHES.get(_oid(ai[0][1], "hashAlgorithm"))
                    if alg is None or not (len(ai) == 1 or (len(ai) == 2 and ai[1] == (0x05, b""))):
                        return "ESSCertIDv2: hash algorithm not known"
                    cid = cid[1:]
            if not cid or cid[0][0] != 0x04 or len(cid) > 2 or (len(cid) == 2 and cid[1][0] != 0x30):
                return "ESSCertID: not {certHash, issuerSerial?}"
            if cid[0][1] != hashlib.new(alg, signer_der).digest():
                return "ESS certHash is not the hash of the signer certificate"
            if len(cid) == 2:
                iss = _items(cid[1][1], "IssuerSerial")
                names = _items(_one(_tlv(0x30, iss[0][1]), "GeneralNames", 0x30), "GeneralNames") \
                    if iss and iss[0][0] == 0x30 else None
                if not (len(iss) == 2 and iss[1][0] == 0x02 and names is not None and len(names) == 1
                        and names[0][0] == 0xA4 and names_equal(names[0][1], issuer)
                        and int.from_bytes(iss[1][1], "big", signed=True) == int.from_bytes(serial, "big", signed=True)):
                    return "ESS issuerSerial does not name the signer certificate's issuer and serial number"
        tsa = [v for tag, v in tst[5:] if tag == 0xA0]
        if tsa:   # ts_check_signer_name: the subject (a directoryName), then each name of the subjectAltName
            gn = _items(tsa[0], "tsa")
            if len(gn) != 1 or not (_general_names_equal(gn[0], (0xA4, subject))
                                    or any(_general_names_equal(gn[0], _items(n, "GeneralName")[0]) for n in san)):
                return "the TSTInfo tsa field names neither the signer's subject nor one of its subjectAltName"
    except (DerError, IndexError, ValueError) as e:
        return f"signer certificate or attributes not read: {e}"[:160]
    return None


def _pem(der: bytes) -> bytes:
    return b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"


def _first_pem_der(pem: bytes) -> Optional[bytes]:
    try:
        body = pem.split(b"-----BEGIN CERTIFICATE-----", 1)[1].split(b"-----END CERTIFICATE-----", 1)[0]
        return base64.b64decode(b"".join(body.split()), validate=True)
    except (IndexError, ValueError):
        return None


def signer(exe: str, facts: Dict, tmp: str, timeout: int, run: Callable,
           write: Callable[[str, bytes], None], untrusted_pem: bytes = b"") -> Optional[bytes]:
    """step (1): the signer certificate's DER when `openssl cms -verify -noverify` accepts the token's signature, else
    None. `run` is the caller's subprocess.run for openssl (it raises when openssl cannot be run here); `write` writes
    a temporary file. `untrusted_pem` (0.12.0): more certificates among which the signer is looked up (`-certfile`)."""
    tp, sp = os.path.join(tmp, "ski_token.der"), os.path.join(tmp, "ski_signer.pem")
    write(tp, facts["token_der"])
    extra = []
    if untrusted_pem:
        cf = os.path.join(tmp, "ski_certfile.pem")
        write(cf, untrusted_pem)
        extra = ["-certfile", cf]
    p = run([exe, "cms", "-verify", "-noverify", "-binary", "-inform", "DER", "-in", tp, "-signer", sp,
             "-out", os.devnull] + extra, capture_output=True, timeout=timeout)
    if p.returncode == 0 and os.path.exists(sp):
        with open(sp, "rb") as f:
            return _first_pem_der(f.read())
    return None


def _pem_blocks(pem: bytes) -> List[bytes]:
    """the PEM blocks that open as a certificate, each up to the next END. 0.18.0: nothing is looked for after the last END (from
    each BEGIN line without one the search went to the end of the file)"""
    last = max((m.end() for m in re.finditer(rb"-----END [A-Z0-9 ]+-----", pem)), default=0)
    return re.findall(rb"(?m)^-----BEGIN (?:X509 |TRUSTED )?CERTIFICATE-----[ \t\r]*\n.*?-----END [A-Z0-9 ]+-----", pem[:last], re.S)


SEARCH_CERTIFICATES, SEARCH_CALLS = 32, 256   # of one search for another path: the certificates looked at, the runs of openssl


def certified(exe: str, issuer: bytes, subject: bytes, opts: List[str], tmp: str, timeout: int, run: Callable,
              write: Callable[[str, bytes], None]) -> bool:
    """`issuer` has the name `subject` (both DER) gives to its issuer, and its key signed it, by openssl"""
    try:
        if not names_equal(_names_of(subject)[0], _names_of(issuer)[1]):
            return False
    except (ValueError, IndexError):
        return False
    ip, sp = os.path.join(tmp, "link_issuer.pem"), os.path.join(tmp, "link_subject.pem")
    write(ip, _pem(issuer))
    write(sp, _pem(subject))
    return run([exe, "verify"] + LOOSE + ["-partial_chain", "-trusted", ip, "-no-CApath", "-no-CAstore"] + opts + [sp],
               capture_output=True, timeout=timeout).returncode == 0


def another_path(exe: str, cert: bytes, pool: List[bytes], opts: List[str], tmp: str, timeout: int, run: Callable,
                 write: Callable[[str, bytes], None], check: Callable[[List[bytes], Callable], bool]) -> bool:
    """0.18.0: whether `check` takes one of the paths up from `cert` through the untrusted certificates `pool` (DER), each path
    given alone, the shortest first. openssl builds a chain on the first untrusted certificate with the issuer's name and does
    not go back: a cross-certificate under a root that is not given, or was left out for its key, hid the valid path beside it
    in one order of the two. Nothing is trusted here: `check(path, run)` is the caller's whole check, run again. At most
    SEARCH_CERTIFICATES certificates and SEARCH_CALLS runs of openssl; past them False, the refusal there was"""
    calls = iter(range(SEARCH_CALLS))

    def one(*a, **k):
        if next(calls, None) is None:
            raise _Enough
        return run(*a, **k)
    pool = [c for c in dict.fromkeys(pool) if c != cert][:SEARCH_CERTIFICATES]
    issuers: Dict[bytes, List[bytes]] = {}
    paths: List[List[bytes]] = [[]]   # grows while it is read
    try:
        for path in paths:
            if check(path, one):
                return True
            top = path[-1] if path else cert
            if top not in issuers:
                issuers[top] = [c for c in pool if c != top and certified(exe, c, top, opts, tmp, timeout, one, write)]
            paths += [path + [c] for c in issuers[top] if c not in path]
    except _Enough:
        pass
    return False


class _Enough(Exception):
    """SEARCH_CALLS runs of openssl made"""


ANCHOR_PATHS = 256   # the paths anchors_above tries, at most: cross-signed CAs multiply them


def anchors_above(exe: str, cert: str, ca_file: str, opts: List[str], tmp: str, timeout: int, run: Callable,
                  write: Callable[[str, bytes], None]) -> Optional[str]:
    """0.16.0: the file of one path of certificates of `ca_file` from `cert` (a PEM path) to a root, the shortest, through
    the `-untrusted` ones of `opts`; None when there is none to try. openssl builds a chain on one certificate of the
    issuer's name, and which one is not the order given on every system: with two CAs of one name and no
    authorityKeyIdentifier, or two certificates of one CA, a valid token was refused in one order. No verdict is given here: the caller
    runs its whole check again on this subset, so nothing the caller did not give is trusted."""
    try:
        pem = read_input(ca_file)
    except OSError:
        return None   # openssl read it already, and said so
    pems = _pem_blocks(pem)
    if len(pems) < 2 or any(c.startswith(b"-----BEGIN TRUSTED") for c in pems):
        return None   # openssl's trust settings (x509 -addreject) are read with the whole file: a subset would drop a refusal

    def verify(anchors: str, leaf: str, options: List[str]) -> int:
        return run([exe, "verify"] + LOOSE + ["-CAfile", anchors, "-no-CApath", "-no-CAstore"] + options + [leaf],
                   capture_output=True, timeout=timeout).returncode
    partial = ["-partial_chain"]
    # above an anchor openssl reads anchors alone, never again the -untrusted certificates
    above = [o for i, o in enumerate(opts) if o != "-untrusted" and (i == 0 or opts[i - 1] != "-untrusted")]
    if verify(ca_file, cert, partial + opts) not in (0, 2):
        return None   # exit 1: openssl cannot load the file (a damaged block in it); 0 and 2 are its answers
    one, child, path = (os.path.join(tmp, n) for n in ("anchor_one.pem", "anchor_below.pem", "anchors.pem"))
    signers: Dict[Optional[bytes], List[bytes]] = {}   # of `cert` (None), and of each anchor reached
    todo: List[List[bytes]] = [[]]   # the paths up from `cert`, the shortest first; `todo` grows while it is read
    for below in todo:
        top = below[-1] if below else None
        if top not in signers:
            if top:
                write(child, top + b"\n")
            signers[top] = []
            for c in dict.fromkeys(pems):
                write(one, c + b"\n")
                if verify(one, child if top else cert, partial + (above if top else opts)) == 0:
                    signers[top].append(c)
        # every path, not the first to each anchor: a pathlen or a name constraint below can refuse one and not the other
        for c in signers[top]:
            if c in below or len(todo) > ANCHOR_PATHS:
                continue
            todo.append(below + [c])
            write(path, b"\n".join(below + [c]) + b"\n")
            if verify(path, cert, opts) == 0:   # the path ends at a root
                return path if len(below) + 1 < len(pems) else None
    return None


def anchor(exe: str, facts: Dict, signer_der: bytes, ca_file: str, tmp: str, timeout: int, run: Callable,
           write: Callable[[str, bytes], None], untrusted_pem: bytes = b"", at_time: Optional[int] = None) -> Optional[str]:
    """steps (2)-(4) for the signer certificate of step (1): None when the token is established under `ca_file`, else
    why not."""
    return _attributes_and_tsa(facts, signer_der) or path_problem(
        exe, signer_der, facts["certificates"] + pem_ders(untrusted_pem), ca_file, tmp, timeout, run, write, at_time)


def path_problem(exe: str, signer_der: bytes, below: List[bytes], ca_file: str, tmp: str, timeout: int, run: Callable,
                 write: Callable[[str, bytes], None], at_time: Optional[int] = None) -> Optional[str]:
    """step (4): None when a valid path goes from the signer through the certificates `below` (DER) to a root of `ca_file`"""
    sp, up = os.path.join(tmp, "ski_signer2.pem"), os.path.join(tmp, "ski_untrusted.pem")
    write(sp, _pem(signer_der))
    when = [] if at_time is None else ["-attime", str(at_time)]

    def attempt(untrusted: bytes, run: Callable):
        def verify(anchors: str):   # LOOSE (0.16.0): no certificate of the chain signed with MD5 or SHA-1
            return run([exe, "verify"] + LOOSE + ["-purpose", "timestampsign", "-CAfile", anchors, "-no-CApath",
                        "-no-CAstore", "-untrusted", up] + when + [sp], capture_output=True, timeout=timeout)
        write(up, untrusted)
        p = verify(ca_file)
        if p.returncode != 0:
            some = anchors_above(exe, sp, ca_file, ["-untrusted", up] + when, tmp, timeout, run, write)
            p = verify(some) if some else p
        return p
    p = attempt(b"".join(map(_pem, below)), run)
    if p.returncode != 0 and not another_path(
            exe, signer_der, below, when, tmp, timeout, run, write,
            lambda path, run: attempt(b"".join(_pem(c) for c in [signer_der] + path), run).returncode == 0):
        lines = [ln for ln in (p.stderr or b"").decode("utf-8", "replace").splitlines() if ln.strip()]
        # "error 10 at 0 depth lookup: certificate has expired" says why; the line after it only "verification failed"
        named = [m.group(1) for m in (re.match(r"error \d+ at \d+ depth lookup: *(.+)", ln.strip()) for ln in lines) if m]
        if named:
            return named[-1].strip()[:160]
        return lines[-1].strip()[:160] if lines else "openssl verify refused the signer certificate"
    return None


def check(exe: str, facts: Dict, ca_file: str, tmp: str, timeout: int, run: Callable,
          write: Callable[[str, bytes], None], untrusted_pem: bytes = b"", at_time: Optional[int] = None) -> Dict:
    """steps (1)-(4) on the facts of read_reply(): {"signature_ok", "anchor_ok", "why"}. `untrusted_pem` (0.12.0): the
    caller's certificates that are not trust anchors, searched for the signer and used to build the chain; `at_time`:
    the instant of step (4) (`openssl verify -attime`), now when None."""
    if not facts["certificates"] and not untrusted_pem:
        return {"signature_ok": False, "anchor_ok": False,
                "why": "the token carries no TSA signer certificate and no certificate was given as untrusted: pass the "
                       "TSA's certificates with untrusted= (as openssl ts -verify -untrusted)"}
    signer_der = signer(exe, facts, tmp, timeout, run, write, untrusted_pem)
    if signer_der is None:
        return {"signature_ok": False, "anchor_ok": False,
                "why": "openssl cms -verify refused the token's signature, or no certificate given is its signer"}
    why = anchor(exe, facts, signer_der, ca_file, tmp, timeout, run, write, untrusted_pem, at_time)
    return {"signature_ok": True, "anchor_ok": why is None, "why": why}
