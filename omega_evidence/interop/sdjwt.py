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
omega_evidence.interop.sdjwt — issue and verify SD-JWT (RFC 9901, Selective
Disclosure for JWTs), so OMEGA can produce PII-free, selectively-disclosable
credentials, and verify the issuer JWS of an SD-JWT VC (scope below).

The holder can present only chosen claims; the verifier checks the issuer's
signature and that each presented claim's digest is in the signed `_sd` array —
without the issuer learning what was shown, and without undisclosed claims
leaking.

issue() writes top-level, selectively disclosable claims in the RFC 9901 wire format below (no decoy digests, no
nested or array-element Disclosures) and refuses names RFC 9901 §4.1 / §4.2.1 forbid; verify() applies §7.1 (see its
docstring for what is left to the caller or not implemented) and, since 0.12.0, the JOSE header of an SD-JWT VC
(draft-ietf-oauth-sd-jwt-vc-28 §2.2.1: `typ` "dc+sd-jwt", compared as RFC 7515 §4.1.9 says) and the issuer signature
in ES256 (ECDSA on P-256 with SHA-256, RFC 7518 §3.4; OpenID4VC HAIP 1.0, Final, §7: issuers, verifiers and wallets
MUST at least support it) as well as EdDSA/Ed25519,
each algorithm bound to one curve (RFC 9864):
  * Disclosure = base64url_nopad(utf8(json([salt, name, value])))
  * digest     = base64url_nopad(sha256(ascii(Disclosure)))     ; _sd_alg="sha-256"
  * Combined   = <JWS>~<Disclosure>~...~     (trailing '~', no key-binding JWT here)
  * JWS header = {"alg":"EdDSA","typ":"dc+sd-jwt"}, Ed25519 over the JWS input.

Scope: the SD-JWT wire format, the SD-JWT VC header (`typ`), the issuer signature and, since 0.12.0, the Key Binding
JWT of an SD-JWT+KB (RFC 9901 §7.3; required when the credential carries `cnf`, HAIP 1.0 §6.1.1.1). It is NOT an
eIDAS-qualified credential; the issuer key is the caller's or, since 0.16.0, the one of the `x5c` header under trust
anchors the caller gives (HAIP 1.0 §6.1.1; SD-JWT VC -28 §2.5; certificate revocation is not checked); `vct` and `status`
are not checked; issue() puts `vct` only if the caller passes it in `plain_claims` and writes no KB-JWT (a holder
does). The digests
are recomputed per-spec (sha-256), NOT reused from attestation.py's sha3 digests.
Self-contained: Python stdlib + this toolkit's Ed25519 signing. Apache-2.0.
"""

from __future__ import annotations

import base64
import re
import hashlib
import json
import math
import os
import secrets
import time
from typing import Any, Dict, List, Optional

from .._tsa_keyid import LOOSE, admitted, anchors_above, day_of, key_problem, left_out, nearby
from ..ledger import loads_bounded
from ..signing import Identity, verify_signature
from ..timestamp import CheckNotRun, _not_run, _openssl_exe, _run_openssl, openssl_folder

JWS_TYP = "dc+sd-jwt"
SD_ALG = "sha-256"
KB_TYP = "kb+jwt"          # RFC 9901 §4.3
KB_MAX_AGE = 300           # seconds a KB-JWT's iat may lie in the past (§7.3 step 5.e: "an acceptable window"; a choice)
KB_CLOCK_SKEW = 60         # seconds it may lie in the future
X5C_MAX = 10               # certificates in one x5c header (a choice)
# 0.12.0: each JWS algorithm accepted here, bound to the one key type it verifies with. ES256 is ECDSA on P-256 with
# SHA-256 (RFC 7518 §3.4); "Ed25519" is the fully specified name and "EdDSA" the polymorphic one, deprecated by RFC 9864
# §2.2 and held here to Ed25519 only. Any other "alg" is refused (never "none", RFC 8725 §3.2).
ALG_KEY = {"ES256": "P-256", "Ed25519": "Ed25519", "EdDSA": "Ed25519"}
_ASCII_LOWER = {c: c + 32 for c in range(0x41, 0x5B)}
# SD-JWT VC -28 §2.2.2.3: these registered claims, "including any of their subclaims", "MUST NOT be included in
# Disclosures". A verifier sees only the Disclosures presented: a cnf or exp an issuer put in a Disclosure can be withheld
# by whoever presents the token, and then neither Key Binding (required by cnf) nor the expiry is applied. So issue()
# refuses them as selectively disclosable, and verify() refuses a presented Disclosure of one (SD-JWT VC typ only).
SD_JWT_VC_IN_CLEAR = ("iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "aka_vcts", "status")


def _media_type(typ: str) -> str:
    """RFC 7515 §4.1.9: a media type compared without regard to ASCII case (only A-Z folded: str.lower would make
    U+212A KELVIN SIGN a 'k'), with "application/" implied when the value has no '/'"""
    t = typ.translate(_ASCII_LOWER)
    return t if "/" in t else "application/" + t


def check_jose_header(header: Any, expected_typ: str) -> Optional[str]:
    """The JOSE header of the issuer JWS: None when it holds, else the reason. `crit` is refused (RFC 7515 §4.1.11: no
    extension is understood here); `alg` a string of ALG_KEY; `typ` a string equal to `expected_typ` as RFC 7515 §4.1.9
    compares media types. The same checks, in the same order, as ap2-evidence-pack's check_jose_header (SPEC §13)."""
    if not isinstance(header, dict):
        return "header_not_object"
    if "crit" in header:
        return "crit_not_understood"
    if "alg" not in header:
        return "alg_missing"
    if not isinstance(header["alg"], str):
        return "alg_not_string"
    if header["alg"] not in ALG_KEY:
        return "alg_not_allowed"
    if "typ" not in header:
        return "typ_missing"
    if not isinstance(header["typ"], str):
        return "typ_not_string"
    if _media_type(header["typ"]) != _media_type(expected_typ):
        return "typ_mismatch"
    return None


class _NoBackend(Exception):
    pass


_PRIVATE_JWK_MEMBERS = ("d", "p", "q", "dp", "dq", "qi", "oth", "k")


def _issuer_key(key: Any):
    """("Ed25519", standard-base64 raw key) or ("P-256", cryptography public key) or (other kind, None). `key` is the
    standard base64 of a raw Ed25519 key (as before 0.12.0), a PEM SubjectPublicKeyInfo, or a JWK (RFC 7517) of kty
    OKP/Ed25519 or EC/P-256. A JWK's `use` other than "sig", or `key_ops` without "verify", makes it unusable (RFC 7517
    §4.2, §4.3); its `alg`, when present, must be the header's (checked by the caller); a JWK holding a private or
    symmetric key member (d, p, q, dp, dq, qi, oth, k) is refused (0.14.1); other members are ignored, as RFC 7517 §4
    says."""
    if isinstance(key, dict):
        if any(m in key for m in _PRIVATE_JWK_MEMBERS):   # 0.14.1: a private key is refused, its members not repeated
            raise _Reject("a JWK with a private or symmetric key member (RFC 7518 §6.2.2, §6.3.2, §6.4.1; "
                             "RFC 8037 §2) is not a public key")   # the issuer's, or the holder's in cnf
        kty, crv = key.get("kty"), key.get("crv")
        if ("use" in key and key["use"] != "sig") or ("key_ops" in key and (not isinstance(key["key_ops"], list)
                                                                            or "verify" not in key["key_ops"])):
            return "unusable", None
        if kty == "OKP" and crv == "Ed25519":
            x = _b64u_dec(key.get("x"))
            if len(x) != 32:
                raise ValueError("Ed25519 JWK: x is not 32 bytes")
            return "Ed25519", base64.b64encode(x).decode()
        if kty == "EC" and crv == "P-256":
            x, y = _b64u_dec(key.get("x")), _b64u_dec(key.get("y"))
            if len(x) != 32 or len(y) != 32:
                raise ValueError("P-256 JWK: x and y are 32 bytes each (RFC 7518 §6.2.1.2)")
            try:
                from cryptography.hazmat.primitives.asymmetric import ec
            except ImportError as e:
                raise _NoBackend from e
            pub = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"),
                                                ec.SECP256R1()).public_key()   # ValueError when not on the curve
            return "P-256", pub
        return f"{kty}/{crv}", None
    if isinstance(key, str) and key.lstrip().startswith("-----BEGIN PUBLIC KEY-----"):
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import ec, ed25519
        except ImportError as e:
            raise _NoBackend from e
        pub = serialization.load_pem_public_key(key.encode("ascii"))
        if isinstance(pub, ed25519.Ed25519PublicKey):
            raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            return "Ed25519", base64.b64encode(raw).decode()
        if isinstance(pub, ec.EllipticCurvePublicKey):
            return ("P-256", pub) if pub.curve.name == "secp256r1" else (pub.curve.name, None)
        return type(pub).__name__, None
    if isinstance(key, str):
        return "Ed25519", key
    raise TypeError("issuer key: a base64 Ed25519 key, a PEM public key or a JWK")


def _es256_ok(pub, raw_sig: bytes, signing_input: bytes) -> bool:
    """RFC 7518 §3.4: the JWS signature is R || S, 32 bytes each"""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    if len(raw_sig) != 64:
        return False
    try:
        pub.verify(encode_dss_signature(int.from_bytes(raw_sig[:32], "big"), int.from_bytes(raw_sig[32:], "big")),
                   signing_input, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_dec(s: str) -> bytes:
    """Strict BASE64URL (RFC 7515 §2, used by RFC 9901): URL alphabet, no '=' padding, no whitespace, canonical.
    audit V2 #3 (30/09/2026): spaces, newlines and '==' in the signature segment were accepted."""
    if not isinstance(s, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", s) or len(s) % 4 == 1:
        raise ValueError("not strict base64url (RFC 7515)")
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if _b64u(raw) != s:
        raise ValueError("non-canonical base64url (RFC 7515)")
    return raw


def _disclosure(salt: str, name: str, value: Any) -> str:
    payload = json.dumps([salt, name, value], separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8")
    return _b64u(payload)


def _digest(disclosure: str) -> str:
    return _b64u(hashlib.sha256(disclosure.encode("ascii")).digest())


def _raw_sig(identity: Identity, signing_input: bytes) -> bytes:
    # Identity.sign returns standard-base64 of the raw Ed25519 signature
    return base64.b64decode(identity.sign(signing_input))


def _names_ok(node: Any) -> None:
    """Every object key in what issue() signs is a string (JSON would turn 1 / True / None into "1" / "true" / "null",
    and a name check on Python objects would miss the clash; RFC 7519 §4: claim names unique) and never _sd, ... or
    _sd_alg, which RFC 9901 reserves (§4.1 item 7, §4.1.1, §4.2.1). Raises ValueError on a refused name; a circular
    structure is a RecursionError. Claim values are not checked here: an exp that is not a number is signed, and verify()
    rejects the token only when that exp is in the processed payload (in clear, or in a presented Disclosure)."""
    if isinstance(node, dict):
        for k, v in node.items():
            if not isinstance(k, str) or k in ("_sd", "...", "_sd_alg"):
                raise ValueError(f"name {k!r} is not allowed in an issued SD-JWT (RFC 9901 §4.1, RFC 7519 §4)")
            _names_ok(v)
    elif isinstance(node, (list, tuple)):
        for v in node:
            _names_ok(v)


def issue(claims: Dict[str, Any], identity: Identity,
          plain_claims: Optional[Dict[str, Any]] = None) -> str:
    """Issue an SD-JWT. Every entry in `claims` is selectively disclosable; entries
    in `plain_claims` (e.g. iss, iat) travel in clear in the signed payload."""
    plain = dict(plain_claims or {})
    _names_ok(plain); _names_ok(list(claims.values()) if isinstance(claims, dict) else claims)
    for name in claims:   # §4.2.1: a claim name is a string, never _sd / ... or a permanently disclosed claim (NEMESIS V2 N6)
        if not isinstance(name, str) or name in ("_sd", "...", "_sd_alg") or name in plain:
            rule = "§4.1.1: _sd_alg stays at the top level, in clear" if name == "_sd_alg" else "§4.2.1"
            raise ValueError(f"claim name {name!r} cannot be selectively disclosed (RFC 9901 {rule})")
        if name in SD_JWT_VC_IN_CLEAR:   # issue() writes typ dc+sd-jwt: an SD-JWT VC
            raise ValueError(f"claim name {name!r} cannot be selectively disclosed in an SD-JWT VC (SD-JWT VC -28 §2.2.2.3)")
    cnf = plain.get("cnf")
    if isinstance(cnf, dict) and isinstance(cnf.get("jwk"), dict) and any(m in cnf["jwk"] for m in _PRIVATE_JWK_MEMBERS):
        raise ValueError("cnf.jwk holds a private or symmetric key member: the holder's public key goes there "
                         "(RFC 7800 §3.2), and verify() refuses it")   # not repeated (0.14.1)
    json.dumps([claims, plain], allow_nan=False)   # NaN / Infinity are not JSON (RFC 8259): ValueError
    disclosures: List[str] = []
    digests: List[str] = []
    for name, value in claims.items():
        d = _disclosure(secrets.token_urlsafe(16), name, value)
        disclosures.append(d)
        digests.append(_digest(d))
    body: Dict[str, Any] = dict(plain_claims or {})
    body["_sd"] = sorted(digests)          # sorted: no ordering leak
    body["_sd_alg"] = SD_ALG
    header = {"alg": "EdDSA", "typ": JWS_TYP}
    signing_input = (_b64u(json.dumps(header, separators=(",", ":")).encode())
                     + "." + _b64u(json.dumps(body, separators=(",", ":")).encode()))
    jws = signing_input + "." + _b64u(_raw_sig(identity, signing_input.encode("ascii")))
    return jws + "~" + "".join(d + "~" for d in disclosures)


def _split(sdjwt: str):
    parts = sdjwt.split("~")
    jws = parts[0]
    disclosures = [p for p in parts[1:] if p]   # trailing '~' -> empty tail dropped
    return jws, disclosures


def present(sdjwt: str, disclose: List[str]) -> str:
    """Holder-side selective disclosure: keep only the disclosures for the named
    claims, drop the rest. The JWS is unchanged (still issuer-signed)."""
    jws, disclosures = _split(sdjwt)
    keep = []
    for d in disclosures:
        name = loads_bounded(_b64u_dec(d).decode("utf-8"))[1]
        if name in disclose:
            keep.append(d)
    return jws + "~" + "".join(d + "~" for d in keep)


def verify(sdjwt: str, issuer_public_key_b64: Any = None, now: Optional[float] = None,
           expected_typ: str = JWS_TYP, require_key_binding: Optional[bool] = None,
           expected_aud: Optional[str] = None, expected_nonce: Optional[str] = None,
           kb_max_age: int = KB_MAX_AGE, kb_clock_skew: int = KB_CLOCK_SKEW,
           x5c_trust_anchors: Optional[str] = None) -> Dict[str, Any]:
    """Verify an SD-JWT per RFC 9901 §7.1 and return {verified, header, plain_claims, disclosed_claims,
    undisclosed_digests, processed_payload}. `verified` is True only if every step holds: the JOSE header
    (check_jose_header: no `crit`, `alg` ES256, Ed25519 or EdDSA, never "none"; `typ` equal to `expected_typ`, by default
    "dc+sd-jwt" of SD-JWT VC -28 §2.2.1, compared as RFC 7515 §4.1.9 says; since 0.12.0, before which only EdDSA was
    accepted and `typ` not read), the issuer key of the kind the algorithm names (ALG_KEY: a P-384 key under ES256 is
    refused; `issuer_public_key_b64` is the base64 of a raw Ed25519 key as before, a PEM public key or a JWK) and its
    signature, `_sd_alg` sha-256 (the default when absent, §4.1.1), every Disclosure of the right
    shape and referenced exactly once (recursively, in objects and array elements), no claim name `_sd` / `...` or one
    already present at that level, no digest seen twice, and `exp` / `nbf` when present (at `now`, default the clock).
    Format rules of §4.2.1 / §4.2.4.1 are enforced too: a salt is a string, an `_sd` key refers to an array of strings.
    Any failure rejects the whole SD-JWT, never just the Disclosure (§7.1: «If any step fails, the SD-JWT is not valid»).
    A malformed token is a verdict, never a traceback.
    Key Binding (RFC 9901 §4.3, §7.3; 0.12.0): `require_key_binding` is the verifier's policy (§7.3 step 1: never decided
    by whether a KB-JWT came). None, the default, means: required when the processed payload carries `cnf` (OpenID4VC
    HAIP 1.0 §6.1.1.1: a credential with holder binding is presented with a KB-JWT) or when the caller gives
    `expected_aud` or `expected_nonce` (0.14.0: the caller's policy asks for a check they only make sense in), not
    required otherwise; with the
    SD-JWT VC `typ`, a presented Disclosure of a claim SD-JWT VC -28 §2.2.2.3 keeps in clear (SD_JWT_VC_IN_CLEAR: cnf,
    exp, nbf, ...) or of one of their subclaims is a reject, and one the holder withholds cannot be seen here. Required
    and absent → rejected (step 2). Required: the holder key is `cnf.jwk` (RFC 7800 §3.2; P-256 or Ed25519, bound to the
    KB-JWT's `alg` as for the issuer), the KB-JWT header passes check_jose_header with `typ` "kb+jwt", its signature
    verifies, `iat` lies in [now - kb_max_age, now + kb_clock_skew], `aud` equals `expected_aud` and `nonce` equals
    `expected_nonce` (with require_key_binding=True both are required arguments, ValueError otherwise; when Key Binding
    is required by `cnf` and they were not given, the presentation is rejected with that reason), `sd_hash` is the sha-256 of the SD-JWT part as
    presented (§4.3.1), `exp`/`nbf` hold when present (step 5.h). Not required and a KB-JWT given → rejected (declared:
    a KB-JWT is never accepted unchecked). The result carries `key_binding`: "verified" or "not_required", and
    `reserved_names_in_clear` ({name: count}; 0.12.0) when the payload holds a `...` key that conveys no digest or an
    `_sd_alg` below the top level — RFC 9901 §4.1 item 7 and §4.1.1 forbid them to the issuer, §7.1 names no rejection.
    Issuer key from the header (0.16.0; HAIP 1.0 §6.1.1, SD-JWT VC -28 §2.5): `x5c_trust_anchors`, the path of a PEM file
    of CA certificates, in place of `issuer_public_key_b64` (one of the two, ValueError otherwise: the caller's policy
    picks the mechanism, never the token). See _x5c_key; the result carries `issuer_certificate`.
    Left to the caller or not implemented: that the key belongs to the Issuer (step 2.c), which is the caller's choice
    of `issuer_public_key_b64` or of the anchors; `aud` and which
    validity claims of the credential are required (step 6, §9.7); the SD-JWT VC claims `vct` and `status`. Stricter than §7.1, and declared: the same Disclosure presented twice
    is a reject. ES256 needs the `cryptography` package: without it, an ES256 token is `verified: None` (not checked
    here), never False."""
    if not isinstance(expected_typ, str) or not expected_typ:
        raise ValueError("expected_typ: a non-empty string")
    if require_key_binding not in (None, True, False):
        raise ValueError("require_key_binding: None, True or False")
    for name, v in (("expected_aud", expected_aud), ("expected_nonce", expected_nonce)):
        if v is not None and (not isinstance(v, str) or not v):
            raise ValueError(f"{name}: a non-empty string")
    for name, v in (("kb_max_age", kb_max_age), ("kb_clock_skew", kb_clock_skew)):
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise ValueError(f"{name}: a non-negative integer of seconds")
    if require_key_binding is True and (expected_aud is None or expected_nonce is None):
        raise ValueError("require_key_binding=True needs expected_aud and expected_nonce (RFC 9901 §7.3 step 5.f)")
    if (issuer_public_key_b64 is None) == (x5c_trust_anchors is None):
        raise ValueError("one of issuer_public_key_b64 and x5c_trust_anchors")
    if x5c_trust_anchors is not None:
        x5c_trust_anchors = os.fspath(x5c_trust_anchors)
        with open(x5c_trust_anchors, "rb") as f:      # the caller's file: not readable is an error here, not a verdict
            if b"-----BEGIN " not in f.read():
                raise ValueError("x5c_trust_anchors: no PEM certificate in the file")
    kb = {"required": require_key_binding, "aud": expected_aud, "nonce": expected_nonce,
          "max_age": kb_max_age, "skew": kb_clock_skew}
    try:
        return _verify(sdjwt, issuer_public_key_b64, now, expected_typ, kb, x5c_trust_anchors)
    except _Reject as e:
        return {"verified": False, "error": str(e), "disclosed_claims": {}}
    except _NoBackend:
        return {"verified": None, "error": "ES256, a PEM key or x5c needs the cryptography package: not checked here",
                "disclosed_claims": {}}
    except CheckNotRun as e:
        return {"verified": None, "error": f"the x5c chain was not checked here: {e}", "disclosed_claims": {}}
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError) as e:
        # a malformed token is a verdict, never a traceback (audit V2 #4, 30/09/2026)
        return {"verified": False, "error": f"malformed SD-JWT: {type(e).__name__}", "disclosed_claims": {}}


class _Reject(Exception):
    pass


def _x5c_key(x5c: Any, anchors: str, now: float):
    """(issuer public key as PEM, facts of its certificate) from the `x5c` header (RFC 7515 §4.1.6), or _Reject. The first
    certificate holds the key; each following one certifies the one before it; the chain is checked by `openssl verify` at
    `now` (RFC 5280) up to a certificate of `anchors`, which alone are trusted (an intermediate CA given there ends the
    chain), with no MD5 or SHA-1 link and (0.18.0) no key that is not admitted on the day of `now`; the first is not self-signed (HAIP 1.0 §6.1.1) and its keyUsage, when present,
    allows digitalSignature (RFC 5280 §4.2.1.3). Reported, not refused: the anchor itself in x5c (HAIP forbids it to the
    issuer) and an `iss` the certificate does not name (SD-JWT VC -28 §2.5: the Issuer is the subject of the certificate,
    `iss` is not authenticated), and the certificate's extendedKeyUsage, for which neither HAIP nor SD-JWT VC names a purpose:
    RFC 5280 §4.2.1.12 leaves it to the caller's policy. Not checked: revocation."""
    if not isinstance(x5c, list) or not 1 <= len(x5c) <= X5C_MAX or not all(isinstance(c, str) for c in x5c):
        raise _Reject(f"x5c: an array of 1 to {X5C_MAX} strings (RFC 7515 §4.1.6)")
    try:
        from cryptography import x509
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives import serialization
    except ImportError as e:
        raise _NoBackend from e
    try:
        ders = [base64.b64decode(c, validate=True) for c in x5c]         # standard base64, not base64url
        certs = [x509.load_der_x509_certificate(d) for d in ders]
        leaf = certs[0]
        extensions = leaf.extensions
        pem = leaf.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        subject = leaf.subject.rfc4514_string()
    except Exception as e:  # noqa: BLE001 - whatever the parser says of the token's certificate is a refusal
        raise _Reject(f"x5c: not a list of X.509 certificates in base64 DER ({type(e).__name__})") from None

    def issued(child, parent) -> bool:
        try:
            child.verify_directly_issued_by(parent)
            return True
        except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm):
            return False
    if issued(leaf, leaf):
        raise _Reject("x5c: the signing certificate is self-signed (HAIP 1.0 §6.1.1)")
    if not all(issued(a, b) for a, b in zip(certs, certs[1:])):
        raise _Reject("x5c: a certificate does not certify the one before it (RFC 7515 §4.1.6)")
    try:
        if not extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature:
            raise _Reject("x5c: keyUsage of the signing certificate has no digitalSignature (RFC 5280 §4.2.1.3)")
    except x509.ExtensionNotFound:
        pass
    day = day_of(now)
    problems = [key_problem(der, day) for der in ders]   # 0.18.0: every key of the path, rule 6 of the common core
    weak = [p for p in problems if p]
    if problems[0]:
        raise _Reject(left_out("x5c: the signing certificate's key is refused", day, weak))
    exe = _openssl_exe()
    if exe is None:
        raise _not_run("cannot run openssl here", OSError("openssl is not on PATH"))
    with openssl_folder() as d:
        def write(path, data):
            with open(path, "wb") as f:
                f.write(data)
        first, rest = os.path.join(d, "leaf.pem"), os.path.join(d, "rest.pem")
        pems = [c.public_bytes(serialization.Encoding.PEM) for c, p in zip(certs, problems) if not p]
        given_anchors = anchors
        anchors = nearby(exe, anchors, ders, b"", os.path.join(d, "near.pem"), 15, _run_openssl, write)
        some, left = admitted(exe, anchors, day, os.path.join(d, "admitted.pem"), 15, _run_openssl, write)
        left += weak
        if some is None:
            raise _Reject(left_out("x5c: no trust anchor to use", day, left))
        anchors = some
        write(first, pems[0])
        opts = ["-partial_chain", "-attime", str(int(now))]
        if pems[1:]:
            write(rest, b"".join(pems[1:]))
            opts += ["-untrusted", rest]

        def chain(ca_file) -> bool:
            return _run_openssl([exe, "verify"] + LOOSE + ["-CAfile", ca_file, "-no-CApath", "-no-CAstore"] + opts
                                + [first], capture_output=True, timeout=15).returncode == 0
        if not chain(anchors):
            some = anchors_above(exe, first, anchors, opts, d, 15, _run_openssl, write)   # two anchors of one name
            if some is None or not chain(some):
                raise _Reject(left_out("x5c: no valid chain to a trust anchor given, at this time (RFC 5280 §6)", day, left))
    with open(given_anchors, "rb") as f:
        given = re.sub(rb"\s", b"", f.read())
    try:
        uris = extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
            x509.UniformResourceIdentifier)
    except x509.ExtensionNotFound:
        uris = []
    try:
        usage = [o.dotted_string for o in extensions.get_extension_for_class(x509.ExtendedKeyUsage).value]
    except x509.ExtensionNotFound:
        usage = None
    return pem, {"subject": subject, "sha256": hashlib.sha256(ders[0]).hexdigest(), "san_uris": uris,
                 "trust_anchor_in_x5c": any(base64.b64encode(x) in given for x in ders), "extended_key_usage": usage, "revocation": "not checked"}


def _loads(raw: bytes) -> Any:
    def _no_constant(c):   # NaN / Infinity are not JSON (RFC 8259); a signed `exp: NaN` would never expire (NEMESIS V2 Q4)
        raise ValueError(f"non-standard JSON constant {c}")
    return loads_bounded(raw.decode("utf-8"), parse_constant=_no_constant)


def _verify(sdjwt: str, issuer_public_key_b64: Any, now: Optional[float], expected_typ: str,
            kbp: Dict[str, Any], anchors: Optional[str] = None) -> Dict[str, Any]:
    if not isinstance(sdjwt, str):
        raise TypeError("SD-JWT is not a string")
    if "~" not in sdjwt:
        raise _Reject("not an SD-JWT: no '~'")
    cut = sdjwt.rindex("~") + 1
    sdjwt, kb_jwt = sdjwt[:cut], (sdjwt[cut:] or None)      # §7.3 step 3: the SD-JWT part and the KB-JWT, if any
    parts = sdjwt.split("~")
    jws, disclosures = parts[0], parts[1:-1]
    if any(d == "" for d in disclosures):
        raise _Reject("empty Disclosure")
    try:
        h_b64, p_b64, sig_b64 = jws.split(".")
    except ValueError:
        return {"verified": False, "error": "malformed JWS", "disclosed_claims": {}}
    header = _loads(_b64u_dec(h_b64))
    why = check_jose_header(header, expected_typ)
    if why is not None:
        raise _Reject(f"JOSE header: {why} (step 2.a; SD-JWT VC -28 §2.2.1; RFC 7515 §4.1.9, §4.1.11)")
    alg = header["alg"]
    certificate = None
    if anchors is not None:
        if "x5c" not in header:
            raise _Reject("the header has no x5c (HAIP 1.0 §6.1.1)")
        issuer_public_key_b64, certificate = _x5c_key(header["x5c"], anchors, time.time() if now is None else now)
    if isinstance(issuer_public_key_b64, dict) and "alg" in issuer_public_key_b64 and issuer_public_key_b64["alg"] != alg:
        raise _Reject(f"the issuer JWK is for alg {issuer_public_key_b64['alg']!r}, the header says {alg!r} (RFC 7517 §4.4)")
    kind, key = _issuer_key(issuer_public_key_b64)
    if kind != ALG_KEY[alg] or key is None:
        raise _Reject(f"alg {alg} verifies with a {ALG_KEY[alg]} key, not {kind} (RFC 7518 §3.4, RFC 9864)")
    signing_input = (h_b64 + "." + p_b64).encode("ascii")
    raw_sig = _b64u_dec(sig_b64)
    ok = _es256_ok(key, raw_sig, signing_input) if kind == "P-256" else \
        verify_signature(key, base64.b64encode(raw_sig).decode(), signing_input)
    if not ok:
        return {"verified": False, "error": "issuer signature invalid", "header": header, "disclosed_claims": {}}
    body = _loads(_b64u_dec(p_b64))
    if not isinstance(body, dict):
        raise _Reject("payload is not a JSON object")
    if body.get("_sd_alg", SD_ALG) != SD_ALG:
        raise _Reject("_sd_alg not understood (step 2.d: only sha-256)")
    by_digest: Dict[str, str] = {}
    for d in disclosures:
        dg = _digest(d)
        if dg in by_digest:
            raise _Reject("the same Disclosure is presented twice")
        by_digest[dg] = d
    seen: set = set()
    used: set = set()
    vc = _media_type(expected_typ) == _media_type(JWS_TYP)   # an SD-JWT VC: §2.2.2.3 applies

    def _in_clear_only(node: Any) -> None:     # "including any of their subclaims": no _sd, no array element digest
        if isinstance(node, dict):
            if "_sd" in node:
                raise _Reject("a subclaim of a claim SD-JWT VC -28 §2.2.2.3 keeps in clear is selectively disclosable")
            for v in node.values():
                _in_clear_only(v)
        elif isinstance(node, list):
            for el in node:
                if isinstance(el, dict) and len(el) == 1 and "..." in el:
                    raise _Reject("a subclaim of a claim SD-JWT VC -28 §2.2.2.3 keeps in clear is selectively disclosable")
                _in_clear_only(el)

    def _take(dg: str, n: int) -> List[Any]:
        if dg in seen:
            raise _Reject("digest encountered more than once (step 4)")
        seen.add(dg)
        if dg not in by_digest:
            return []
        used.add(dg)
        content = _loads(_b64u_dec(by_digest[dg]))
        if not isinstance(content, list) or len(content) != n:
            raise _Reject(f"Disclosure is not a JSON array of {n} elements (step 3.c.{'ii' if n == 3 else 'iii'}.1)")
        if not isinstance(content[0], str):
            raise _Reject("Disclosure salt is not a string (§4.2.1)")
        return content

    reserved: list = []

    def _process(node: Any) -> Any:
        if isinstance(node, dict):
            if "_sd" in node and not (isinstance(node["_sd"], list) and all(isinstance(x, str) for x in node["_sd"])):
                raise _Reject("_sd is not an array of strings")
            out = {}
            for k, v in node.items():      # a loop, not a comprehension: on Python < 3.12 a comprehension is a call of its
                # RFC 9901 §4.1 item 7 forbids the ISSUER a `...` claim that conveys no digest, and §4.1.1 a nested
                # `_sd_alg`; the VERIFIER's steps (§7.1 step 3.b) only define what an embedded digest is — an `_sd`
                # array of strings, or an array element that is an object with the one key `...` referring to a string
                # — and name no rejection for another `...` key or a nested `_sd_alg`: they stay in the processed
                # payload as the steps leave them (step 3.f removes the top-level `_sd_alg` only). Kept so, and since
                # 0.12.0 named in the result (`reserved_names_in_clear`) instead of passing unremarked.
                if k == "..." or (k == "_sd_alg" and node is not body):
                    reserved.append(k)
                if k != "_sd":             # own, two frames per level, and 498 object levels (inside the 512 bound) raised
                    out[k] = _process(v)   # RecursionError on 3.9/3.11 while 3.13/3.14 verified them (0.11.1 review)
            for dg in node.get("_sd", []):
                c = _take(dg, 3)
                if not c:
                    continue                                   # step 3.c.i: no Disclosure, digest ignored
                name, value = c[1], c[2]
                if not isinstance(name, str):
                    raise _Reject("claim name is not a string (§4.2.1)")
                if name in ("_sd", "..."):
                    raise _Reject("claim name is _sd or ... (step 3.c.ii.2)")
                if name in out:
                    raise _Reject("claim name already exists at that level (step 3.c.ii.3)")
                if vc and node is body and name in SD_JWT_VC_IN_CLEAR:
                    raise _Reject(f"claim {name!r} in a Disclosure: SD-JWT VC -28 §2.2.2.3 keeps it in clear (a holder "
                                  "could withhold it)")
                out[name] = _process(value)
            return out
        if isinstance(node, list):
            res = []
            for el in node:
                if isinstance(el, dict) and len(el) == 1 and "..." in el and isinstance(el["..."], str):
                    c = _take(el["..."], 2)
                    if c:
                        res.append(_process(c[1]))             # step 3.d: elements without a Disclosure are removed
                else:
                    res.append(_process(el))
            return res
        return node

    if vc:
        for name in SD_JWT_VC_IN_CLEAR:
            if name in body:
                _in_clear_only(body[name])
    processed = _process(body)
    if set(by_digest) - used:
        raise _Reject("a Disclosure is not referenced by any digest (step 5)")
    processed.pop("_sd_alg", None)
    t = time.time() if now is None else now
    for claim, bad in (("exp", lambda v: t >= v), ("nbf", lambda v: t < v)):
        if claim in processed:
            v = processed[claim]
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
                raise _Reject(f"{claim} is not a finite number")   # 1e400 parses to inf: a token that would never expire
            if bad(v):
                raise _Reject(f"{claim} check failed (step 6)")
    # §7.3 step 1 (the verifier's policy, never whether a KB-JWT came), HAIP §6.1.1.1. 0.14.0 (Decision 5): with
    # require_key_binding=None, an expected_aud or expected_nonce given is the caller's policy asking for Key Binding, so
    # it is required (until 0.13.0 both were ignored on a credential without cnf: verified True, "not_required")
    asked = kbp["aud"] is not None or kbp["nonce"] is not None
    required = ("cnf" in processed or asked) if kbp["required"] is None else kbp["required"]
    if not required and kb_jwt is not None:
        raise _Reject("a KB-JWT was presented but Key Binding is not required by this call: it is not accepted unchecked")
    if required and kb_jwt is None:
        raise _Reject("Key Binding is required and the presentation has no KB-JWT (RFC 9901 §7.3 step 2; "
                      "HAIP 1.0 §6.1.1.1 when the credential carries cnf)")
    if required:
        if kbp["aud"] is None or kbp["nonce"] is None:
            raise _Reject("Key Binding is required (the credential carries cnf, or the caller gave one of expected_aud "
                          "and expected_nonce) and the caller gave no expected_aud and expected_nonce to check it against "
                          "(RFC 9901 §7.3 step 5.f)")
        _check_kb(kb_jwt, processed, sdjwt, t, kbp)
    top_sd = body.get("_sd", [])
    disclosed = {k: v for k, v in processed.items() if k not in body}
    plain = {k: v for k, v in body.items() if k not in ("_sd", "_sd_alg")}
    out = {"verified": True, "header": header, "plain_claims": plain, "disclosed_claims": disclosed,
           "undisclosed_digests": sorted(set(top_sd) - used), "processed_payload": processed,
           "key_binding": "verified" if required else "not_required"}
    if certificate is not None:
        uris = certificate.pop("san_uris")
        certificate["iss_in_san_uri"] = processed["iss"] in uris if "iss" in processed else None
        out["issuer_certificate"] = certificate
    if reserved:   # only when there is one: the result of every other SD-JWT is what it was
        out["reserved_names_in_clear"] = {k: reserved.count(k) for k in sorted(set(reserved))}
    return out


def _check_kb(kb_jwt: str, processed: Dict[str, Any], sd_part: str, t: float, kbp: Dict[str, Any]) -> None:
    """RFC 9901 §7.3 step 5 on the KB-JWT; _Reject on the first step that fails."""
    cnf = processed.get("cnf")
    if not isinstance(cnf, dict) or not isinstance(cnf.get("jwk"), dict):
        raise _Reject("Key Binding: the holder key is not a cnf.jwk object (step 5.a; RFC 7800 §3.2)")
    try:
        h_b64, p_b64, sig_b64 = kb_jwt.split(".")
    except ValueError:
        raise _Reject("Key Binding: the KB-JWT is not a compact JWS of three parts") from None
    header, payload = _loads(_b64u_dec(h_b64)), _loads(_b64u_dec(p_b64))
    why = check_jose_header(header, KB_TYP)
    if why is not None:
        raise _Reject(f"Key Binding: KB-JWT header: {why} (steps 5.b, 5.d; RFC 9901 §4.3)")
    jwk = cnf["jwk"]
    if "alg" in jwk and jwk["alg"] != header["alg"]:
        raise _Reject(f"Key Binding: cnf.jwk is for alg {jwk['alg']!r}, the KB-JWT says {header['alg']!r}")
    kind, key = _issuer_key(jwk)
    if kind != ALG_KEY[header["alg"]] or key is None:
        raise _Reject(f"Key Binding: alg {header['alg']} verifies with a {ALG_KEY[header['alg']]} key, not {kind}")
    signing_input, raw_sig = (h_b64 + "." + p_b64).encode("ascii"), _b64u_dec(sig_b64)
    ok = _es256_ok(key, raw_sig, signing_input) if kind == "P-256" else \
        verify_signature(key, base64.b64encode(raw_sig).decode(), signing_input)
    if not ok:
        raise _Reject("Key Binding: the KB-JWT signature does not verify with cnf.jwk (step 5.c)")
    if not isinstance(payload, dict):
        raise _Reject("Key Binding: the KB-JWT payload is not a JSON object")
    for claim in ("iat", "aud", "nonce", "sd_hash"):
        if claim not in payload:
            raise _Reject(f"Key Binding: {claim} missing (RFC 9901 §4.3)")
    iat = payload["iat"]
    if isinstance(iat, bool) or not isinstance(iat, (int, float)) or not math.isfinite(iat):
        raise _Reject("Key Binding: iat is not a finite number (RFC 7519 §2 NumericDate)")
    if not (t - kbp["max_age"] <= iat <= t + kbp["skew"]):
        raise _Reject(f"Key Binding: iat outside [now - {kbp['max_age']} s, now + {kbp['skew']} s] (step 5.e)")
    if payload["aud"] != kbp["aud"]:
        raise _Reject("Key Binding: aud is not the expected audience (step 5.f; a single string, RFC 9901 §4.3)")
    if payload["nonce"] != kbp["nonce"]:
        raise _Reject("Key Binding: nonce is not the expected nonce (step 5.f)")
    if payload["sd_hash"] != _b64u(hashlib.sha256(sd_part.encode("ascii")).digest()):
        raise _Reject("Key Binding: sd_hash is not the digest of the presented SD-JWT (step 5.g; §4.3.1)")
    for claim, bad in (("exp", lambda v: t >= v), ("nbf", lambda v: t < v)):   # step 5.h: a valid JWT (RFC 7519 §4.1.4/5)
        if claim in payload:
            v = payload[claim]
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or bad(v):
                raise _Reject(f"Key Binding: KB-JWT {claim} not valid (step 5.h)")
