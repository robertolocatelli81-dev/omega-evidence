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
omega_evidence.interop.sigstore — read a sigstore bundle and verify OFFLINE what can be verified offline (0.12.0).

Format: sigstore protobuf-specs v0.5.2, `Bundle` in its JSON form (protos/sigstore_bundle.proto, sigstore_common.proto,
sigstore_rekor.proto), media types application/vnd.dev.sigstore.bundle.v0.3+json and
application/vnd.dev.sigstore.bundle+json;version=0.1 / 0.2 / 0.3 — the four the proto says clients must accept. GitHub
artifact attestations (`gh api repos/<o>/<r>/attestations/<digest>`, the `bundle` member) are such bundles.

What is VERIFIED here, each reported in `checks`:
  * signature   — the DSSE envelope (exactly one signature, as the proto requires; PAE, interop.dsse) or the message
                  signature, with the key of the bundle's leaf certificate (or the caller's `public_key`): Ed25519 (DSSE
                  only) or, as the Sigstore algorithm registry pairs them, ECDSA P-256 / SHA-256, P-384 / SHA-384,
                  P-521 / SHA-512 (the last two since 0.16.0). Another pair, as the P-384 / SHA-256 that protobuf-specs
                  deprecates, is not verified. An in-toto Statement v0.1 (npm's publish attestations) is refused, as
                  in-toto docs/validation.md says, and `not_verified` says so;
  * artifact    — when the caller gives the artifact (bytes) or its SHA-256: a DSSE statement must name that digest
                  among its subjects; a message signature must carry that digest and verify over it;
  * rfc3161[i]  — each RFC 3161 token, over the SHA-256 of the signature bytes, with timestamp.verify and the caller's
                  TSA anchors (`tsa_ca_file`, `tsa_untrusted`), at the token's genTime by default (sigstore's rule);
                  with `tsa_ca_file` given and no token in the bundle, the check `rfc3161` is made and is False
                  (0.14.0: the caller asked for a verified time and there is none);
  * signing_time_in_certificate — a verified token's genTime inside the leaf certificate's validity (the proto: "a
                  verifier MUST verify that the signature was computed at the time the certificate was valid").
                  genTime is read to the whole second: a fraction of a second is dropped, so a token made within
                  the second after notAfter counts as inside.

With `trusted_root` (a sigstore TrustedRoot, the content of a trusted_root.json the CALLER holds: this module never asks for
one) the checks of the Sigstore Client Spec sections 4.2 to 4.4 are made too. Read on 11 December 2026:
sigstore/architecture-docs 82f7d95 (client-spec.md, rekor-v2-spec.md), protobuf-specs 835da66 (sigstore_trustroot.proto,
sigstore_bundle.proto, sigstore_rekor.proto), C2SP 0364964 (signed-note.md, tlog-checkpoint.md), RFC 6962, RFC 9162.
  * rfc3161[i]  — as above, by a timestamp authority of the trusted root whose validFor holds the genTime and whose own
                  certificate signed the token (when its chain lists one);
  * tlog[i].inclusion_promise — the Signed Entry Timestamp of a Rekor v1 entry, by the entry's log, whose key's validFor
                  holds the integratedTime; only then is integratedTime a time. Required in a v0.1 bundle;
  * signing_time_in_certificate — EVERY verified time (genTime, integratedTime) in the leaf certificate's validity; False
                  when the bundle carries no time at all;
  * certificate_chain — RFC 5280 path validation with openssl at every verified time, to a certificate authority whose
                  validFor holds it; the leaf has extendedKeyUsage codeSigning and keyUsage digitalSignature;
  * sct         — every Signed Certificate Timestamp embedded in the leaf, by a CT log of the trusted root;
  * tlog[i].checkpoint, tlog[i].inclusion_proof — the signed tree head, by the entry's log under its name and key ID, and
                  the audit path from the entry to it. Required but in a v0.1 bundle;
  * tlog[i].body — the logged entry is about THIS bundle: same signature, same certificate (or key), same artifact, DSSE PAE
                  or payload. Read: hashedrekord 0.0.1 and 0.0.2 (Rekor v2), dsse 0.0.1, intoto 0.0.2;
  * tlog        — False when the trusted root lists transparency logs and the bundle has no entry. A trusted root without
                  transparency logs, or without CT logs (GitHub's own instance), asks for none: said in `not_verified`;
  * the result also says in `not_verified` when no artifact was given, and that the `log_index` and `integrated_time` of an
                  entry without a verified inclusion promise are only what the bundle declares (0.16.0);
  * identity    — with `identity`, the certificate's subjectAltName and OIDC issuer are EXACTLY those, and so each Fulcio
                  extension asked for. Without it `not_verified` says that WHO signed was not checked: anyone can
                  get a Fulcio certificate for an identity of their own.
A check openssl or a missing package does not let it make is None. Log keys: ECDSA P-256, P-384, P-521, Ed25519.

Without `trusted_root`, what is NOT verified, and always listed in `not_verified`: the leaf certificate's chain to Fulcio or to GitHub's
CA; the identity in the certificate (SAN, OIDC issuer, workflow, repository); the Rekor entries (inclusion proof,
checkpoint signature, inclusion promise / SET, that the entry's body matches); revocation; the valid_for window a
trusted root gives each timestamp authority (only the caller's TSA certificates are used); and, for a bundle with no
RFC 3161 token, the time of signing (it would come from the log entry). So `verified: True` means
"the signature, and the artifact and timestamps asked for, check out with the key in the bundle", NOT "sigstore
verified": anyone can make a self-signed certificate and a bundle that pass these checks. For that, give
`trusted_root` and `identity`.

Closed: the bundle is a protobuf message in its JSON form, whose parsers "should reject unknown fields by default"
(protobuf ProtoJSON format); so a field the proto does not define (at each level read), a field given twice (camelCase and proto name), a
oneof with two members, an x509CertificateChain in a v0.3 bundle (0.16.0),
a media type outside the four, a cosign "legacy" bundle (`base64Signature`) — each is an
`error` with its reason, `verified: False`, never ignored. A bundle given as text is also refused when one JSON object
names a member twice, holds NaN/Infinity or nests beyond 512 levels.
"""

from __future__ import annotations

import base64
import binascii
import datetime
import hashlib
import itertools
import json
import os
import re
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import dsse
from .. import _tsa_keyid, timestamp
from .._nucleo import ed25519_order
from ..ledger import loads_bounded

MEDIA_TYPES = {"application/vnd.dev.sigstore.bundle.v0.3+json": "0.3",
               "application/vnd.dev.sigstore.bundle+json;version=0.1": "0.1",
               "application/vnd.dev.sigstore.bundle+json;version=0.2": "0.2",
               "application/vnd.dev.sigstore.bundle+json;version=0.3": "0.3"}
NOT_VERIFIED = ("the leaf certificate's chain to Fulcio or to GitHub's CA (no trusted root is read here)",
                "the identity in the certificate (SAN, OIDC issuer, workflow, repository)",
                "the transparency log entries (Rekor inclusion proof, checkpoint, inclusion promise, entry body)",
                "revocation of any certificate",
                "the validity window (valid_for) that a trusted root gives each timestamp authority: an RFC 3161 "
                "token is checked against the caller's TSA certificates only (sigstore_trustroot.proto: clients "
                "MUST check timestamps against both valid_for and the certificate chain)")
NO_ARTIFACT = ("WHAT was signed: no artifact and no artifact_sha256 was given, so the digest in the bundle was not compared with "
               "that of any file")
NO_IDENTITY = ("WHO signed: no expected identity was given, so the one in the certificate (certificate.san, certificate.fulcio) was "
               "not compared with any — anyone can get a Fulcio certificate for an identity of their own (pass identity=)")
OLD_STATEMENT = ("the DSSE signature itself, neither right nor wrong: the statement is not an in-toto Statement v1, and "
                 "in-toto docs/validation.md says to reject any other (npm's publish attestations, for one, are Statement v0.1)")
_HASHES = {"SHA2_256": "sha256", "SHA2_384": "sha384", "SHA2_512": "sha512"}

# the JSON names of each message read here (proto3 JSON: lowerCamelCase, the proto name also accepted)
_FIELDS = {
    "Bundle": {"mediaType", "verificationMaterial", "messageSignature", "dsseEnvelope"},
    "VerificationMaterial": {"publicKey", "x509CertificateChain", "certificate", "tlogEntries",
                             "timestampVerificationData"},
    "TimestampVerificationData": {"rfc3161Timestamps"},
    "RFC3161SignedTimestamp": {"signedTimestamp"},
    "MessageSignature": {"messageDigest", "signature"},
    "HashOutput": {"algorithm", "digest"},
    "X509Certificate": {"rawBytes"},
    "X509CertificateChain": {"certificates"},
    "PublicKeyIdentifier": {"hint"},
    "Envelope": {"payload", "payloadType", "signatures"},
    "Signature": {"sig", "keyid"},
    "TransparencyLogEntry": {"logIndex", "logId", "kindVersion", "integratedTime", "inclusionPromise",
                             "inclusionProof", "canonicalizedBody"},
    "LogId": {"keyId"},
    "KindVersion": {"kind", "version"},
    "InclusionPromise": {"signedEntryTimestamp"},
    "InclusionProof": {"logIndex", "rootHash", "treeSize", "hashes", "checkpoint"},
    "Checkpoint": {"envelope"},
    # sigstore_trustroot.proto, sigstore_common.proto
    "TrustedRoot": {"mediaType", "tlogs", "certificateAuthorities", "ctlogs", "timestampAuthorities"},
    "TransparencyLogInstance": {"baseUrl", "hashAlgorithm", "publicKey", "logId", "checkpointKeyId", "operator"},
    "CertificateAuthority": {"subject", "uri", "certChain", "validFor", "operator"},
    "PublicKey": {"rawBytes", "keyDetails", "validFor"},
    "DistinguishedName": {"organization", "commonName"},
    "TimeRange": {"start", "end"},
}
TRUSTED_ROOT_MEDIA_TYPES = ("application/vnd.dev.sigstore.trustedroot.v0.2+json",
                            "application/vnd.dev.sigstore.trustedroot.v0.1+json",
                            "application/vnd.dev.sigstore.trustedroot+json;version=0.1")
_STRINGS = {"mediaType", "baseUrl", "hashAlgorithm", "keyDetails", "operator", "uri", "organization", "commonName"}
_LOG_KEYS = {"PKIX_ECDSA_P256_SHA_256": ("secp256r1", "SHA256"), "PKIX_ECDSA_P384_SHA_384": ("secp384r1", "SHA384"),
             "PKIX_ECDSA_P521_SHA_512": ("secp521r1", "SHA512"), "PKIX_ED25519": (None, None)}
_FULCIO = "1.3.6.1.4.1.57264.1."   # fulcio docs/oid-info.md
# bounds on what a bundle makes this module do, applied when a trusted root is given
_MAX_ENTRIES = 32                      # log entries, and RFC 3161 tokens (each runs openssl)
_MAX_CHECKPOINT = 256 * 1024           # signed-note: at least 16 signatures, "up to nearly 5kB in size" each
_MAX_TRUSTED_ROOT = 4 * 1024 * 1024    # the public ones are about 7 kB and 32 kB
_MAX_INSTANCES = 256                   # of each kind in a trusted root


class _Bad(ValueError):
    pass


class _NotHere(Exception):
    """a check that cannot be made here: None with its reason, never a verdict"""


def _no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise _Bad(f"member {k!r} given twice in one JSON object")
        out[k] = v
    return out


def _no_constant(c):
    raise _Bad(f"non-standard JSON constant {c}")


def _snake(name: str) -> str:
    return re.sub(r"[A-Z]", lambda m: "_" + m.group(0).lower(), name)


def _obj(v: Any, msg: str) -> Dict[str, Any]:
    """the members of one message, under their lowerCamelCase names; unknown or repeated names are refused. A null is a field
    that is not set (ProtoJSON)"""
    if not isinstance(v, dict):
        raise _Bad(f"{msg} is not a JSON object")
    known = _FIELDS[msg]
    by_snake = {_snake(k): k for k in known}
    out: Dict[str, Any] = {}
    for k, val in v.items():
        name = k if k in known else by_snake.get(k)
        if name is None:
            raise _Bad(f"unknown field {k!r} in {msg} (not in sigstore protobuf-specs v0.5.2)")
        if name in out:
            raise _Bad(f"field {name!r} given twice in {msg}")
        out[name] = val
    return {k: val for k, val in out.items() if val is not None}


def _bytes(v: Any, what: str) -> bytes:
    """proto3 JSON bytes: standard or URL-safe base64, padding optional"""
    if not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9+/_-]*={0,2}", v) or ("-" in v or "_" in v) and (
            "+" in v or "/" in v):
        raise _Bad(f"{what} is not base64")
    s = v.rstrip("=")
    if len(s) % 4 == 1:
        raise _Bad(f"{what} is not base64")
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_" if ("-" in s or "_" in s) else None,
                                validate=True)
    except (ValueError, binascii.Error):
        raise _Bad(f"{what} is not base64") from None


def _int(v: Any, what: str) -> int:
    """proto3 JSON int64: a number or a decimal string"""
    if isinstance(v, bool) or not isinstance(v, (int, str)):
        raise _Bad(f"{what} is not an integer")
    if isinstance(v, str):
        if not re.fullmatch(r"-?(0|[1-9][0-9]*)", v):
            raise _Bad(f"{what} is not an integer")
        try:
            v = int(v)
        except ValueError:   # more digits than Python converts (sys.set_int_max_str_digits)
            raise _Bad(f"{what} is not an integer") from None
    return v


def _pem(der: bytes) -> bytes:
    return b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"


def _cert_facts(der: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {"sha256": hashlib.sha256(der).hexdigest()}
    try:
        from cryptography import x509
    except ImportError:
        out["read"] = False
        return out
    try:
        c = x509.load_der_x509_certificate(der)
    except Exception as e:  # noqa: BLE001
        raise _Bad(f"leaf certificate is not a DER X.509 certificate: {type(e).__name__}") from None
    nb = getattr(c, "not_valid_before_utc", None) or c.not_valid_before.replace(tzinfo=datetime.timezone.utc)
    na = getattr(c, "not_valid_after_utc", None) or c.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    try:
        out.update(read=True, subject=c.subject.rfc4514_string(), issuer=c.issuer.rfc4514_string(),
                   not_before=int(nb.timestamp()), not_after=int(na.timestamp()))
    except Exception as e:  # noqa: BLE001 - the names are read only now
        raise _Bad(f"leaf certificate names are not read: {type(e).__name__}") from None
    try:
        san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        out["san"] = [str(n.value) for n in san]
    except x509.ExtensionNotFound:
        out["san"] = []
    except Exception as e:  # noqa: BLE001 - an extension given twice, or one that is not DER
        raise _Bad(f"leaf certificate extensions are not read: {type(e).__name__}") from None
    return out


def _loads(text: Any, what: str) -> Any:
    # a member name given twice in one object, NaN/Infinity and nesting beyond 512 are refused — Python's json.loads
    # keeps the LAST of two equal names and another parser the first, so the two would read two bundles
    try:
        return loads_bounded(bytes(text) if isinstance(text, bytearray) else text,
                             object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except _Bad:
        raise
    except UnicodeDecodeError:
        raise _Bad(f"{what} is not UTF-8") from None
    except (ValueError, RecursionError) as e:
        raise _Bad(f"{what} nesting exceeds 512" if str(e).startswith("json_too_deep") else f"{what} is not JSON") from None


def _parse(bundle: Any) -> Dict[str, Any]:
    if isinstance(bundle, (bytes, bytearray, str)):
        bundle = _loads(bundle, "bundle")
    if isinstance(bundle, dict) and "base64Signature" in bundle:
        raise _Bad("a cosign legacy bundle (base64Signature, rekorBundle) is not read here: only sigstore "
                   "protobuf-specs bundles")
    b = _obj(bundle, "Bundle")
    mt = b.get("mediaType")
    if not isinstance(mt, str) or mt not in MEDIA_TYPES:
        raise _Bad(f"mediaType {mt!r} is not a sigstore bundle media type read here ({', '.join(MEDIA_TYPES)})")
    if ("messageSignature" in b) == ("dsseEnvelope" in b):
        raise _Bad("a bundle carries exactly one of messageSignature and dsseEnvelope")
    if "verificationMaterial" not in b:
        raise _Bad("verificationMaterial missing")
    vm = _obj(b["verificationMaterial"], "VerificationMaterial")
    forms = [k for k in ("publicKey", "x509CertificateChain", "certificate") if k in vm]
    if len(forms) != 1:
        raise _Bad("verificationMaterial carries exactly one of publicKey, x509CertificateChain, certificate")
    if forms[0] == "x509CertificateChain" and MEDIA_TYPES[mt] == "0.3":
        raise _Bad("a v0.3 bundle carries one certificate, not x509CertificateChain (sigstore_bundle.proto)")
    p: Dict[str, Any] = {"media_type": mt, "bundle_version": MEDIA_TYPES[mt], "key_form": forms[0], "leaf_der": None,
                         "key_hint": None}
    if forms[0] == "certificate":
        p["leaf_der"] = _bytes(_obj(vm["certificate"], "X509Certificate").get("rawBytes"), "certificate.rawBytes")
    elif forms[0] == "x509CertificateChain":
        certs = _obj(vm["x509CertificateChain"], "X509CertificateChain").get("certificates")
        if not isinstance(certs, list) or not certs:
            raise _Bad("x509CertificateChain.certificates is empty")
        ders = [_bytes(_obj(c, "X509Certificate").get("rawBytes"), "certificates[].rawBytes") for c in certs]
        p["leaf_der"], p["chain_der"] = ders[0], ders[1:]
    else:
        hint = _obj(vm["publicKey"], "PublicKeyIdentifier").get("hint")
        if hint is not None and not isinstance(hint, str):
            raise _Bad("publicKey.hint is not a string")
        p["key_hint"] = hint
    tvd = _obj(vm.get("timestampVerificationData", {}), "TimestampVerificationData")
    toks = tvd.get("rfc3161Timestamps", [])
    if not isinstance(toks, list):
        raise _Bad("rfc3161Timestamps is not a list")
    p["tokens"] = []
    for t in toks:
        raw = _bytes(_obj(t, "RFC3161SignedTimestamp").get("signedTimestamp"), "signedTimestamp")
        p["tokens"].append(base64.standard_b64encode(raw).decode("ascii"))
    entries = vm.get("tlogEntries", [])
    if not isinstance(entries, list):
        raise _Bad("tlogEntries is not a list")
    p["tlog"], p["entries"] = [], []
    for e in entries:
        e = _obj(e, "TransparencyLogEntry")
        p["entries"].append(e)
        kv = _obj(e.get("kindVersion", {}), "KindVersion")
        lid = _obj(e.get("logId", {}), "LogId")
        if "inclusionPromise" in e:
            _bytes(_obj(e["inclusionPromise"], "InclusionPromise").get("signedEntryTimestamp"), "signedEntryTimestamp")
        if "inclusionProof" in e:
            ip = _obj(e["inclusionProof"], "InclusionProof")
            if "checkpoint" in ip:
                _obj(ip["checkpoint"], "Checkpoint")
        for f in ("kind", "version"):
            if not isinstance(kv.get(f), str):
                raise _Bad(f"kindVersion.{f} is not a string")
        p["tlog"].append({"log_index": _int(e.get("logIndex", 0), "logIndex"),   # proto3 JSON omits a 0
                          "log_id_hex": _bytes(lid.get("keyId"), "logId.keyId").hex(),
                          "kind": kv.get("kind"), "version": kv.get("version"),
                          "integrated_time": _int(e.get("integratedTime", 0), "integratedTime"),
                          "inclusion_proof": "inclusionProof" in e, "inclusion_promise": "inclusionPromise" in e,
                          "verified": None})
    if "dsseEnvelope" in b:
        env = _obj(b["dsseEnvelope"], "Envelope")
        sigs = env.get("signatures")
        if not isinstance(sigs, list) or len(sigs) != 1:
            raise _Bad("a DSSE envelope in a bundle MUST have exactly one signature (sigstore_bundle.proto)")
        sig = _obj(sigs[0], "Signature")
        p["content"] = "dsse"
        p["signature"] = _bytes(sig.get("sig"), "dsseEnvelope.signatures[0].sig")
        payload = _bytes(env.get("payload"), "dsseEnvelope.payload")
        # decoded once here, by the proto3 JSON rule (either alphabet, padding optional), and handed to interop.dsse in
        # standard padded base64: the bytes the signature is checked over and those the RFC 3161 imprint is checked
        # over are the same bytes
        p["envelope"] = {"payload": base64.standard_b64encode(payload).decode("ascii"),
                         "payloadType": env.get("payloadType"),
                         "signatures": [{"sig": base64.standard_b64encode(p["signature"]).decode("ascii")}]}
        keyid = sig.get("keyid")
        if keyid is not None and not isinstance(keyid, str):
            raise _Bad("dsseEnvelope.signatures[0].keyid is not a string")
        p["keyid"] = keyid
    else:
        ms = _obj(b["messageSignature"], "MessageSignature")
        p["content"] = "message_signature"
        p["signature"] = _bytes(ms.get("signature"), "messageSignature.signature")
        p["message_digest"] = None
        if "messageDigest" in ms:
            ho = _obj(ms["messageDigest"], "HashOutput")
            alg = ho.get("algorithm")
            if alg not in _HASHES:
                raise _Bad(f"messageDigest.algorithm {alg!r} is not read here ({', '.join(_HASHES)})")
            p["message_digest"] = (_HASHES[alg], _bytes(ho.get("digest"), "messageDigest.digest"))
    return p


def _set(v: Any, msg: str) -> Dict[str, Any]:
    """_obj, the string members strings"""
    out = _obj(v, msg)
    for k in _STRINGS & set(out):
        if not isinstance(out[k], str):
            raise _Bad(f"{msg}.{k} is not a string")
    return out


_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def _ns(v: Any, what: str) -> int:
    """a ProtoJSON Timestamp (RFC 3339) in nanoseconds since the epoch"""
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)", v, re.ASCII) if isinstance(
        v, str) else None
    try:
        t = datetime.datetime.fromisoformat(m.group(1) + ("+00:00" if m.group(3) == "Z" else m.group(3)))
    except (AttributeError, ValueError):
        raise _Bad(f"{what} is not an RFC 3339 timestamp") from None
    return (t - _EPOCH) // datetime.timedelta(seconds=1) * 10**9 + int((m.group(2) or "").ljust(9, "0"))


def _window(v: Any, what: str) -> Tuple[int, float]:
    """TimeRange: closed, its start required, its end not (sigstore_common.proto)"""
    r = _set(v, "TimeRange")
    if "start" not in r:
        raise _Bad(f"{what}.validFor has no start")
    return _ns(r["start"], f"{what}.validFor.start"), (_ns(r["end"], f"{what}.validFor.end") if "end" in r
                                                       else float("inf"))


def _many(v: Any, what: str) -> List[Any]:
    if not isinstance(v, list) or len(v) > _MAX_INSTANCES:
        raise _Bad(f"{what} is not a list of at most {_MAX_INSTANCES}")
    return v


def _read_log(v: Any, what: str) -> Dict[str, Any]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519
    t = _set(v, "TransparencyLogInstance")
    k = _set(t.get("publicKey"), "PublicKey")
    ids = [_bytes(_set(t[f], "LogId").get("keyId"), f"{what}.{f}.keyId") for f in ("logId", "checkpointKeyId") if f in t]
    if not ids or min(map(len, ids)) < 4:
        raise _Bad(f"{what} has no logId or checkpointKeyId of at least 4 bytes")
    details, raw = k.get("keyDetails"), _bytes(k.get("rawBytes"), f"{what}.publicKey.rawBytes")
    key = None
    if details in _LOG_KEYS:   # another key type is refused only where a signature of that log has to be checked
        curve = _LOG_KEYS[details][0]
        try:
            key = serialization.load_der_public_key(raw)
        except Exception as e:  # noqa: BLE001
            raise _Bad(f"{what}.publicKey is not a DER public key: {type(e).__name__}") from None
        if not (isinstance(key, ed25519.Ed25519PublicKey) if curve is None else
                isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == curve):
            raise _Bad(f"{what}.publicKey is not a {details} key")
    # C2SP signed-note: a log signs under its name, the scheme-less URL, and a 4-byte key ID; "When not set, clients MUST
    # use log_id" (sigstore_trustroot.proto)
    return {"ids": ids, "hint": ids[-1][:4], "name": re.sub(r"\Ahttps?://", "", t.get("baseUrl", "")).rstrip("/"), "details": details,
            "key": key, "hash": t.get("hashAlgorithm"),
            "window": _window(k["validFor"], what) if "validFor" in k else (0, float("inf"))}   # optional in PublicKey


def _read_authority(v: Any, what: str) -> Dict[str, Any]:
    from cryptography import x509
    a = _set(v, "CertificateAuthority")
    _set(a.get("subject", {}), "DistinguishedName")
    certs = _many(_set(a.get("certChain"), "X509CertificateChain").get("certificates"), f"{what}.certChain")
    if not certs:
        raise _Bad(f"{what}.certChain has no certificate")
    if "validFor" not in a:
        raise _Bad(f"{what} has no validFor")
    ders = [_bytes(_set(c, "X509Certificate").get("rawBytes"), f"{what}.certificates[].rawBytes") for c in certs]
    try:
        loaded = [x509.load_der_x509_certificate(d) for d in ders]
        facts = [_is_ca(c) for c in loaded]
        below = _orders(loaded, ders)
    except Exception as e:  # noqa: BLE001
        raise _Bad(f"{what}.certChain holds a certificate that is not read: {type(e).__name__}") from None
    return {"certs": loaded, "anchor": ders[-1], "below": below, "window": _window(a["validFor"], what),
            "leaves": [d for d, is_ca in zip(ders[:-1], facts) if not is_ca], "uri": a.get("uri")}


def _orders(certs: List[Any], ders: List[bytes]) -> List[Tuple[bytes, ...]]:
    """what to give openssl between the leaf and the trust anchor, as listed and in every other order of the certificates of one
    name: openssl follows the first that has the issuer's name, so with two of one CA (one with a pathlen) the order would
    decide. shortcut: 256 orders, more when one authority lists nine CAs twice"""
    names: Dict[bytes, Dict[bytes, None]] = {}
    for c, d in zip(certs[:-1], ders):
        names.setdefault(c.subject.public_bytes(), {})[d] = None
    # each name cut to 256 first: product() reads the whole of what it is given, and eleven certificates have 39,916,800 orders
    some = [list(itertools.islice(itertools.permutations(x), 256)) for x in names.values()]
    return [sum(x, ()) for x in itertools.islice(itertools.product(*some), 256)]


def _is_ca(cert) -> bool:
    from cryptography import x509
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


def _read_root(root: Any) -> Dict[str, Any]:
    import cryptography  # noqa: F401 - ImportError here, before any check is made
    if isinstance(root, (bytes, bytearray, str)):
        if len(root) > _MAX_TRUSTED_ROOT:
            raise _Bad(f"more than {_MAX_TRUSTED_ROOT} bytes")
        root = _loads(root, "it (the content of one trusted_root.json, not its path)")
    r = _set(root, "TrustedRoot")
    if r.get("mediaType") not in TRUSTED_ROOT_MEDIA_TYPES:
        raise _Bad(f"mediaType {str(r.get('mediaType'))[:80]!r} is not one read here ({', '.join(TRUSTED_ROOT_MEDIA_TYPES)})")
    return {f: [read(x, f"{f}[{i}]") for i, x in enumerate(_many(r.get(f, []), f))]
            for f, read in (("tlogs", _read_log), ("ctlogs", _read_log), ("certificateAuthorities", _read_authority),
                            ("timestampAuthorities", _read_authority))}


def _iso(ns: int) -> str:
    return timestamp._iso(ns // 10**9)


def _signed_by_log(log: Dict[str, Any], sig: bytes, data: bytes, what: str) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    if log["key"] is None:
        raise _NotHere(f"{what}: the trusted root gives this log a {log['details']} key, not checked here")
    digest = _LOG_KEYS[log["details"]][1]
    try:
        if digest is None:
            from cryptography.hazmat.primitives import serialization
            why = ed25519_order.strict_problem(log["key"].public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw), sig)
            if why:   # 0.18.0: as signing.verify_signature
                raise _Bad(f"{what}: {why}")
            log["key"].verify(sig, data)
        else:
            log["key"].verify(sig, data, ec.ECDSA(getattr(hashes, digest)()))
    except InvalidSignature:
        raise _Bad(f"{what}: not signed by the log's key") from None


def _log_id(e: Dict[str, Any]) -> bytes:
    return _bytes(_obj(e["logId"], "LogId").get("keyId"), "logId.keyId")


def _logs_of(e: Dict[str, Any], logs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    found = [x for x in logs if _log_id(e) in x["ids"]]
    if not found:
        raise _Bad("no transparency log of the trusted root has the entry's logId")
    return found


def _any(found: List[Any], attempt) -> Any:
    """the first instance (`found` is never empty) that passes; when none does, the last refusal, unless one could not be checked here"""
    last: Optional[Exception] = None
    for x in found:
        try:
            return attempt(x)
        except _Bad as why:
            last = last if isinstance(last, (_NotHere, OSError)) else why
        except (_NotHere, OSError) as why:
            last = why
    raise last


def _index(v: Any, what: str) -> int:
    n = _int(v, what)
    if not 0 <= n < 2**63:
        raise _Bad(f"{what} is not a non-negative int64")
    return n


def _body(e: Dict[str, Any]) -> bytes:
    if "canonicalizedBody" not in e:
        raise _NotHere("the entry has no canonicalizedBody, and it is not rebuilt here")
    return _bytes(e["canonicalizedBody"], "canonicalizedBody")


def _check_promise(e: Dict[str, Any], tlogs: List[Dict[str, Any]]) -> int:
    """the Signed Entry Timestamp (sigstore_rekor.proto, InclusionPromise): the log's signature over the canonical JSON of
    body, integratedTime, logID and logIndex. Returns integratedTime, which only this signature makes a time."""
    at = _index(e.get("integratedTime", 0), "integratedTime")
    logs = _logs_of(e, tlogs)
    signed = json.dumps({"body": base64.standard_b64encode(_body(e)).decode("ascii"), "integratedTime": at,
                         "logID": _log_id(e).hex(), "logIndex": _index(e.get("logIndex", 0), "logIndex")},
                        sort_keys=True, separators=(",", ":"))
    sig = _bytes(_obj(e["inclusionPromise"], "InclusionPromise").get("signedEntryTimestamp"), "signedEntryTimestamp")

    def by(log):
        _signed_by_log(log, sig, signed.encode("ascii"), "signed entry timestamp")
        if not log["window"][0] <= at * 10**9 <= log["window"][1]:
            raise _Bad(f"integratedTime {_iso(at * 10**9)} is outside the validFor of the log's key")
        return at
    return _any(logs, by)


def _read_checkpoint(envelope: Any) -> Tuple[bytes, str, int, bytes, List[Tuple[str, bytes, bytes]]]:
    """(signed text, origin, tree size, root hash, [(key name, key ID, signature)]) of a C2SP tlog-checkpoint, which is a C2SP
    signed note"""
    if not isinstance(envelope, str) or len(envelope) > _MAX_CHECKPOINT:
        raise _Bad(f"checkpoint: not a string of at most {_MAX_CHECKPOINT} characters")
    cut = envelope.rfind("\n\n")
    if cut < 0 or not envelope.endswith("\n") or re.search(r"[\x00-\x09\x0b-\x1f\ud800-\udfff]", envelope):
        raise _Bad("checkpoint: not a signed note (text, an empty line, signature lines; no control characters)")
    text, sigs = envelope[:cut + 1], []
    for line in envelope[cut + 2:-1].split("\n"):
        m = re.fullmatch(r"\u2014 ([^\s+]+) ([A-Za-z0-9+/]+={0,2})", line)
        raw = _canonical_b64(m.group(2), "checkpoint signature") if m else b""
        if len(raw) < 5:
            raise _Bad("checkpoint: a signature line is not '\u2014 <key name> <base64 of key ID and signature>'")
        sigs.append((m.group(1), raw[:4], raw[4:]))
    if len({s[:2] for s in sigs}) != len(sigs):
        raise _Bad("checkpoint: two signature lines with the same key name and key ID")
    lines = text[:-1].split("\n")
    if len(lines) < 3 or "" in lines or not re.fullmatch(r"0|[1-9][0-9]{0,18}", lines[1]):
        raise _Bad("checkpoint: not an origin, a tree size and a root hash, each on its line")
    return text.encode("utf-8"), lines[0], int(lines[1]), _canonical_b64(lines[2], "checkpoint root hash"), sigs


def _canonical_b64(s: str, what: str) -> bytes:
    raw = _bytes(s, what)
    if base64.standard_b64encode(raw).decode("ascii") != s:
        raise _Bad(f"{what} is not canonical base64")
    return raw


def _check_checkpoint(e: Dict[str, Any], tlogs: List[Dict[str, Any]], times: List[int]) -> None:
    """the checkpoint is signed by the entry's log, whose key was valid at each verified time, and is the tree head the proof
    names"""
    proof = _obj(e["inclusionProof"], "InclusionProof")
    if "checkpoint" not in proof:
        raise _Bad("the inclusion proof has no checkpoint")
    text, origin, size, root, sigs = _read_checkpoint(_obj(proof["checkpoint"], "Checkpoint").get("envelope"))

    def by(log):
        known = [s for name, hint, s in sigs if (name, hint) == (log["name"], log["hint"])]
        if not known:
            raise _Bad(f"checkpoint: no signature by {log['name']!r} with the key ID of the trusted root")
        _signed_by_log(log, known[0], text, "checkpoint")
        # the origin is the log's name; Rekor v1 writes its tree ID after it
        if origin != log["name"] and not re.fullmatch(re.escape(log["name"]) + " - [0-9]+", origin):
            raise _Bad("checkpoint: its origin is not the log of the trusted root")
        for t in times:
            if not log["window"][0] <= t * 10**9 <= log["window"][1]:
                raise _Bad(f"the signing time {_iso(t * 10**9)} is outside the validFor of the log's key")
    _any(_logs_of(e, tlogs), by)
    if size != _index(proof.get("treeSize", 0), "treeSize") or root != _bytes(proof.get("rootHash"), "rootHash"):
        raise _Bad("checkpoint: its tree size and root hash are not those of the inclusion proof")
    if not times:
        raise _NotHere("checkpoint: no verified time to check the validFor of the log's key at")


def _check_proof(e: Dict[str, Any], tlogs: List[Dict[str, Any]]) -> None:
    """RFC 9162 section 2.1.3.2 (the audit path of RFC 6962 section 2.1.1), SHA-256"""
    proof = _obj(e["inclusionProof"], "InclusionProof")
    if any(log["hash"] != "SHA2_256" for log in _logs_of(e, tlogs)):
        raise _NotHere("inclusion proof: the trusted root does not give this log SHA2_256 as its tree hash")
    path = proof.get("hashes", [])
    if not isinstance(path, list) or len(path) > 63:
        raise _Bad("inclusion proof: hashes is not a list of at most 63")
    index, size = _index(proof.get("logIndex", 0), "inclusionProof.logIndex"), _index(proof.get("treeSize", 0), "treeSize")
    if index >= size:
        raise _Bad("inclusion proof: logIndex is not below treeSize")
    fn, sn, r = index, size - 1, hashlib.sha256(b"\x00" + _body(e)).digest()
    for raw in path:
        h = _bytes(raw, "inclusionProof.hashes[]")
        if sn == 0 or len(h) != 32:
            raise _Bad("inclusion proof: more hashes than the tree has levels, or one that is not 32 bytes")
        if fn & 1 or fn == sn:
            r = hashlib.sha256(b"\x01" + h + r).digest()
            while fn and not fn & 1:
                fn, sn = fn >> 1, sn >> 1
        else:
            r = hashlib.sha256(b"\x01" + r + h).digest()
        fn, sn = fn >> 1, sn >> 1
    if sn or r != _bytes(proof.get("rootHash"), "rootHash"):
        raise _Bad("inclusion proof: it does not lead from the entry to the root hash")


def _members(v: Any, what: str, *names: str, optional: Tuple[str, ...] = ()) -> List[Any]:
    """the values of `names` in an object that has them and no other member but `optional`"""
    if not isinstance(v, dict) or not set(names) <= set(v) <= set(names) | set(optional):
        raise _Bad(f"entry body: {what} is not an object of {', '.join(names)}")
    return [v[n] for n in names]


def _same_hash(v: Any, what: str, alg: str, digest: bytes) -> None:
    if _members(v, what, "algorithm", "value") != [alg, digest.hex()]:
        raise _Bad(f"entry body: {what} is not the {alg} of what this bundle signs")


def _check_body(e: Dict[str, Any], p: Dict[str, Any], alg: Optional[str], digest: Optional[bytes],
                verifier: Tuple[str, bytes]) -> None:
    """client-spec.md section 4.4: the signature, the certificate (or key) and the subject of the logged entry are those of this
    bundle. `digest`: of the artifact, or of the DSSE PAE, by `alg`, the hash of the signer's key (None: Ed25519). Read:
    hashedrekord 0.0.1 and 0.0.2, dsse 0.0.1, intoto 0.0.2, each with the members of its schema and no other."""
    body = _loads(_body(e), "entry body")
    api, kind, spec = _members(body, "it", "apiVersion", "kind", "spec")
    kv = _obj(e["kindVersion"], "KindVersion")
    if (kind, api) != (kv.get("kind"), kv.get("version")):
        raise _Bad("entry body: kind and apiVersion are not those of kindVersion")
    payload = base64.b64decode(p["envelope"]["payload"]) if p["content"] == "dsse" else None
    pem = re.sub(rb"\s", b"", b"-----BEGIN %s-----%s-----END %s-----" % (
        verifier[0].encode(), base64.b64encode(verifier[1]), verifier[0].encode()))

    def same(sig: bytes, key: bytes) -> None:
        if sig != p["signature"]:
            raise _Bad("entry body: its signature is not the one of this bundle")
        if key != pem:
            raise _Bad("entry body: its certificate or key is not the one of this bundle")

    def only(sigs: Any) -> Any:
        if not isinstance(sigs, list) or len(sigs) != 1:
            raise _Bad("entry body: not exactly one signature")
        return sigs[0]
    if kind == "hashedrekord" and alg is None:
        raise _Bad("entry body: a hashedrekord cannot hold a pure Ed25519 signature (client-spec.md section 4.4)")
    if (kind, api) == ("hashedrekord", "0.0.1"):
        data, sig = _members(spec, "spec", "data", "signature")
        content, key = _members(sig, "signature", "content", "publicKey")
        same(_bytes(content, "entry body: signature"),
             re.sub(rb"\s", b"", _bytes(_members(key, "publicKey", "content")[0], "entry body: publicKey")))
        _same_hash(_members(data, "data", "hash")[0], "data.hash", alg, digest)
    elif (kind, api) == ("hashedrekord", "0.0.2"):
        data, sig = _members(_members(spec, "spec", "hashedRekordV002")[0], "hashedRekordV002", "data", "signature")
        content, v = _members(sig, "signature", "content", "verifier")
        form = "x509Certificate" if verifier[0] == "CERTIFICATE" else "publicKey"
        details, key = _members(v, "verifier", "keyDetails", form)
        if (_bytes(_members(key, form, "rawBytes")[0], "entry body: verifier") != verifier[1]
                or details != {"sha256": "PKIX_ECDSA_P256_SHA_256", "sha384": "PKIX_ECDSA_P384_SHA_384",
                               "sha512": "PKIX_ECDSA_P521_SHA_512"}[alg]):
            raise _Bad("entry body: its certificate or key is not the one of this bundle")
        same(_bytes(content, "entry body: signature"), pem)
        name, value = _members(data, "data", "algorithm", "digest")
        if _HASHES.get(name) != alg or _bytes(value, "entry body: digest") != digest:
            raise _Bad(f"entry body: data is not the {alg} of what this bundle signs")
    elif payload is not None and (kind, api) == ("dsse", "0.0.1"):
        _, payload_hash, sigs = _members(spec, "spec", "envelopeHash", "payloadHash", "signatures")
        sig, key = _members(only(sigs), "signatures[0]", "signature", "verifier")
        same(_bytes(sig, "entry body: signature"), re.sub(rb"\s", b"", _bytes(key, "entry body: verifier")))
        _same_hash(payload_hash, "payloadHash", "sha256", hashlib.sha256(payload).digest())
    elif payload is not None and (kind, api) == ("intoto", "0.0.2"):
        env, _, payload_hash = _members(_members(spec, "spec", "content")[0], "content", "envelope", "hash", "payloadHash")
        ptype, sigs = _members(env, "envelope", "payloadType", "signatures", optional=("payload",))
        sig, key = _members(only(sigs), "signatures[0]", "sig", "publicKey", optional=("keyid",))
        # the bytes of this type's sig (and payload) are themselves base64 text
        same(_bytes(_text(sig, "sig"), "entry body: sig"), re.sub(rb"\s", b"", _bytes(key, "entry body: publicKey")))
        if ptype != p["envelope"]["payloadType"] or (
                "payload" in env and _bytes(_text(env["payload"], "payload"), "entry body: payload") != payload):
            raise _Bad("entry body: its payload is not the one of this bundle")
        _same_hash(payload_hash, "payloadHash", "sha256", hashlib.sha256(payload).digest())
    else:
        raise _NotHere(f"entry body: {str(kind)[:40]} {str(api)[:20]} is not a type read here for this bundle")


def _text(v: Any, what: str) -> str:
    return _bytes(v, f"entry body: {what}").decode("ascii", "replace")


def _write(path: str, ders: Iterable[bytes]) -> str:
    with open(path, "wb") as f:
        f.write(b"".join(map(_pem, ders)))
    return path


def _openssl() -> str:
    exe = timestamp._openssl_exe()
    if exe is None:
        raise _NotHere("openssl is not on PATH")
    return exe


def _check_token(tok: str, imprint: str, tsas: List[Dict[str, Any]], timeout: int, out: Dict[str, Any]) -> int:
    """an RFC 3161 token by a timestamp authority of the trusted root: the token verified at its genTime up to the last
    certificate of that authority's chain, the genTime inside its validFor, and the signer its own certificate when the chain
    lists one — several authorities of one trusted root share a root CA (GitHub's, a new one each few months), so the chain
    alone would let a token of one borrow the validFor of another. Returns genTime."""
    exe = _openssl()
    g = out["gen_time"] = timestamp.gen_time_of(tok, timeout)
    if g is None:
        raise _Bad("its genTime is not read (not a granted RFC 3161 reply)")
    usable = [a for a in tsas if a["window"][0] <= g * 10**9 <= a["window"][1]]
    if not usable:
        raise _Bad(f"no timestamp authority of the trusted root is valid (validFor) at its genTime {timestamp._iso(g)}")

    def by(pair):
        tsa, below = pair
        if tsa["certs"][-1].subject != tsa["certs"][-1].issuer:
            raise _NotHere("the authority's trust anchor is not self-signed, which is not checked here")
        with timestamp.private_folder() as d:   # classe-ok: C167 inside make(), which takes OSError: not checked here, with the system's reason
            roots = _write(os.path.join(d, "root.pem"), [tsa["anchor"]])
            rest = _write(os.path.join(d, "rest.pem"), below) if below else None
            v = timestamp.verify(tok, imprint, timeout=timeout, ca_file=roots, untrusted=rest, at_gen_time=True)
            if v["verified"] is True and tsa["leaves"]:
                reply, token = os.path.join(d, "t.tsr"), os.path.join(d, "t.der")
                with open(reply, "wb") as f:
                    f.write(base64.b64decode(tok))
                kw = {"capture_output": True, "timeout": timeout}
                timestamp._run_openssl([exe, "ts", "-reply", "-in", reply, "-token_out", "-out", token], **kw)
                if timestamp._run_openssl([exe, "cms", "-verify", "-noverify", "-nointern", "-binary", "-inform", "DER", "-in",
                                           token, "-certfile", _write(os.path.join(d, "tsa.pem"), tsa["leaves"])],
                                          **kw).returncode != 0:
                    v.update(verified=False, reason="signed by another certificate than the one this timestamp authority has "
                                                    "in the trusted root")
        for k in ("reason", "note"):   # of the authority tried before
            out.pop(k, None)
        out.update(v)
        if v["verified"] is None:
            raise _NotHere(str(v.get("note")))
        if v["verified"] is not True:
            raise _Bad(str(v.get("reason") or v.get("note")))
        out["authority"] = tsa["uri"]
        return g
    return _any([(a, below) for a in usable for below in a["below"]], by)


def _check_chain(leaf_der: bytes, cas: List[Dict[str, Any]], times: List[int], timeout: int) -> None:
    """RFC 5280 section 6 at EACH verified time (client-spec.md section 4.3), up to the trust anchor of one certificate
    authority valid then, through its own certificates only: an intermediate a bundle carries is not used (client-spec.md
    section 4.6, out-of-band intermediate CAs), nor refused (sigstore_bundle.proto: verifiers SHOULD ignore superfluous
    ones). The leaf is for code signing."""
    from cryptography import x509
    ext = x509.load_der_x509_certificate(leaf_der).extensions
    try:
        usage = x509.oid.ExtendedKeyUsageOID.CODE_SIGNING in ext.get_extension_for_class(x509.ExtendedKeyUsage).value
        usage = usage and ext.get_extension_for_class(x509.KeyUsage).value.digital_signature
    except x509.ExtensionNotFound:
        usage = False
    if not usage:
        raise _Bad("the certificate is not for code signing (extendedKeyUsage codeSigning, keyUsage digitalSignature)")
    if not times:
        raise _NotHere("no verified time of signing to check the chain at")
    exe = _openssl()
    with timestamp.private_folder() as d:   # classe-ok: C167 inside make(), which takes OSError: not checked here, with the system's reason
        leaf = _write(os.path.join(d, "leaf.pem"), [leaf_der])
        for t in times:
            day = _tsa_keyid.day_of(t)   # the verified time is a proof of existence: every key is judged on its day (0.18.0)

            def by(pair):
                problems = [_tsa_keyid.key_problem(c, day) for c in (leaf_der, pair[0]["anchor"], *pair[1])]
                left = [p for p in problems if p]
                if problems[0] or problems[1]:
                    raise _Bad(_tsa_keyid.left_out("the key of the certificate or of its certificate authority is refused", day, left))
                rest = [c for c, p in zip(pair[1], problems[2:]) if not p]
                anchor = _write(os.path.join(d, "anchor.pem"), [pair[0]["anchor"]])
                opts = ["-untrusted", _write(os.path.join(d, "rest.pem"), rest)] if rest else []
                # -propquery "": as in timestamp.verify, an OpenSSL that accepts SHA-1 at level 1 gives no verdict
                if timestamp._run_openssl([exe, "verify"] + _tsa_keyid.LOOSE + ["-partial_chain", "-attime",
                                           str(t), "-CAfile", anchor, "-no-CApath", "-no-CAstore"] + opts + [leaf],
                                          capture_output=True, timeout=timeout).returncode != 0:
                    raise _Bad(_tsa_keyid.left_out(f"no valid chain to a certificate authority of the trusted root at {timestamp._iso(t)}", day, left))
            usable = [ca for ca in cas if ca["window"][0] <= t * 10**9 <= ca["window"][1]]
            if not usable:
                raise _Bad(f"no certificate authority of the trusted root is valid (validFor) at {timestamp._iso(t)}")
            _any([(ca, below) for ca in usable for below in ca["below"]], by)


def _check_scts(leaf_der: bytes, cas: List[Dict[str, Any]], ctlogs: List[Dict[str, Any]]) -> None:
    """RFC 6962 section 3.2: every SCT embedded in the certificate, over its precertificate, by a CT log of the trusted root
    whose key was valid at the SCT's time"""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    leaf = x509.load_der_x509_certificate(leaf_der)
    try:
        scts = list(leaf.extensions.get_extension_for_class(x509.PrecertificateSignedCertificateTimestamps).value)
    except x509.ExtensionNotFound:
        scts = []
    if not scts:
        raise _Bad("the certificate carries no signed certificate timestamp")
    issuers = {c.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
               for ca in cas for c in ca["certs"] if c.subject == leaf.issuer}
    if not issuers:
        raise _Bad("the certificate's issuer is not in the trusted root")
    tbs = leaf.tbs_precertificate_bytes
    for sct in scts:
        at = (sct.timestamp.replace(tzinfo=datetime.timezone.utc) - _EPOCH) // datetime.timedelta(milliseconds=1)
        logs = [x for x in ctlogs if sct.log_id in x["ids"]]
        if not logs:
            raise _Bad("no CT log of the trusted root has the logID of a signed certificate timestamp")

        def by(pair):
            log, spki = pair
            _signed_by_log(log, sct.signature, b"\x00\x00" + at.to_bytes(8, "big") + b"\x00\x01" + hashlib.sha256(
                spki).digest() + len(tbs).to_bytes(3, "big") + tbs + len(sct.extension_bytes).to_bytes(2, "big")
                + sct.extension_bytes, "signed certificate timestamp")
            if not log["window"][0] <= at * 10**6 <= log["window"][1]:
                raise _Bad("a signed certificate timestamp is outside the validFor of the CT log's key")
        _any([(log, spki) for log in logs for spki in issuers], by)


def _fulcio_facts(leaf_der: bytes) -> Dict[str, Any]:
    """{"san": [...], "fulcio": {OID: value}}: the names and Fulcio's extensions (docs/oid-info.md: 1.1 to 1.6 hold the raw
    string, 1.8 and later a DER UTF8String), None where the value does not read so"""
    from cryptography import x509

    def utf8(der: bytes) -> Optional[str]:
        try:
            return _tsa_keyid._one(der, "value", 0x0C).decode("utf-8")
        except ValueError:
            return None
    san, fulcio = [], {}
    for x in x509.load_der_x509_certificate(leaf_der).extensions:
        if isinstance(x.value, x509.SubjectAlternativeName):
            san = [utf8(n.value) if isinstance(n, x509.OtherName) and n.type_id.dotted_string == _FULCIO + "7"
                   else str(n.value) for n in x.value]
        elif x.oid.dotted_string.startswith(_FULCIO):
            raw = x.value.value
            if x.oid.dotted_string[len(_FULCIO):] in ("1", "2", "3", "4", "5", "6"):
                try:
                    fulcio[x.oid.dotted_string] = raw.decode("utf-8")
                except UnicodeDecodeError:
                    fulcio[x.oid.dotted_string] = None
            else:
                fulcio[x.oid.dotted_string] = utf8(raw)
    return {"san": san, "fulcio": fulcio}


def _check_identity(want: Dict[str, str], facts: Optional[Dict[str, Any]]) -> None:
    if facts is None:
        raise _Bad("the bundle has no certificate, so no identity")
    if want["san"] not in facts["san"]:
        raise _Bad("the certificate's subjectAltName is not the expected one")
    # the issuer is in 1.8 and, deprecated, in 1.1: each one present must be the expected one
    issuer = [facts["fulcio"][_FULCIO + n] for n in ("1", "8") if _FULCIO + n in facts["fulcio"]]
    if not issuer or any(x != want["issuer"] for x in issuer):
        raise _Bad("the certificate's OIDC issuer is not the expected one")
    for oid, value in want.items():
        if oid not in ("san", "issuer") and facts["fulcio"].get(oid) != value:
            raise _Bad(f"the certificate's extension {oid} is not the expected one")


def _check_with_root(p: Dict[str, Any], root: Dict[str, Any], identity: Optional[Dict[str, str]], key, res: Dict[str, Any],
                     reasons: List[str], timeout: int) -> None:
    """every check that needs the trusted root, into res["checks"]; res["not_verified"] is rewritten for this mode: what a check
    made here did not prove, and what is never checked"""
    checks, notes = res["checks"], [NO_ARTIFACT] * (NO_ARTIFACT in res["not_verified"])

    def make(name: str, check, *args) -> Any:
        try:
            value = check(*args)
            checks[name] = True
            return value
        except (_NotHere, OSError) as e:   # OSError: timestamp.CheckNotRun, or no temporary file
            checks[name], why = None, f"not checked here: {e}"
        except _Bad as e:
            checks[name], why = False, str(e)
        except (TypeError, AttributeError, KeyError, IndexError, ValueError, OverflowError) as e:   # a shape not foreseen
            checks[name], why = False, f"not read: {type(e).__name__}"
        reasons.append(f"{name}: {why}")
        return None
    imprint = hashlib.sha256(p["signature"]).hexdigest()
    times, leaf, cert = [], p["leaf_der"], res["certificate"]
    for i, tok in enumerate(p["tokens"]):
        out: Dict[str, Any] = {"verified": None}
        times.append(make(f"rfc3161[{i}]", _check_token, tok, imprint, root["timestampAuthorities"], timeout, out))
        out["verified"] = checks[f"rfc3161[{i}]"]
        res["timestamps"].append(out)
    v01 = p["bundle_version"] == "0.1"
    for i, e in enumerate(p["entries"]):
        if "inclusionPromise" in e:
            times.append(make(f"tlog[{i}].inclusion_promise", _check_promise, e, root["tlogs"]))
        elif v01:   # sigstore_rekor.proto: "Required for v0.1 bundles, and MUST be verified"
            checks[f"tlog[{i}].inclusion_promise"] = False
            reasons.append(f"tlog[{i}]: a v0.1 bundle must carry the log's inclusion promise")
    times = sorted({t for t in times if t is not None})
    if leaf is not None:
        if times:
            checks["signing_time_in_certificate"] = all(cert["not_before"] <= t <= cert["not_after"] for t in times)
            if not checks["signing_time_in_certificate"]:
                reasons.append("signing time: a verified time falls outside the leaf certificate's validity")
        else:
            some = p["tokens"] or any("inclusionPromise" in e for e in p["entries"])
            checks["signing_time_in_certificate"] = None if some else False
            reasons.append("signing time: " + ("no time in the bundle verified" if some else
                                               "the bundle carries no RFC 3161 token and no inclusion promise: no time to verify"))
        make("certificate_chain", _check_chain, leaf, root["certificateAuthorities"], times, timeout)
        if root["ctlogs"]:
            make("sct", _check_scts, leaf, root["certificateAuthorities"], root["ctlogs"])
        else:
            notes.append("that the certificate is in a certificate transparency log (the trusted root lists none)")
    alg = dsse.ECDSA_HASHES.get(key[0]) if key is not None else None
    if p["content"] == "dsse":
        try:
            signed = hashlib.new(alg or "sha256", dsse.pae(p["envelope"]["payloadType"], base64.b64decode(
                p["envelope"]["payload"]))).digest()
        except (AttributeError, UnicodeEncodeError):   # not a string, or a lone surrogate
            signed = None
    else:
        signed = p["signed_digest"]
    if key is None or checks.get("signature") is None:
        verifier = None
    else:
        raw = _key_id(key).split(b":", 1)[1]
        if key[0] == "ed25519":
            raw = dsse._ED25519_SPKI_PREFIX + raw
        verifier = ("CERTIFICATE", leaf) if leaf is not None else ("PUBLIC KEY", raw)

    def body(e):
        if verifier is None or signed is None:
            raise _NotHere("the bundle's own signature is not checked here")
        _check_body(e, p, alg, signed, verifier)
    # a key the caller manages has no certificate to place in time: its log must be valid now (sigstore_rekor.proto: "the
    # current system time for long-lived certificates")
    at = times or ([int(time.time())] if leaf is None else [])
    for i, e in enumerate(p["entries"]):
        if "inclusionProof" not in e:
            if not v01:
                checks[f"tlog[{i}].inclusion_proof"] = False
                reasons.append(f"tlog[{i}]: no inclusion proof (only a v0.1 bundle may have an inclusion promise alone)")
            else:
                notes.append(f"the inclusion of tlog[{i}] in the log's tree (a v0.1 bundle: the log's signed promise only)")
        elif v01 and "checkpoint" not in _obj(e["inclusionProof"], "InclusionProof"):
            notes.append(f"the inclusion proof of tlog[{i}] (a v0.1 bundle: no signed checkpoint to check it against)")
        else:
            make(f"tlog[{i}].checkpoint", _check_checkpoint, e, root["tlogs"], at)
            make(f"tlog[{i}].inclusion_proof", _check_proof, e, root["tlogs"])
        make(f"tlog[{i}].body", body, e)
        mine = [v for k, v in checks.items() if k.startswith(f"tlog[{i}].")]
        p["tlog"][i]["verified"] = False if False in mine else (None if None in mine else True)
        if checks.get(f"tlog[{i}].inclusion_promise") is not True:   # sigstore_rekor.proto: integratedTime MUST NOT be trusted then
            notes.append(f"the log_index and integrated_time of tlog[{i}], which only an inclusion promise signs")
    logged = bool(p["tlog"]) and all(t["verified"] is True for t in p["tlog"])
    if root["tlogs"] and not p["entries"]:
        checks["tlog"] = False
        reasons.append("tlog: the trusted root lists transparency logs and the bundle carries no log entry")
    if leaf is not None:
        cert.update(_fulcio_facts(leaf))
    if identity is not None:
        make("identity", _check_identity, identity, cert)
    if leaf is None:
        notes.append("whose key signed: the bundle has no certificate, and public_key is taken as the caller gave it")
    elif identity is None:
        notes.append(NO_IDENTITY)
    res["not_verified"] = [text for name, text in (
        ("certificate_chain", "the leaf certificate's chain to a certificate authority of the trusted root"),
        ("sct", "the certificate's signed certificate timestamps"),
        ("identity", "that the identity in the certificate is the expected one"),
        *((f"rfc3161[{i}]", f"the RFC 3161 token {i}") for i in range(len(p["tokens"])))) if checks.get(name, True) is not True]
    if not logged:
        res["not_verified"].append("the transparency log entries" if p["tlog"] else
                                   "any transparency log entry (the bundle carries none)")
    res["not_verified"] += notes + [
        "revocation of any certificate", "the trusted root itself, read as the caller gave it (its TUF signatures, its age)",
        "the witness cosignatures of a checkpoint, and that the log shows everyone the same tree"]


def _key_id(key) -> bytes:
    """the key of a dsse.load_public_key triple, as bytes that are equal exactly when the keys are"""
    kind, k, _src = key
    if kind == "ed25519":
        return b"ed25519:" + base64.b64decode(k)
    from cryptography.hazmat.primitives import serialization
    return b"ecdsa:" + k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def verify_bundle(bundle: Any, artifact: Optional[bytes] = None, artifact_sha256: Optional[str] = None,
                  public_key=None, tsa_ca_file: Optional[str] = None, tsa_untrusted: Optional[str] = None,
                  tsa_at_gen_time: bool = True, timeout: int = 15, trusted_root: Any = None,
                  identity: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Read a sigstore bundle (dict, JSON text or bytes) and verify offline what can be (module docstring).

    Returns {verified, error, media_type, bundle_version, content, checks, certificate, statement, timestamps,
    tlog_entries, not_verified}. `checks` maps each check made to True/False/None (None = could not be made here, with
    its reason in `error`). `verified` is True only when every check made is True and the signature check was made.
    `public_key` replaces the bundle's certificate as the key (a `publicKey` hint bundle needs it).

    `trusted_root`: the content of a sigstore trusted_root.json (dict, text or bytes; one object, not JSON Lines), for the
    checks named in the module docstring; not together with the `tsa_*` parameters. `identity`, only with it:
    {"san": ..., "issuer": ...} and, if wanted, extensions by OID ("1.3.6.1.4.1.57264.1.12": "https://github.com/o/r")."""
    res: Dict[str, Any] = {"verified": False, "error": None, "checks": {}, "not_verified": list(NOT_VERIFIED),
                           "statement": None, "timestamps": [], "tlog_entries": [], "certificate": None}
    if not isinstance(tsa_at_gen_time, bool):
        res["error"] = "tsa_at_gen_time must be True or False"
        return res
    for name, v in (("tsa_ca_file", tsa_ca_file), ("tsa_untrusted", tsa_untrusted)):
        if v is not None and (not isinstance(v, str) or not v):
            res["error"] = f"{name} must be the path of a PEM file"
            return res
    if artifact is not None and artifact_sha256 is not None:
        res["error"] = "give artifact or artifact_sha256, not both"
        return res
    if artifact is not None and not isinstance(artifact, (bytes, bytearray)):
        res["error"] = "artifact must be bytes"
        return res
    if artifact_sha256 is not None and (not isinstance(artifact_sha256, str)
                                        or not re.fullmatch(r"[0-9a-f]{64}", artifact_sha256)):
        res["error"] = "artifact_sha256 must be 64 lowercase hexadecimal characters"
        return res
    if identity is not None and (trusted_root is None or not isinstance(identity, dict) or not {"san", "issuer"} <= set(identity)
                                 or not all(isinstance(k, str) and isinstance(v, str) and v and (
                                     k in ("san", "issuer") or re.fullmatch(re.escape(_FULCIO) + "[1-9][0-9]*", k))
                                     for k, v in identity.items())):
        res["error"] = ("identity needs trusted_root, and is a dict of non-empty strings: san, issuer and, if wanted, "
                        f"extensions by OID ({_FULCIO}*)")
        return res
    if trusted_root is not None and (tsa_ca_file or tsa_untrusted or not tsa_at_gen_time):
        res["error"] = ("trusted_root names the timestamp authorities, checked at genTime: not with tsa_ca_file, tsa_untrusted "
                        "or tsa_at_gen_time=False")
        return res
    try:
        p = _parse(bundle)
    except _Bad as e:
        res["error"] = str(e)
        return res
    except (TypeError, AttributeError, KeyError, IndexError, RecursionError) as e:   # a shape not foreseen: a reason
        res["error"] = f"bundle not read: {type(e).__name__}"
        return res
    res.update(media_type=p["media_type"], bundle_version=p["bundle_version"], content=p["content"],
               key_form=p["key_form"])
    res["tlog_entries"] = p["tlog"]
    reasons: List[str] = []
    root = None
    if artifact is None and artifact_sha256 is None:
        res["not_verified"].append(NO_ARTIFACT)
    if trusted_root is not None:
        if len(p["entries"]) > _MAX_ENTRIES or len(p["tokens"]) > _MAX_ENTRIES:
            res["error"] = f"more than {_MAX_ENTRIES} log entries or RFC 3161 tokens"
            return res
        try:
            root = _read_root(trusted_root)
        except ImportError:
            res["checks"]["trusted_root"] = None
            reasons.append("trusted_root: nothing of it is checked without the cryptography package, which is not installed")
        except (_Bad, TypeError) as e:
            res["error"] = f"trusted_root: {e}"
            return res
    try:
        cert = _cert_facts(p["leaf_der"]) if p["leaf_der"] is not None else None
    except _Bad as e:
        res["error"] = str(e)
        return res
    res["certificate"] = cert
    # the key: the caller's, else the leaf certificate
    key_arg = public_key if public_key is not None else (_pem(p["leaf_der"]) if p["leaf_der"] is not None else None)
    if key_arg is None:
        res["checks"]["signature"] = None
        reasons.append("no key: the bundle names its key only by a hint (publicKey); pass public_key=")
        key = None
    else:
        try:
            key = dsse.load_public_key(key_arg, sigstore_keys=True)
            if public_key is not None and p["leaf_der"] is not None and _key_id(key) != _key_id(
                    dsse.load_public_key(_pem(p["leaf_der"]), sigstore_keys=True)):
                # the certificate (and the signing time checked against it) would describe another key than the one
                # the signature is checked with
                raise ValueError("public_key is not the key of the bundle's certificate")
        except ValueError as e:
            res["checks"]["signature"] = None
            reasons.append(f"signature: {e}")
            key = None
    if (key is not None and p["content"] == "dsse" and p["key_form"] == "publicKey"
            and (p["key_hint"] or "") != (p.get("keyid") or "")):
        # sigstore_bundle.proto: "the key hints MUST be exactly the same in the verification material and in the DSSE
        # envelope"
        res["checks"]["signature"] = None
        reasons.append("signature: the publicKey hint of the verification material is not the keyid of the DSSE "
                       "signature (they MUST be exactly the same)")
        key = None
    sha_hex = (hashlib.sha256(artifact).hexdigest() if artifact is not None else artifact_sha256)
    if p["content"] == "dsse":
        r = dsse.from_dsse(p["envelope"], public_key=key_arg, sigstore_keys=True) if key is not None else None
        if r is not None:
            res["checks"]["signature"] = r["verified"]
            res["statement"] = r.get("statement")
            if not r["verified"]:
                reasons.append(f"signature: {r.get('error')}")
        if sha_hex is not None:
            st = res["statement"]
            if st is None:
                res["checks"]["artifact"] = None
                reasons.append("artifact: the statement could not be read")
            else:
                subj = st.get("subject") if isinstance(st, dict) else None
                hits = [s for s in subj if isinstance(s, dict) and isinstance(s.get("digest"), dict)
                        and s["digest"].get("sha256") == sha_hex] if isinstance(subj, list) else []
                res["checks"]["artifact"] = bool(hits)
                if not hits:
                    reasons.append("artifact: its SHA-256 is not a subject of the statement")
    else:
        md = p["message_digest"]
        alg = (dsse.ECDSA_HASHES.get(key[0]) if key is not None else None) or "sha256"   # the one hash of the signer's curve
        p["signed_digest"] = (hashlib.new(alg, artifact).digest() if artifact is not None else bytes.fromhex(sha_hex)
                              if sha_hex is not None and alg == "sha256" else md[1] if md is not None else None)
        if md is not None and md[0] != alg:
            res["checks"]["signature"] = None
            reasons.append(f"signature: messageDigest {md[0]} is not checked here with this key (SHA-{alg[3:]} only)")
        elif key is not None:
            kind, k, _src = key
            target = None
            if artifact is not None:
                target = ("artifact", bytes(artifact))
            elif p["signed_digest"] is not None:
                target = ("digest", p["signed_digest"])
            if target is None:
                res["checks"]["signature"] = None
                reasons.append("signature: no artifact, no artifact_sha256 and no messageDigest to verify over")
            elif kind == "ed25519":
                res["checks"]["signature"] = None
                reasons.append("signature: a message signature is read here with ECDSA only")
            else:
                from cryptography.exceptions import InvalidSignature
                from cryptography.hazmat.primitives import hashes
                from cryptography.hazmat.primitives.asymmetric import ec
                from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
                md_alg = getattr(hashes, alg.upper())()
                try:
                    if target[0] == "artifact":
                        k.verify(p["signature"], target[1], ec.ECDSA(md_alg))
                    else:
                        k.verify(p["signature"], target[1], ec.ECDSA(Prehashed(md_alg)))
                    res["checks"]["signature"] = True
                except (InvalidSignature, ValueError):
                    res["checks"]["signature"] = False
                    reasons.append(f"signature: does not verify over the {target[0]}")
        if sha_hex is not None and artifact is None and (md[0] if md is not None else alg) != "sha256":
            res["checks"]["artifact"] = None
            reasons.append("artifact: given by its SHA-256, and this bundle's digest is another: pass the artifact's bytes")
        elif sha_hex is not None:
            ok = md is None or md[1] == (bytes.fromhex(sha_hex) if artifact is None else hashlib.new(md[0], artifact).digest())
            res["checks"]["artifact"] = ok
            if not ok:
                reasons.append(f"artifact: its SHA-{md[0][3:]} differs from the bundle's messageDigest")
    if root is not None:
        _check_with_root(p, root, identity, key, res, reasons, timeout)
        return _conclude(res, reasons)
    # RFC 3161 tokens over the signature bytes (protobuf-specs: "Clients MUST verify the hashed message in the message
    # imprint against the signature in the bundle")
    imprint = hashlib.sha256(p["signature"]).hexdigest()
    gen_times = []
    for i, tok in enumerate(p["tokens"]):
        name = f"rfc3161[{i}]"
        if not tsa_ca_file:
            res["checks"][name] = None
            reasons.append(f"{name}: no TSA trust anchor (tsa_ca_file): not verified")
            res["timestamps"].append({"verified": None})
            continue
        try:
            v = timestamp.verify(tok, imprint, timeout=timeout, ca_file=tsa_ca_file, untrusted=tsa_untrusted,
                                 at_gen_time=tsa_at_gen_time)
        except timestamp.CheckNotRun as e:
            v = {"verified": None, "reason": f"check not run here: {e}"}
        g = timestamp.gen_time_of(tok, timeout)
        v["gen_time"] = g
        res["timestamps"].append(v)
        res["checks"][name] = v.get("verified")
        if v.get("verified") is True and g is not None:
            gen_times.append(g)
        elif v.get("verified") is not True:
            reasons.append(f"{name}: {v.get('reason') or v.get('note') or 'not verified'}")
    if tsa_ca_file and not p["tokens"]:
        # 0.14.0 (Decision 5): a TSA trust anchor given asks for a verified time; a bundle with no RFC 3161 token has
        # none to verify, so the check is made and is False (until 0.13.0 it was not made, and verified was True)
        res["checks"]["rfc3161"] = False
        reasons.append("rfc3161: tsa_ca_file given but the bundle carries no RFC 3161 token: no time to verify")
    if gen_times and cert is not None and cert.get("read"):
        inside = all(cert["not_before"] <= g <= cert["not_after"] for g in gen_times)
        res["checks"]["signing_time_in_certificate"] = inside
        if not inside:
            reasons.append("signing time: a verified timestamp falls outside the leaf certificate's validity")
    elif cert is not None and p["tokens"]:
        res["checks"]["signing_time_in_certificate"] = None
        reasons.append("signing time: no verified timestamp, so the certificate's validity at signing is not checked")
    if "signing_time_in_certificate" not in res["checks"] and cert is not None:
        # no RFC 3161 token in the bundle: the time of signing would come from the transparency log entry
        # (integratedTime), which is not verified here — said, not left to be inferred from a missing check
        res["not_verified"].append("the time of signing, hence that the certificate was valid then (the bundle carries "
                                   "no RFC 3161 token; the log entry's integratedTime is not verified)")
    return _conclude(res, reasons)


def _conclude(res: Dict[str, Any], reasons: List[str]) -> Dict[str, Any]:
    made = res["checks"]
    if any(x.startswith("signature: statement _type is not") for x in reasons):
        res["not_verified"].append(OLD_STATEMENT)
    res["verified"] = made.get("signature") is True and all(v is True for v in made.values())
    if not res["verified"]:
        res["error"] = "; ".join(reasons)[:800] or "not verified"
    return res
