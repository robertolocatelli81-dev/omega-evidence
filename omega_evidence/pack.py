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
omega_evidence.pack — self-describing evidence pack.

An evidence pack is a JSON object that MUST declare its own limits
(`honest_scope`, containing an explicit "NOT ..." disclaimer) and carries a
`pack_sha3` recomputed over the body (everything except pack_sha3 itself). A
pack that omits or overclaims its limits is rejected by the verifier.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from .canonical import sha3
from .signing import Identity


import re as _re

# 0.8.3 review r3: ASCII word boundaries and ASCII case folding, the semantics of Go's RE2, Node without the u flag and
# Java without UNICODE_CASE — Python's Unicode \b and its i ≡ ı (U+0131) folding made "does NOTé" and "certıfied" verdicts differ
_SCOPE_LIMIT = _re.compile(r"\bNOT\b", _re.ASCII)   # standalone word, not NOTE/NOTHING/CANNOT
_SCOPE_OVERCLAIM = _re.compile(r"\b(accredited|certified|qualified|guaranteed)\b", _re.I | _re.ASCII)


def _honest_scope_declares_limit(scope: str) -> bool:
    """A real disclaimer: contains a standalone 'NOT' AND does not simultaneously assert
    accreditation/certification (an honesty gate must not be satisfied by an overclaim)."""
    if not isinstance(scope, str) or not _SCOPE_LIMIT.search(scope):
        return False
    # 'NOT accredited' is fine; a bare positive 'fully accredited' with no negation of it is not
    if _SCOPE_OVERCLAIM.search(scope) and not _re.search(r"\bNOT\b[^.]{0,40}(accredit|certif|qualif|guarant)", scope, _re.I | _re.ASCII):
        return False
    return True


def build_pack(kind: str, body: Dict[str, Any], honest_scope: str) -> Dict[str, Any]:
    """Assemble a pack with a mandatory honest_scope and a recomputable hash.
    Raises if honest_scope does not declare a limit ('NOT ...')."""
    if not _honest_scope_declares_limit(honest_scope):
        raise ValueError("honest_scope must declare a real limitation: a standalone 'NOT ...' "
                         "clause, and it must not simultaneously assert accreditation/certification")
    pack = {"kind": kind,
            "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "honest_scope": honest_scope, **body}
    pack["pack_sha3"] = sha3({k: v for k, v in pack.items() if k != "pack_sha3"})
    return pack


def write_pack(path: str, pack: Dict[str, Any]) -> str:
    Path(path).write_text(json.dumps(pack, ensure_ascii=False, indent=1), encoding="utf-8")
    return path


def _recomputed_digest(pack_path: str, what: str) -> str:
    """The pack's SHA3 recomputed from its body as the verifier computes it (the same strict reading, the same canonical
    form); ValueError when the file is not a pack object or when its declared `pack_sha3` is not that digest."""
    from .ledger import loads_strict, read_input
    try:
        body = loads_strict(read_input(pack_path).decode("utf-8").strip(" \t\r\n"))
    except (OSError, ValueError, RecursionError) as e:   # classe-ok: C155 loads_strict refuses past 512 levels first, one answer from CPython 3.9 to 3.14
        raise ValueError(f"{what}: the pack cannot be read as the verifier reads it: {type(e).__name__}: {e}"[:300]) from None
    if not isinstance(body, dict):
        raise ValueError(f"{what}: the pack is not a JSON object")
    try:
        digest = sha3({k: v for k, v in body.items() if k != "pack_sha3"}, from_text=True)
    except (ValueError, TypeError, RecursionError) as e:   # classe-ok: C155 at most 512 levels here, one answer from CPython 3.9 to 3.14
        raise ValueError(f"{what}: the pack body is not canonicalisable: {type(e).__name__}") from None
    if body.get("pack_sha3") != digest:
        raise ValueError(f"{what}: the declared pack_sha3 is not the digest of the pack body (stale or tampered); "
                         "nothing was signed or recorded")
    return digest


def anchor_pack(pack_path: str, ledger_path: str) -> Dict[str, Any]:
    """Record the pack's pack_sha3 in a hash-chained ledger, so the verifier's
    'anchored' tier actually binds THIS pack to the ledger (not just 'a ledger
    exists beside it'). Returns the ledger entry.

    The digest recorded is the one recomputed from the pack body, and it must equal the declared `pack_sha3`, else
    ValueError and nothing is appended (until 0.13.0 the declared field was recorded as read: a pack whose `pack_sha3`
    named another pack's body anchored that other pack — measured 20/11/2026)."""
    from .ledger import Ledger
    entry = {"anchored_pack_sha3": _recomputed_digest(pack_path, "anchor_pack"),
             "anchored_utc": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    Ledger(ledger_path).append(entry)
    return entry


def _sig_sidecar(pack_path: str) -> Path:
    p = str(pack_path)
    return Path(p[:-5] + ".sig.json" if p.endswith(".json") else p + ".sig.json")


def _ts_sidecar(pack_path: str) -> Path:
    p = str(pack_path)
    return Path(p[:-5] + ".tsr.json" if p.endswith(".json") else p + ".tsr.json")


def sign_pack(pack_path: str, identity: Identity) -> Dict[str, Any]:
    """Sign the pack's pack_sha3 and write the signature sidecar. The sidecar
    declares `sig_alg` (crypto-agility) so the format can migrate to post-quantum
    without breaking existing packs; a legacy sidecar without it reads as ed25519.

    What is signed is the digest recomputed from the pack body, and it must equal the declared `pack_sha3`, else
    ValueError and no sidecar is written — the rule `pq_cosign` already applied (until 0.13.0 the declared field was
    signed as read: a pack file whose `pack_sha3` named another pack's body got the producer's signature over that
    other pack — measured 20/11/2026)."""
    digest = _recomputed_digest(pack_path, "sign_pack")
    side = {"signer_id": identity.name, "sig_alg": getattr(identity, "sig_alg", "ed25519"),
            "public_key_b64": identity.public_key_b64,
            "fingerprint": identity.fingerprint, "signed_pack_sha3": digest,
            "signature_b64": identity.sign(digest.encode()),
            "signed_utc": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    _sig_sidecar(pack_path).write_text(json.dumps(side, ensure_ascii=False, indent=1),
                                       encoding="utf-8")
    return side


def add_pq_signature(pack_path: str, pq_sig_alg: str, pq_public_key_b64: str,
                     pq_signature_b64: str) -> Dict[str, Any]:
    """Attach a post-quantum co-signature to an already-signed pack, making it a
    HYBRID (classical Ed25519 + PQ). The PQ signature must have been produced by a
    real validated backend over the same pack_sha3 hex. The verifier reports the
    pack as pq-protected only if this PQ signature actually verifies — never for
    mere presence of the fields."""
    side_path = _sig_sidecar(pack_path)
    side = json.loads(side_path.read_text(encoding="utf-8"))
    side["pq_sig_alg"] = pq_sig_alg
    side["pq_public_key_b64"] = pq_public_key_b64
    side["pq_signature_b64"] = pq_signature_b64
    side_path.write_text(json.dumps(side, ensure_ascii=False, indent=1), encoding="utf-8")
    return side


def pq_cosign(pack_path: str, signer) -> Dict[str, Any]:
    """Attach an ML-DSA-65 co-signature made by `signer` (MlDsaFileSigner / AwsKmsMlDsaSigner) over the SAME bytes
    the Ed25519 sidecar signs (the pack_sha3 hex string), making the pack HYBRID. The signature is self-verified
    against the signer's declared public key right after signing (a KMS alias re-pointed between GetPublicKey
    and Sign, or a wrong backend key, is caught here and not by the relying party). The pack must already carry
    the classical sidecar (`sign_pack`): hybrid means BOTH, never the PQ layer alone."""
    import base64 as _b64
    from .pqbackends import mldsa as _m
    side_path = _sig_sidecar(pack_path)
    if not side_path.exists():
        raise RuntimeError("pq_cosign: sign the pack with the classical identity first (sign_pack)")
    side = json.loads(side_path.read_text(encoding="utf-8"))
    body = json.loads(Path(pack_path).read_text(encoding="utf-8"))
    # content-binding (council 16/09 r1): the digest is RECOMPUTED from the pack body; the declared pack_sha3 and
    # the sidecar's signed_pack_sha3 must both equal it, else a stale sidecar would get a fresh PQ co-signature
    digest = sha3({k: v for k, v in body.items() if k != "pack_sha3"}) if isinstance(body, dict) else ""
    if not _re.fullmatch(r"[0-9a-f]{64}", digest or "") or body.get("pack_sha3") != digest \
            or side.get("signed_pack_sha3") != digest:
        raise RuntimeError("pq_cosign: pack_sha3 / signed_pack_sha3 do not match the pack body (stale or tampered)")
    sig = signer.sign(digest.encode())
    if not _m.verify_fn(signer.public_key_b64, _b64.b64encode(sig).decode(), digest.encode()):
        raise RuntimeError("pq_cosign: the post-quantum signature does not verify against the declared key (refused)")
    return add_pq_signature(pack_path, _m.ALG, signer.public_key_b64, _b64.b64encode(sig).decode())


def stamp_pack(pack_path: str, tsa_url: str, capture_ltv: bool = False,
               fetch_crl: bool = False, ca_file: Optional[str] = None) -> Dict[str, Any]:
    """Timestamp the pack file bytes via an RFC 3161 TSA and write the sidecar.
    With `capture_ltv=True`, also embed LTV validation material (the TSA cert chain,
    and with `fetch_crl=True` the CRL bytes at stamping time) so the timestamp stays
    validatable long after the certificates expire — RFC 4998 / eIDAS LTA spirit.

    `ca_file` (PEM trust anchor of the TSA): with it the captured material says whether the token verifies against it
    (`validation_material.token_verified`); `fetch_crl=True` downloads a CRL only then, and only those named by the
    signer's chain (the rule is in the docstring of `timestamp`). Without `ca_file`, or with a token that does not
    verify, no CRL is asked and `validation_material.crl_fetch.reason` says so. The material also names the transport
    of the reply (`tsa_transport`: "http" or "https"): over plain http a reply that is not verified against a trust
    anchor could have been written by anyone on the path."""
    from urllib.parse import urlparse
    from .canonical import sha256_bytes
    from .timestamp import extract_validation_material, stamp
    data = Path(pack_path).read_bytes()
    digest = sha256_bytes(data)
    r = stamp(digest, tsa_url)
    if r.get("anchored"):
        side = {"digest_sha256": digest, "tsa": r["tsa"], "tsr_b64": r["tsr_b64"],
                "stamped_utc": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        if capture_ltv:
            side["validation_material"] = extract_validation_material(
                r["tsr_b64"], fetch_crl=fetch_crl, ca_file=ca_file, expected_digest_hex=digest)
            side["validation_material"]["tsa_transport"] = urlparse(tsa_url).scheme.lower()
        _ts_sidecar(pack_path).write_text(json.dumps(side, ensure_ascii=False, indent=1),
                                          encoding="utf-8")
    return r
