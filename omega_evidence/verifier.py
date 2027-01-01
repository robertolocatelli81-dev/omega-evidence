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
omega_evidence.verifier — one offline verifier for any evidence pack.

Layers (each PASS / FAIL / SKIP; SKIP is honest, never a false green):
  pack-json · honest-scope · pack-sha3 · ledger-chain · rfc3161 · producer-
  signature · trusted-signer · authenticity — plus `internal` (FAIL with
  assessed=false) when the verifier itself fails: NOT_ASSESSED, never a finding.

Every file it reads (pack, sidecars, ledger, trust store) must be a regular file of at
  most ledger.MAX_INPUT_BYTES (64 MiB); it is opened without blocking and read once. A
  file that is not regular, or is larger, fails its layer as an unreadable file does.

Graduated authenticity (strongest first):
  trusted-signed  — producer signature valid AND key trusted in the registry
  signed          — producer signature valid under the sidecar's key; no registry, so the key is NOT checked
                    (integrity, not identity; `signer_id` is a label the signature does not cover)
  anchored        — valid ledger chain (integrity/time); an RFC 3161 token is recorded and bound, not a tier
  none            — internal consistency only  →  FAIL, cannot authenticate

A signature sidecar whose `sig_alg` is a non-canonical spelling of a supported name ("eD25519", "ed2 5519") is a
  FAIL of the producer-signature layer (0.10.0); one whose algorithm is genuinely unknown here is SKIP, the pack
  falls to the tier its other layers earn, and both the producer-signature and the authenticity layer say that a
  signature is present and was not verified. `require_signed` makes either a FAIL (fail-closed).

`authenticated` is true only for trusted-signed (0.14.0; until 0.13.0 also for signed). A `trust_store` given
  requires a signature, as `require_signed` does: no sidecar, or an algorithm this verifier cannot check, is FAIL.

A bare fabricated pack (no ledger, no signature) cannot pass. A SELF-MADE ledger anchor,
  however, only proves integrity/time — read `authenticated` (not just `valid`). The RFC 3161
  layer is SKIP here as in Go/Java/Node (no trust anchor reaches verify_pack; the cryptographic
  check is `timestamp.verify(tsr_b64, digest, ca_file=...)` for the operator) — 0.8.3 r6/r7.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
import os
import re as _re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import hashlib
from ._nucleo import arguments as _arguments
from .canonical import sha3, sha256_bytes
from .pack import _honest_scope_declares_limit
from .ledger import entries_text, loads_strict, read_input, verify_text_reason
from .signing import verify_pq_alg, verify_signature
from .trust import TrustRegistry


# PQ algorithms this project implements a backend for. Membership does not mean a backend is LOADED here: that is the
# point — a known algorithm with no loaded backend is an absence on this host, an unknown name is a judgment.
KNOWN_PQ_ALGS = frozenset({"ml-dsa-65", "slh-dsa-sha2-128s"})

# The classical producer-signature algorithms the four verifiers implement, by their canonical names (0.10.0: one
# list in the four; the classical layer is Ed25519 only — a PQ backend is never a producer signature).
SUPPORTED_SIG_ALGS = ("ed25519",)


def _fold_alg(s: str) -> str:
    """The shape under which a VARIANT of a supported algorithm name is recognised (0.10.0): ASCII letters lowercased,
    every character that is not an ASCII letter or digit dropped (spaces, tabs, hyphens, underscores, non-ASCII). So
    "eD25519", "ED25519", "ed2 5519", "ed-25519", "ed25519\\n" all fold to "ed25519" and are REFUSED as non-canonical
    spellings of a supported name — until 0.9.1 each was an "unsupported algorithm" SKIP, and a signed pack that was
    also anchored verified `valid` on a one-bit change of this field (measured 28/09/2026 by the fuzzer: seeds 1 and 2).
    A name that folds to something else is genuinely unknown (declared limit: a non-ASCII look-alike letter makes a
    name unknown, not a variant). The same rule, character for character, is in the Go, Java and Node verifiers."""
    out = []
    for ch in s:
        if "A" <= ch <= "Z":
            out.append(chr(ord(ch) + 32))
        elif "a" <= ch <= "z" or "0" <= ch <= "9":
            out.append(ch)
    return "".join(out)


def _layer(name: str, status: str, detail: str = "") -> Dict[str, str]:
    return {"layer": name, "status": status, "detail": detail}


def _rollup(layers: List[Dict[str, str]]) -> Dict[str, Any]:
    # A layer may carry assessed=False: it FAILED only because this host could not perform the check (no registered
    # backend for a known PQ algorithm), not because the pack is bad. The roll-up says the run was inconclusive only
    # when EVERY failing layer is of that kind — an absence must never hide a real finding on another layer.
    # `valid` keeps its meaning and stays False either way: fail-closed, never a pass on a check that did not run.
    checked = [x for x in layers if x["status"] in ("PASS", "FAIL")]
    valid = bool(checked) and all(x["status"] == "PASS" for x in checked)
    judged = [x for x in layers if x["status"] == "FAIL" and x.get("assessed", True)]
    absent = [x for x in layers if x.get("assessed") is False]
    # FAIL > NOT_ASSESSED > PASS. An adverse finding wins; otherwise a check that could not run here makes the run
    # inconclusive even if it was OPTIONAL, because a capable runtime may well reject what this one could not read.
    return {"valid": valid, "assessed": bool(judged) or not absent, "layers": layers,
            "verified_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


# Closed schemas (2026-10-10): the two sidecars and the ledger entry are exactly what pack.py / ledger.py write. Measured on 0.10.0:
# a `.sig.json` with a key nobody defined verified valid+authenticated with no trace in the receipt (the sidecar lies outside every
# digest); a ledger entry written with an extra top-level key (hash recomputed over it) verified too. The pack's own top level is
# kind-defined (build_pack merges the body): its keys outside the format's four are REPORTED, not refused (layer `pack-fields`).
SIG_SIDECAR_KEYS = frozenset({"signer_id", "sig_alg", "public_key_b64", "fingerprint", "signed_pack_sha3", "signature_b64", "signed_utc",
                              "pq_sig_alg", "pq_public_key_b64", "pq_signature_b64"})
TSR_SIDECAR_KEYS = frozenset({"digest_sha256", "tsa", "tsr_b64", "stamped_utc", "validation_material"})
LEDGER_ENTRY_KEYS = frozenset({"idx", "ts", "data", "prev_hash", "self_hash", "anchored_pack_sha3", "anchored_utc"})   # + the anchor fields r4 reads at the top level, like Go/Java/Node
PACK_FORMAT_KEYS = frozenset({"kind", "generated_utc", "honest_scope", "pack_sha3"})


def _unknown(obj, allowed) -> List[str]:
    return sorted(k for k in obj if k not in allowed) if isinstance(obj, dict) else []


def _ledger_sidecar(path: str) -> Optional[str]:
    cand = path[:-5] + ".ledger.jsonl" if path.endswith(".json") else path + ".ledger.jsonl"
    return cand if os.path.exists(cand) else None


def _anchors_pack(entry: Any, digest: str) -> bool:
    """True only if the entry is a DELIBERATE anchor for this pack: the pack_sha3
    appears in the dedicated `anchored_pack_sha3` field (top-level or under a
    `data` wrapper). FIX NEMESIS re-attack: a value-search over ALL fields let an
    attacker anchor a fabricated pack by logging its pack_sha3 in a junk field of
    an unrelated entry — a dedicated field cannot be triggered incidentally."""
    def _field(e):
        if isinstance(e, dict):
            if e.get("anchored_pack_sha3") == digest:
                return True
            data = e.get("data")
            if isinstance(data, dict) and data.get("anchored_pack_sha3") == digest:
                return True
        return False
    return _field(entry)


def _read_pack(path: str) -> Dict[str, Any]:
    """For callers of the _check_* helpers without a pack already read (verify_pack passes its own)."""
    try:
        pk = loads_strict(read_input(path).decode("utf-8"))   # r5: the same parser as the integrity layer
    except (OSError, ValueError, RecursionError):
        return {}
    return pk if isinstance(pk, dict) else {}


def _check_ledger(path: str, ledger_path: Optional[str], layers: List, pack: Optional[Dict[str, Any]] = None) -> bool:
    lp = ledger_path or _ledger_sidecar(path)
    if not lp:
        layers.append(_layer("ledger-chain", "SKIP", "no ledger beside pack"))
        return False
    try:
        # ONE bounded, non-blocking read of a regular file (25/09/2026: a FIFO blocked, /dev/zero exhausted memory); a
        # non-UTF-8 byte, a non-object line or an unreadable file is a FAIL verdict, never a traceback (probe 21/09/2026)
        text = read_input(lp).decode("utf-8")
        ok, bad, why = verify_text_reason(text)
    except (ValueError, OSError, RecursionError) as e:
        layers.append(_layer("ledger-chain", "FAIL", f"{lp}: unreadable ledger ({type(e).__name__}: {str(e)[:120]})"))
        return False
    if not ok:   # 0.15.0: a first broken entry that lacks a core field or has ts/data of another type is named (the four)
        layers.append(_layer("ledger-chain", "FAIL", f"{lp}: broken chain" + (f" ({why})" if why else "")))
        return False
    # A valid chain is not enough: the pack must actually be RECORDED in the ledger.
    # An empty or unrelated ledger must NOT anchor a fabricated pack.
    pk = pack if isinstance(pack, dict) else _read_pack(path)
    pack_sha3 = pk.get("pack_sha3", "")
    if not isinstance(pack_sha3, str):   # r7: a non-string digest never anchors (the three: "" for a non-string)
        pack_sha3 = ""
    entries = entries_text(text)   # r4: the whole entry, as Go/Java/Node read it
    if not entries:
        layers.append(_layer("ledger-chain", "FAIL", f"{lp}: ledger empty — nothing anchored"))
        return False
    bad = [(e.get("idx") if isinstance(e, dict) else None, _unknown(e, LEDGER_ENTRY_KEYS)) for e in entries if _unknown(e, LEDGER_ENTRY_KEYS)]
    if bad:   # closed entry schema (2026-10-10)
        layers.append(_layer("ledger-chain", "FAIL", f"{lp}: {len(bad)} entry(ies) with a top-level field outside the closed schema, first at idx {bad[0][0]}: " + ', '.join(bad[0][1])[:120]))   # the KEYS are cut, never the path (a long path cut them out, 11/10/2026)
        return False
    if not pack_sha3 or not any(_anchors_pack(e, pack_sha3) for e in entries):
        layers.append(_layer("ledger-chain", "FAIL",
                             "valid chain but this pack is not anchored (no anchored_pack_sha3 entry)"))
        return False
    layers.append(_layer("ledger-chain", "PASS", f"{lp}: pack_sha3 recorded"))
    return True


_B64_ALPHABET = _re.compile(r"[A-Za-z0-9+/]*={0,2}")


def _b64_canon(v: Any) -> Optional[bytes]:
    """The bytes of a non-empty string in canonical standard base64 (RFC 4648 §4: no whitespace, no URL-safe letters,
    padding only to a multiple of 4 and re-encoding gives the same text), else None. The same rule in the four."""
    if not isinstance(v, str) or not v or len(v) % 4 or not _B64_ALPHABET.fullmatch(v):
        return None
    try:
        raw = base64.b64decode(v, validate=True)
    except (ValueError, TypeError):
        return None
    return raw if base64.b64encode(raw).decode("ascii") == v else None


def _der_one_sequence(b: bytes) -> bool:
    """True when `b` is exactly one DER SEQUENCE: tag 0x30, a definite length in its shortest form (X.690 §10.1, at most
    four length octets), and the value ends where the bytes end. A TimeStampResp (RFC 3161 §2.4.2) and a Certificate
    (RFC 5280 §4.1) are each one. Read without any trust anchor: the form, not the signature."""
    if len(b) < 2 or b[0] != 0x30:
        return False
    first = b[1]
    if first < 0x80:
        n, head = first, 2
    else:
        k = first & 0x7F
        if k == 0 or k > 4 or len(b) < 2 + k or b[2] == 0:
            return False                     # 0x80 = indefinite (not DER), or a leading zero octet
        n = int.from_bytes(b[2:2 + k], "big")
        if n < 0x80:
            return False                     # the long form for a length the short form holds
        head = 2 + k
    return head + n == len(b)


# validation_material (0.14.0, the four): the keys extract_validation_material and stamp_pack have written in
# every release (0.5.0 … 0.13.0, read from each tag's timestamp.py and pack.py), each with its type; anything else FAIL
VM_KEYS = frozenset({"available", "note", "tsa_transport", "certs_der_b64", "cert_count", "subjects",
                     "crl_distribution_points", "crls_b64", "crl_fetch", "token_verified"})
VM_UNAVAILABLE_KEYS = frozenset({"available", "note", "tsa_transport"})
CRL_FETCH_KEYS = frozenset({"fetched", "reason", "chain_certificates"})


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _str_list(v: Any) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def _vm_problem(vm: Any) -> str:
    """"" when `validation_material` has the closed shape; else the first reason, the same text in the four."""
    if not isinstance(vm, dict):
        return "not a JSON object"
    unk = _unknown(vm, VM_KEYS)
    if unk:
        return "field(s) outside the closed schema: " + ", ".join(unk)[:120]
    if not isinstance(vm.get("available"), bool):
        return "available is not a boolean"
    if "note" in vm and not isinstance(vm["note"], str):
        return "note is not a string"
    if "tsa_transport" in vm and vm["tsa_transport"] not in ("http", "https"):
        return "tsa_transport is not http or https"
    if not vm["available"]:
        unk = _unknown(vm, VM_UNAVAILABLE_KEYS)
        return ("material not available, yet it carries: " + ", ".join(unk)[:120]) if unk else ""
    for k in ("certs_der_b64", "cert_count", "subjects", "crl_distribution_points"):
        if k not in vm:
            return k + " missing"
    certs = vm["certs_der_b64"]
    if not isinstance(certs, list) or not all(_der_one_sequence(_b64_canon(c) or b"") for c in certs):
        return "certs_der_b64 is not an array of canonical base64 DER certificates"
    if not _is_int(vm["cert_count"]) or vm["cert_count"] != len(certs):
        return "cert_count is not the number of certs_der_b64"
    if not _str_list(vm["subjects"]) or not _str_list(vm["crl_distribution_points"]):
        return "subjects and crl_distribution_points must be arrays of strings"
    if "crls_b64" in vm:
        crls = vm["crls_b64"]
        if not isinstance(crls, list):
            return "crls_b64 is not an array"
        for c in crls:
            if not isinstance(c, dict) or not isinstance(c.get("url"), str):
                return "a crls_b64 entry is not an object with a url string"
            if set(c) == {"url", "error"}:
                if not isinstance(c["error"], str):
                    return "a crls_b64 error is not a string"
            elif set(c) == {"url", "crl_b64", "bytes"}:
                raw = _b64_canon(c["crl_b64"])
                if raw is None or not _is_int(c["bytes"]) or c["bytes"] != len(raw):
                    return "a crls_b64 entry is not canonical base64 with its byte count"
            else:
                return "a crls_b64 entry has neither {url, crl_b64, bytes} nor {url, error}"
    if "crl_fetch" in vm:
        cf = vm["crl_fetch"]
        if not isinstance(cf, dict) or _unknown(cf, CRL_FETCH_KEYS) or not isinstance(cf.get("fetched"), bool):
            return "crl_fetch is not an object {fetched, reason?, chain_certificates?}"
        if "reason" in cf and not isinstance(cf["reason"], str):
            return "crl_fetch.reason is not a string"
        if "chain_certificates" in cf and not (_is_int(cf["chain_certificates"]) and cf["chain_certificates"] >= 0):
            return "crl_fetch.chain_certificates is not a non-negative integer"
    if "token_verified" in vm and not (vm["token_verified"] is None or isinstance(vm["token_verified"], bool)):   # 0 == False
        return "token_verified is not true, false or null"
    return ""


TSR_FORM_MSG = "malformed sidecar: tsr_b64 is not canonical base64 of one DER SEQUENCE (checked without a trust anchor)"


def _check_timestamp(path: str, layers: List, pack_bytes: Optional[bytes] = None) -> str:
    ts_side = path[:-5] + ".tsr.json" if path.endswith(".json") else path + ".tsr.json"
    if not os.path.exists(ts_side):
        layers.append(_layer("rfc3161", "SKIP", "no RFC 3161 sidecar"))
        return "SKIP"
    try:
        if pack_bytes is None:
            pack_bytes = read_input(path)
        side = loads_strict(read_input(ts_side).decode("utf-8"))   # 0.8.3 review: json.loads let a float / duplicate
        if not isinstance(side, dict):                                # key sidecar through (PASS in Python, FAIL in the other three)
            raise ValueError("sidecar is not a JSON object")
    except (OSError, ValueError, RecursionError) as e:
        layers.append(_layer("rfc3161", "FAIL", f"malformed sidecar: {e}"))
        return "FAIL"
    current = sha256_bytes(pack_bytes)   # the bytes verify_pack read: the digest is bound to what was verified
    if _unknown(side, TSR_SIDECAR_KEYS):   # closed sidecar schema (2026-10-10)
        layers.append(_layer("rfc3161", "FAIL", "malformed sidecar: field(s) outside the closed schema: " + ", ".join(_unknown(side, TSR_SIDECAR_KEYS))[:120]))
        return "FAIL"
    if current != side.get("digest_sha256"):
        layers.append(_layer("rfc3161", "FAIL", "pack changed after stamping"))
        return "FAIL"
    # FORM BEFORE CAPABILITY (0.14.0, the four): the token is not verified here (no trust anchor reaches verify_pack),
    # but whether it is a token at all is visible without one — canonical base64 of one DER SEQUENCE (a TimeStampResp).
    # Until 0.13.0 any text, or none, was a SKIP "token recorded" (measured 20/11/2026: "not a token at all!!")
    if not _der_one_sequence(_b64_canon(side.get("tsr_b64")) or b""):
        layers.append(_layer("rfc3161", "FAIL", TSR_FORM_MSG))
        return "FAIL"
    vm_why = _vm_problem(side["validation_material"]) if "validation_material" in side else ""
    if vm_why:   # 0.14.0: a closed schema (until 0.13.0 any object was read and its cert_count printed as found)
        layers.append(_layer("rfc3161", "FAIL", "malformed sidecar: validation_material: " + vm_why))
        return "FAIL"
    from .timestamp import verify
    r = verify(side["tsr_b64"], current)
    st = "PASS" if r.get("verified") is True else ("SKIP" if r.get("verified") is None else "FAIL")
    why = r.get("note", "") or ("" if st != "FAIL" else r.get("reason", ""))    # FAIL: openssl's reason (after 0.11.4)
    layers.append(_layer("rfc3161", st, (str(side.get("tsa", "")) + " — " + str(why)).strip(" —")))   # r6: say WHY it is SKIP
    vm = side.get("validation_material")     # LTV material captured at stamping time (its shape checked above)
    if isinstance(vm, dict) and vm.get("available"):
        crls = [c for c in vm.get("crls_b64", []) if "crl_b64" in c]
        layers.append(_layer("ltv-material", "SKIP",
                             f"captured: {len(vm['certs_der_b64'])} cert(s), {len(crls)} CRL(s) "
                             "— TSA chain preserved for long-term validation"))
    return st


def _check_pq_cosignature(side: dict, digest: str, layers: List, expected_pq: Optional[str] = None,
                          require_pq: bool = False) -> Optional[bool]:
    """Report a post-quantum co-signature (hybrid pack) with PINNED semantics (0.7.0, the cryptovalid 0.13.0 rules):
    - PASS "pq-protected" only when a registered PQ backend verifies it AND the key equals the one the relying
      party pinned (`expected_pq`: given directly or taken from the trust registry);
    - a valid signature by an UNPINNED key is SKIP "pq-present-unpinned" (anyone can add their own layer);
    - present but no backend → SKIP "pq-present-unverified"; a backend that rejects it → FAIL;
    - with `require_pq` (or a pinned key) a missing / foreign / unverifiable layer is FAIL: a required layer that
      cannot be confirmed is not a pass. A classical alg declared as pq_sig_alg is never pq-protected.
    Returns True (protected) / None (present, not confirmed) / False (absent or broken)."""
    from .pqbackends import autoload
    autoload()
    palg = side.get("pq_sig_alg")
    required = bool(require_pq or expected_pq)
    if "pq_sig_alg" in side and (not isinstance(palg, str) or not palg):
        # present but not a string, or "": malformed, never "unregistered" and never "absent" (25/09/2026: "" read as
        # absent while null was a FAIL — a present field is judged, whatever its value)
        layers.append(_layer("pq-signature", "FAIL", "pq_sig_alg is not a non-empty string"))
        return False
    if not palg:
        if required:
            layers.append(_layer("pq-signature", "FAIL", "post-quantum layer required but absent (stripped or never signed)"))
        return False
    pk = side.get("pq_public_key_b64", "")
    if expected_pq and pk != expected_pq:
        layers.append(_layer("pq-signature", "FAIL", f"{palg} co-signature by a key other than the pinned one"))
        return False
    # FORM BEFORE CAPABILITY (24/09/2026): whether the co-signature is well-formed base64 is visible WITHOUT any
    # backend, so it must be judged before the backend is probed. Probing first handed a real defect of the artifact
    # to the absence side on hosts with no backend, while a capable host called the same bytes a FAIL.
    if required and palg in KNOWN_PQ_ALGS and not (_b64_canon(pk) and _b64_canon(side.get("pq_signature_b64", ""))):
        # Only for a REQUIRED layer of a KNOWN algorithm, whose encoding is defined: an optional layer keeps its SKIP
        # contract, and a registered third-party backend may use an encoding of its own. Same scope as the Node, Java
        # and Go verifiers, which apply their strict base64 inside the ml-dsa-65 branch.
        layers.append(_layer("pq-signature", "FAIL", f"{palg} co-signature is not strict base64 (checked without a backend)"))
        return False
    r = verify_pq_alg(palg, pk, side.get("pq_signature_b64", ""), digest.encode())
    if r is None:
        lay = _layer("pq-signature", "FAIL" if required else "SKIP",
                     f"{palg} is not a registered PQ backend (pq-present-unverified"
                     + (": a required layer that cannot be checked is not a pass)" if required else ")"))
        if palg in KNOWN_PQ_ALGS:
            # A PQ algorithm this project knows, with no backend registered HERE: the check did not run. Still FAIL
            # (fail-closed), but marked so the roll-up does not report our missing backend as a finding about the pack.
            lay["assessed"] = False
        layers.append(lay)
        return None
    if not r:
        layers.append(_layer("pq-signature", "FAIL", f"{palg} co-signature invalid"))
        return False
    if not expected_pq:
        layers.append(_layer("pq-signature", "FAIL" if required else "SKIP",
                             f"{palg} co-signature valid against the key INSIDE the sidecar only (pq-present-unpinned): "
                             "pin the signer's post-quantum key in the trust registry or pass expected_pq_public_key_b64"))
        return None
    layers.append(_layer("pq-signature", "PASS", f"pq-protected ({palg}, pinned key)"))
    return True


_SIGNED_UTC = _re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\+00:00")


def _signed_utc_ok(v: Any) -> bool:
    """The form pack.sign_pack writes: datetime.now(timezone.utc).isoformat(timespec="seconds"), i.e.
    YYYY-MM-DDTHH:MM:SS+00:00 in ASCII digits, a real calendar instant (year >= 1, second <= 59). Same rule in the four."""
    if not isinstance(v, str) or not _SIGNED_UTC.fullmatch(v):
        return False
    y, mo, d, h, mi, se = int(v[0:4]), int(v[5:7]), int(v[8:10]), int(v[11:13]), int(v[14:16]), int(v[17:19])
    leap = (y % 4 == 0 and y % 100 != 0) or y % 400 == 0
    dim = [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    return y >= 1 and 1 <= mo <= 12 and 1 <= d <= dim[mo - 1] and h <= 23 and mi <= 59 and se <= 59


def _fingerprint_of(pk_raw: bytes) -> str:
    """signing.Identity.fingerprint, derived from the public key: "ed25519:" + first 8 + "\u2026" + last 8 hex digits
    of SHA-256(raw key)."""
    h = hashlib.sha256(pk_raw).hexdigest()
    return f"ed25519:{h[:8]}\u2026{h[-8:]}"


def _check_signature_and_trust(path: str, trust_store: Optional[str], layers: List,
                               expected_pq: Optional[str] = None, require_pq: bool = False,
                               pack: Optional[Dict[str, Any]] = None, require_signed: bool = False):
    """Returns (sig_status, trusted, trust_failed, why). `why` is "" ordinarily; "unverified" when a signature is
    PRESENT but its algorithm is unknown here, so it was not checked (the authenticity layer says so: never a silent
    downgrade to "anchored"); "required" when `require_signed` was not met (no sidecar, or a signature that could not
    be verified) — then the layer is FAIL, fail-closed, like a required post-quantum layer."""
    sig_side = path[:-5] + ".sig.json" if path.endswith(".json") else path + ".sig.json"
    # a trust registry asks for an identity, which only a verified signature can give: it requires one (0.14.0,
    # the four; until 0.13.0 a pack with no signature, or an unknown algorithm, was exit 0 beside a trust store)
    require_signed = bool(require_signed or trust_store)
    if not os.path.exists(sig_side):
        if require_signed:
            layers.append(_layer("producer-signature", "FAIL", "signature required but the pack is not signed"))
            return "FAIL", False, False, "required"
        layers.append(_layer("producer-signature", "SKIP", "pack not signed"))
        return "SKIP", False, False, ""
    try:
        side = loads_strict(read_input(sig_side).decode("utf-8").strip(" \t\r\n"))
        if not isinstance(side, dict):
            raise ValueError("sidecar is not a JSON object")
    except (OSError, ValueError) as e:              # unreadable (permissions, race) is a FAIL, not a crash (council r2)
        layers.append(_layer("producer-signature", "FAIL", f"malformed sidecar: {e}"))
        return "FAIL", False, False, ""
    pk_obj = pack if isinstance(pack, dict) else _read_pack(path)
    current = pk_obj.get("pack_sha3", "")
    # The classical layer is Ed25519 ONLY — the same rule as the Go/Java/JS verifiers (council 16/09 r1: a
    # registered PQ backend must never be accepted here as the producer signature; a sig_alg that is not a
    # string is a malformed sidecar, never a crash)
    if _unknown(side, SIG_SIDECAR_KEYS):   # closed sidecar schema (2026-10-10)
        layers.append(_layer("producer-signature", "FAIL", "malformed sidecar: field(s) outside the closed schema: " + ", ".join(_unknown(side, SIG_SIDECAR_KEYS))[:120]))
        return "FAIL", False, True, "sidecar field outside the closed schema"
    alg = side.get("sig_alg", "ed25519")
    if not isinstance(alg, str) or not alg:   # 25/09/2026: "" is a present, malformed field (it was an "unsupported" SKIP)
        layers.append(_layer("producer-signature", "FAIL", "malformed sidecar fields: sig_alg is not a non-empty string"))
        return "FAIL", False, False, ""
    if alg not in SUPPORTED_SIG_ALGS:
        # 0.10.0 (measured 28/09/2026): a one-bit change of this field ("eD25519") used to be an "unsupported
        # algorithm" SKIP, and a signed pack that was also anchored stayed `valid` with authenticated=false — a
        # silent downgrade of the tier. Now: a non-canonical spelling of a supported name is a FAIL (a judgment: no
        # producer writes it); a genuinely unknown name is still SKIP, but the layer and the authenticity layer both
        # say that a signature is present and was not verified; with `require_signed` that SKIP is a FAIL.
        if _fold_alg(alg) in SUPPORTED_SIG_ALGS:
            layers.append(_layer("producer-signature", "FAIL",
                                 f"sig_alg is not the canonical name of a supported algorithm (got {alg}; supported: ed25519)"))
            return "FAIL", False, False, ""
        if require_signed:
            layers.append(_layer("producer-signature", "FAIL",
                                 f"signature present, algorithm unsupported, not verified: {alg} — a required signature that cannot be checked is not a pass"))
            return "FAIL", False, False, "required"
        layers.append(_layer("producer-signature", "SKIP", f"signature present, algorithm unsupported, not verified: {alg}"))
        return "SKIP", False, False, "unverified"
    # 0.7.0 (oracle 16/09: Python took a base64 signature with a space that Go/Java/Node refuse): the
    # sidecar fields are decoded STRICTLY — canonical base64 of exactly 32 / 64 bytes, lowercase hex digest
    from .pqbackends.mldsa import b64_strict
    if (b64_strict(side.get("public_key_b64"), 32) is None or b64_strict(side.get("signature_b64"), 64) is None
            or not isinstance(current, str) or not _re.fullmatch(r"[0-9a-f]{64}", current)):
        layers.append(_layer("producer-signature", "FAIL", "malformed sidecar fields (strict base64 32/64, lowercase hex digest)"))
        return "FAIL", False, False, ""
    # 25/09/2026 (NEMESIS): the two fields the producer writes beside the signature were never read, so "", 0, null,
    # true, [] or {} left the pack PASS and authenticated. Absent is legacy and fine; present must be what sign_pack
    # writes — the fingerprint DERIVED from this public key, the instant in its exact form — else the layer is FAIL.
    if "fingerprint" in side and side["fingerprint"] != _fingerprint_of(base64.b64decode(side["public_key_b64"])):
        layers.append(_layer("producer-signature", "FAIL", "malformed sidecar field: fingerprint is not the one derived from public_key_b64"))
        return "FAIL", False, False, ""
    if "signed_utc" in side and not _signed_utc_ok(side["signed_utc"]):
        layers.append(_layer("producer-signature", "FAIL", "malformed sidecar field: signed_utc is not YYYY-MM-DDTHH:MM:SS+00:00"))
        return "FAIL", False, False, ""
    if not isinstance(side.get("signer_id"), str) or not side["signer_id"]:
        # council r2: a list / missing signer_id gave three outcomes in three verifiers (crash, FAIL, JS coercion PASS)
        layers.append(_layer("producer-signature", "FAIL", "malformed sidecar fields: signer_id must be a non-empty string"))
        return "FAIL", False, False, ""
    result = verify_signature(side["public_key_b64"], side["signature_b64"], current.encode())
    if current != side.get("signed_pack_sha3") or not result:
        layers.append(_layer("producer-signature", "FAIL", "signature invalid or pack changed"))
        return "FAIL", False, False, ""
    layers.append(_layer("producer-signature", "PASS",
                         f"valid {alg} signature by the key in the sidecar; signer_id {side.get('signer_id')} is not covered by it"))
    sid, pk = side.get("signer_id"), side.get("public_key_b64")
    tr, tr_broken = None, None
    if trust_store:
        try:   # the registry replays a STRICT, verified chain (council r1: a broken or duplicate-key store must be a FAIL of
               # this layer, never a crash or a pin), read once, bounded and non-blocking (25/09/2026)
            tr = TrustRegistry.replay(read_input(trust_store))
        except (OSError, ValueError, RuntimeError) as e:
            tr_broken = f"{type(e).__name__}: {str(e)[:120]}"
    trusted_now = bool(tr is not None and tr.is_trusted(sid, pk))
    # the pinned PQ key: the caller's, else the one the registry binds to this signer — but ONLY when the classical
    # key that signed is the registered one (council r1: a foreign Ed25519 key under a trusted signer_id must not
    # borrow that signer's PQ pin and be reported pq-protected)
    pinned_pq = expected_pq or (tr.pq_pubkey(sid) if trusted_now else None)
    _check_pq_cosignature(side, current, layers, pinned_pq, require_pq)   # hybrid PQ, pinned, fail-closed
    if not trust_store:
        return "PASS", False, False, ""
    if tr_broken:
        layers.append(_layer("trusted-signer", "FAIL", f"trust store unreadable or broken ({tr_broken})"))
        return "PASS", False, True, ""
    if trusted_now:
        layers.append(_layer("trusted-signer", "PASS", f"{sid} in trust registry"))
        return "PASS", True, False, ""
    st = tr.status(sid)
    detail = (f"{sid}: key revoked" if st.get("known") and st.get("revoked")
              else f"{sid}: key differs" if st.get("known") else f"{sid}: not in trust registry")
    layers.append(_layer("trusted-signer", "FAIL", detail))
    return "PASS", False, True, ""


# The authenticity layer's wording is the same in the four verifiers (0.10.0): a signature that is present and was not
# verified is NAMED in the tier the pack falls to, so a reader of the layers never mistakes it for an unsigned pack.
UNVERIFIED_NOTE = " — a signature is present but its algorithm is unsupported and was not verified"
SIGNED_TIER = "signed by a key NOT checked against a registry (integrity, not identity; signer_id is an unsigned label)"


def _decide_authenticity(layers, sig_status, trusted, trust_failed, ledger_ok, why=""):
    if sig_status == "FAIL":
        layers.append(_layer("authenticity", "FAIL", "producer signature required but absent or not verified" if why == "required"
                             else "producer signature present but invalid"))
    elif trust_failed:
        layers.append(_layer("authenticity", "FAIL", "valid signature but signer not trusted/revoked"))
    elif trusted:
        layers.append(_layer("authenticity", "PASS", "trusted-signed"))
    elif sig_status == "PASS":
        layers.append(_layer("authenticity", "PASS", SIGNED_TIER))
    elif ledger_ok:   # r7/r8: the "or ts_status == PASS" branch was dead (never PASS here); removed from Go too in r8
        layers.append(_layer("authenticity", "PASS", "anchored (integrity/time, not identity)" + (UNVERIFIED_NOTE if why == "unverified" else "")))
    else:
        layers.append(_layer("authenticity", "FAIL", "no anchor and no verified signature: cannot authenticate" + (UNVERIFIED_NOTE if why == "unverified" else "")))


def verify_pack(path: str, ledger_path: Optional[str] = None,
                trust_store: Optional[str] = None, expected_pq_public_key_b64: Optional[str] = None,
                require_pq: bool = False, require_signed: bool = False) -> Dict[str, Any]:
    """Verify an evidence pack across all layers. Returns {valid, layers, ...}.
    `expected_pq_public_key_b64` pins the ML-DSA-65 key (and REQUIRES the layer); `require_pq` alone requires the
    layer to be present, valid and pinned through the trust registry. `pq_protected` in the result is the tri-state
    true / null (present, not confirmed) / false (absent or broken) — never true on a self-declared key.
    `require_signed` (0.10.0, CLI `--require-signed`) is fail-closed on the classical layer: a pack with no signature
    sidecar, or with a signature whose algorithm this verifier cannot check, is FAIL instead of falling to the
    "anchored" tier — read `authenticated` without it."""
    layers: List[Dict[str, str]] = []
    try:
        return _verify_pack(layers, path, ledger_path, trust_store, expected_pq_public_key_b64, require_pq, require_signed)
    except Exception as e:  # noqa: BLE001 — MemoryError and RecursionError included
        return internal_error_receipt(layers, e)


INJECT_ENV = "OEVERIFY_INJECT_INTERNAL_ERROR"   # test hook, the same name in the four verifiers (README)


def internal_error_receipt(layers: List[Dict[str, Any]], e: BaseException) -> Dict[str, Any]:
    """A fault of the TOOL is not a finding about the pack (25/09/2026: OeVerify.java turned any Throwable, even an
    OutOfMemoryError, into verdict FAIL; this CLI and Node exited 1 on a traceback — the code of FAIL — and Go 2 on a
    panic). The layer `internal` is FAIL with assessed=false, so the run is NOT_ASSESSED unless a layer already judged
    before the fault is adverse (FAIL > NOT_ASSESSED > PASS: an absence never hides a finding). Never authenticated,
    never pq-protected: nothing that did not complete is a pass."""
    lay = _layer("internal", "FAIL", f"verifier error, not a finding about the pack: {type(e).__name__}")
    lay["assessed"] = False
    roll = _rollup(list(layers) + [lay])
    roll["pq_protected"] = False
    roll["authenticated"] = False
    return roll


def _verify_pack(layers, path, ledger_path, trust_store, expected_pq_public_key_b64, require_pq, require_signed=False) -> Dict[str, Any]:
    try:
        # 0.7.0: the family's strict acceptance profile (no duplicate keys, no floats, bounded integers, nesting
        # <= 512) — the same rule the Go/Java/JS pack verifiers apply, so an ambiguous encoding is refused, not guessed.
        # 25/09/2026: read ONCE, bounded (MAX_INPUT_BYTES) and non-blocking, a regular file only; the ledger, timestamp
        # and signature layers use these bytes, not a second read
        pack_bytes = read_input(path)
        pack = loads_strict(pack_bytes.decode("utf-8").strip(" \t\r\n"))
        if not isinstance(pack, dict):
            raise ValueError("pack is not a JSON object")
        layers.append(_layer("pack-json", "PASS"))
    except (OSError, ValueError, RecursionError) as e:
        roll = _rollup([_layer("pack-json", "FAIL", str(e))])
        roll["pq_protected"] = False       # no pack, no layer: the tri-state is false, not absent
        roll["authenticated"] = False
        return roll

    scope = pack.get("honest_scope", "")
    _hs_ok = _honest_scope_declares_limit(scope)
    layers.append(_layer("honest-scope", "PASS" if _hs_ok else "FAIL",
                         "limit declared" if _hs_ok else
                         "no explicit honest_scope (or overclaim without a real NOT-limit)"))

    body_keys = _unknown(pack, PACK_FORMAT_KEYS)   # reported, not judged: the body is kind-defined (build_pack merges it into the top level)
    layers.append(_layer("pack-fields", "SKIP", ("body keys (kind-defined, not judged): " + ", ".join(body_keys))[:200] if body_keys else "no body keys beside the format's four"))
    declared = pack.get("pack_sha3", "")
    try:
        computed = sha3({k: v for k, v in pack.items() if k != "pack_sha3"}, from_text=True)   # r5: the text as read, like the three
    except (ValueError, TypeError, RecursionError) as e:
        computed = None
        layers.append(_layer("pack-sha3", "FAIL", f"not canonicalisable: {e.__class__.__name__}"))
    if computed is not None:
        layers.append(_layer("pack-sha3", "PASS" if declared and declared == computed else "FAIL"))
    if os.environ.get(INJECT_ENV) == "1":
        raise RuntimeError("internal error injected by " + INJECT_ENV)

    ledger_ok = _check_ledger(path, ledger_path, layers, pack)
    _check_timestamp(path, layers, pack_bytes)
    sig_status, trusted, trust_failed, why = _check_signature_and_trust(path, trust_store, layers, expected_pq_public_key_b64,
                                                                        require_pq, pack, require_signed=require_signed)
    if (require_pq or expected_pq_public_key_b64) and sig_status != "PASS":
        layers.append(_layer("pq-signature", "FAIL", "post-quantum layer required but the pack carries no valid classical signature (hybrid = both)"))
    _decide_authenticity(layers, sig_status, trusted, trust_failed, ledger_ok, why)
    roll = _rollup(layers)
    pq_layer = next((ly for ly in layers if ly["layer"] == "pq-signature"), None)
    roll["pq_protected"] = (True if pq_layer and pq_layer["status"] == "PASS"
                            else None if pq_layer and pq_layer["status"] == "SKIP" else False)
    # `valid` = integrity + intactness. `authenticated` = a real producer identity signed it and the registry (if any)
    # did not refuse it (a self-made ledger anchor proves integrity/time, NOT authenticity — read this field).
    # council r2: a body mutated after signing, pack_sha3 and sidecar intact, gave valid=false but
    # authenticated=true — a single-boolean gate would accept content nobody signed. `authenticated` therefore also
    # requires the pack-sha3 integrity layer to PASS. The same three booleans as Go/Java/JS (0.10.0: it was read off
    # the wording of the authenticity layer, which now carries a note about an unverified signature).
    integrity = next((ly for ly in layers if ly["layer"] == "pack-sha3"), {}).get("status") == "PASS"
    # 0.14.0: only a registry binds signer_id to the key, so `authenticated` is trusted-signed only (until 0.13.0
    # it was true for a signature by any key under any signer_id, with no registry — measured 20/11/2026)
    roll["authenticated"] = integrity and sig_status == "PASS" and trusted and not trust_failed
    return roll


EX_IOERR = 74   # sysexits.h EX_IOERR: the receipt could not be written whole, whatever the verdict was (0.11.3)


def _point_at_devnull(stream) -> None:
    """After a failed write the text is still in the stream's buffer and the interpreter flushes stdout and stderr again at
    exit — that second failure is what turned the exit code into 120 ("Exception ignored in: <_io.TextIOWrapper
    name='<stdout>'>"). Pointing the stream's fd at the null device lets that last flush succeed, so the exit code stays
    the one this module chose."""
    try:
        fd = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(fd, stream.fileno())
        finally:
            os.close(fd)
    except (OSError, ValueError, AttributeError):   # no fd behind the stream (closed, or not a real file): nothing left to flush
        pass


def _say(text: str) -> bool:
    """Write `text` to stderr without ever raising; True when it was written. If stderr is full or closed, its descriptor is
    pointed at the null device (so the interpreter's last flush cannot fail again and turn the exit code into 120) and the
    caller's exit code stands."""
    err = sys.stderr
    if err is None:   # the process started with fd 2 closed
        return False
    try:
        err.write(text)
        err.flush()
        return True
    except (OSError, ValueError):
        _point_at_devnull(err)
        return False


def _text_layer_bytes(out, buf, text: str) -> bytes:
    """The bytes Python's own stdout text layer writes for `text` as the first thing written: its encoding and error
    handler, "\\n" as os.linesep where the platform translates it (not Linux; not measured here), and a byte order mark only
    where that layer puts one — utf-16 / utf-32 only on a stdout seekable at offset 0 (a file), utf-8-sig on a pipe too,
    none on a seekable stdout past offset 0 (measured on 3.9, 3.11 and 3.13, 13/10/2026)."""
    import codecs
    if os.linesep != "\n":
        text = text.replace("\n", os.linesep)
    encoding = out.encoding or "utf-8"
    enc = codecs.getincrementalencoder(encoding)(out.errors or "strict")
    try:
        seekable = buf.seekable()
        at_start = seekable and buf.tell() == 0
    except (OSError, ValueError):
        seekable = at_start = False
    if (seekable and not at_start) or (not seekable and codecs.lookup(encoding).name in ("utf-16", "utf-32")):
        enc.setstate(0)   # no byte order mark
    return enc.encode(text, final=True)


def _wait_writable(buf) -> None:
    """stdout is non-blocking and full: wait until it can take more, as a blocking write would (the reader is slow, not
    gone; one that goes away makes the next write EPIPE). `select` sleeps in the kernel and Python retries it after a
    signal (PEP 475). The descriptor is asked for only here: a byte stream with no descriptor (an io.BytesIO under a
    TextIOWrapper, as pytest's capsys) never blocks. Windows (0.14.1): `select` waits on sockets only, and a pipe has no
    call that waits until it can be written, so the equivalent is a sleep of 10 ms and another try — before, a full
    non-blocking pipe was exit 74 there. A reader that has gone makes the next write fail, as on POSIX."""
    import select
    try:
        if os.name == "nt":
            buf.fileno()
            time.sleep(0.01)
            return
        select.select([], [buf.fileno()], [])
    except (OSError, ValueError) as e:   # no descriptor, or one select cannot wait on
        raise OSError(f"stdout is non-blocking and cannot be waited for: {e}")


def _write_all(text: str, utf8: bool = False) -> None:
    """Write the whole text to stdout and flush it; raise OSError when it did not all get there. The bytes go to
    `sys.stdout.buffer` in a loop that checks the count: with -u or PYTHONUNBUFFERED that is a raw FileIO whose write() can
    take part of the data (a file size limit, a disk nearly full) and return the count without raising, or return None (a
    full non-blocking pipe) — the text layer above dropped the rest in silence, so the first version of this fix (5520cd8)
    exited with the verdict's code and a cut receipt (13/10/2026). A non-blocking stdout that is full is waited for, never
    given up on. With `utf8`, the bytes are text.encode("utf-8") as they are — no line ends translated, no byte
    order mark —, whatever the encoding of stdout (the CSV of the Agent Audit Trail, 20/12/2026)."""
    out = sys.stdout
    if out is None:
        raise OSError("stdout is closed")
    try:
        buf = getattr(out, "buffer", None)
        while True:   # whatever the text layer still holds goes first: text the caller wrote and left unflushed, on a full
            try:      # non-blocking stdout, is waited for like the receipt (at 5b78982 that was exit 74 with nothing written)
                out.flush()
                break
            except BlockingIOError:
                if buf is None:
                    raise
                _wait_writable(buf)
        if buf is None:   # an in-process text stream (io.StringIO): no bytes below it
            out.write(text)
            out.flush()
            return
        data = memoryview(text.encode("utf-8") if utf8 else _text_layer_bytes(out, buf, text))
        while data:
            try:
                n = buf.write(data)
                waited = False
            except BlockingIOError as e:   # buffered stdout on a full non-blocking pipe: part of it taken
                n, waited = e.characters_written, True
            if n is None:   # raw stdout on a full non-blocking pipe: nothing taken
                n, waited = 0, True
            if n < 0 or n > len(data) or (n == 0 and not waited):
                raise OSError(f"short write: {len(data)} bytes not written")
            data = data[n:]
            if data and waited:
                _wait_writable(buf)
        while True:   # flushed HERE, before the exit code is decided, not by the interpreter at exit
            try:
                buf.flush()
                return
            except BlockingIOError:
                _wait_writable(buf)
    except ValueError as e:   # I/O operation on a closed file, or text the stream cannot encode
        raise OSError(str(e))


def write_receipt(text: str, utf8: bool = False) -> bool:
    """Write `text` to stdout and flush it. True only when the whole text was handed to the operating system.
    On a failed write — stdout full (ENOSPC), its reader gone (EPIPE), stdout closed (EBADF, or `sys.stdout` None when
    the process started with fd 1 closed), a file that took only part of it (a short write, then EFBIG or ENOSPC) — the
    descriptor behind stdout is pointed at the null device, one line `receipt not written: <reason>` goes to stderr (if
    stderr fails too, nothing is raised) and the caller exits EX_IOERR (74), never the verdict's code (12/10/2026: with
    stdout full or its reader gone 0.11.2 exited 120, or 1 with a traceback when the receipt was larger than the stream's
    buffer; with stdout closed it exited 0 / 1 in silence — the receipt lost every time). `utf8`: see _write_all."""
    try:
        _write_all(text, utf8)
        return True
    except OSError as e:
        if sys.stdout is not None:
            _point_at_devnull(sys.stdout)
        _say(f"receipt not written: {e}\n")
        return False


class _Once(argparse._StoreAction):
    """An option with a value is given once: of two, argparse keeps the last and says nothing of the first."""
    def __call__(self, parser, namespace, values, option_string=None):
        if option_string is not None:
            if self.dest in parser._given:
                raise argparse.ArgumentError(self, "given more than once")
            parser._given.add(self.dest)
        super().__call__(parser, namespace, values, option_string)


# 0.20.0: what may have the form of a private key and is none: a public key, a digest, a key id, an address (rule "A private key on
# the command line" of omega-nucleo-comune). tests/test_key_argument_20270101.py sorts every option and place of every command.
PUBLIC = frozenset(("--agent-kid", "--anchored-head", "--expect-pq-key", "--prior-tail-hash", "--recorder-kid", "--tombstone-kid", "--tsa"))


def _looked_at(argv: List[str]) -> List[str]:
    """`argv` as the search for a private key reads it: of `--key KID=PATH` the path alone"""
    out = []
    for i, arg in enumerate(argv):
        value = arg[6:] if arg.startswith("--key=") else arg if i and argv[i - 1] == "--key" else ""
        out.append(value.split("=", 1)[1] if "=" in value.rstrip("=") else arg)
    return out


class CliParser(argparse.ArgumentParser):
    """argparse with its output through the writers above (0.11.3). The usage and error lines go to stderr with a write
    that never raises (argparse's own: with stderr full the interpreter's last flush exited 120; with stderr closed the
    usage went to STDOUT, and the exit was 1 on Python 3.9 and 3.11 — measured 13/10/2026); the exit code stays 2. `-h`
    prints the help as the command's output: not written whole, the exit is 74.
    0.20.0: an argument with the form of a private key where none of PUBLIC is taken: exit 2, before anything is read."""
    _argv: List[str] = []

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for action in (None, "store"):   # what add_argument makes, of the groups too
            self.register("action", action, _Once)

    def refuse_keys(self, argv: List[str]) -> None:   # also before the checks a command makes ahead of the parser
        self._argv = argv
        if _arguments.private_keys(_looked_at(argv), PUBLIC):
            self.error(_arguments.KEY_AS_ARGUMENT)

    def parse_known_args(self, args=None, namespace=None):
        self._given = set()
        argv = list(sys.argv[1:] if args is None else args)
        self.refuse_keys(argv)
        return super().parse_known_args(argv, namespace)

    def parse_args(self, args=None, namespace=None):   # argparse's own repeats every argument it does not know, values too
        known, unknown = self.parse_known_args(args, namespace)
        if unknown:
            names = [m.group() for m in (_re.match("--[a-z][a-z0-9-]*", x) for x in unknown) if m]
            self.error("unrecognized arguments: " + (" ".join(names) or f"{len(unknown)}, not repeated here"))
        return known

    def error(self, message):   # nor a public value: nothing says that it is what was meant
        super().error(_arguments.KEY_AS_ARGUMENT if _arguments.repeats(message, _arguments.private_keys(self._argv)) else message)

    def print_usage(self, file=None):   # argparse calls it only from error(), meaning stderr
        _say(self.format_usage())

    def print_help(self, file=None):
        if file is not None:
            return super().print_help(file)
        if not write_receipt(self.format_help()):
            self._help_lost = True

    def exit(self, status=0, message=None):
        if message:
            _say(message)
        raise SystemExit(EX_IOERR if getattr(self, "_help_lost", False) else status)


def main(argv=None) -> int:
    """`python -m omega_evidence.verifier <pack.json> [--ledger L] [--trust-store T] [--expect-pq-key B64] [--require-pq] [--require-signed]`
    prints the receipt as JSON; exit 0 only when `valid` (and, with a PQ requirement, `pq_protected`) and the receipt was
    written whole; exit 74 when it was not (stdout full, closed, or its reader gone), whatever the verdict."""
    p = CliParser(allow_abbrev=False, add_help=False, prog="omega-evidence-verify")   # r3: -h/--help exit 0 here, 2 in the three (usage on stderr documents the flags)
    p.add_argument("pack")
    p.add_argument("--ledger")
    p.add_argument("--trust-store")
    p.add_argument("--expect-pq-key", help="pinned ML-DSA-65 public key (base64): requires the hybrid layer")
    p.add_argument("--require-pq", action="store_true", help="require a pinned, valid post-quantum layer (trust registry)")
    p.add_argument("--require-signed", action="store_true", help="fail-closed: a missing or unverifiable producer signature is FAIL, never 'anchored'")
    raw = list(sys.argv[1:] if argv is None else argv)
    # r4/r5: one dash or two is the same flag in the four CLIs — the EXACT single-dash spellings are mapped here (registering
    # "-ledger" as an option string would let argparse resolve "-l" / "-ledg" by prefix even with allow_abbrev=False)
    ONE_DASH = {"-ledger": "--ledger", "-trust-store": "--trust-store", "-expect-pq-key": "--expect-pq-key", "-require-pq": "--require-pq",
                "-require-signed": "--require-signed"}
    raw = [ONE_DASH.get(x.split("=", 1)[0], x.split("=", 1)[0]) + ("=" + x.split("=", 1)[1] if "=" in x else "") if x.split("=", 1)[0] in ONE_DASH else x for x in raw]
    p.refuse_keys(raw)
    if "--" in raw or any(x.startswith(("--require-pq=", "--require-signed=")) for x in raw):   # no "--" terminator, no value on a boolean flag (one grammar in the four)
        p.error("unexpected argument")
    VALUE = ("--ledger", "--trust-store", "--expect-pq-key")
    i = 0
    while i < len(raw):   # r13: validate EVERY occurrence — argparse keeps the last value, so `--ledger "" --ledger L` slipped through
        tok = raw[i]
        if tok in VALUE:
            v = raw[i + 1] if i + 1 < len(raw) else None
            if v is None or v == "" or v.startswith("-"):
                p.error(f"{tok} needs a value, and not one that starts with -")
            i += 2
            continue
        if tok.split("=", 1)[0] in VALUE:
            v = tok.split("=", 1)[1]
            if v == "" or v.startswith("-"):
                p.error(f"{tok.split('=', 1)[0]} needs a value, and not one that starts with -")
        i += 1
    a = p.parse_args(raw)
    if a.pack == "" or a.pack.startswith("-"):   # an unset $PACK must not be read as a path
        p.error("pack path needs a value, and not one that starts with -")
    for flag in ("ledger", "trust_store", "expect_pq_key"):
        v = getattr(a, flag)
        if v is not None and (v == "" or v.startswith("-")):   # "" or a flag as a value would silently mean "not given" (one grammar in the four, 21/09/2026)
            p.error(f"--{flag.replace('_', '-')} needs a value, and not one that starts with -")
    try:
        r = verify_pack(a.pack, a.ledger, a.trust_store, a.expect_pq_key, a.require_pq, a.require_signed)
        # `assessed` gates PASS too: a run where a present layer could not be read here is inconclusive, not a pass.
        passed = r.get("valid") and r.get("assessed", True) and (not (a.require_pq or a.expect_pq_key) or r.get("pq_protected") is True)
        r["verdict"] = "PASS" if passed else ("FAIL" if r.get("assessed", True) else "NOT_ASSESSED")
        out = json.dumps(r, indent=1)
    except Exception as e:  # noqa: BLE001 — a fault outside verify_pack's own guard: still not a finding (exit 77, never 1)
        r = internal_error_receipt([], e)
        r["verdict"] = "NOT_ASSESSED"
        out = json.dumps(r, indent=1)
    if not write_receipt(out + "\n"):
        return EX_IOERR   # the verdict is not delivered: never 0, 1 or 77 (0.11.3)
    if r["verdict"] == "PASS":
        return 0
    return 1 if r["verdict"] == "FAIL" else 77   # 77 = nothing could be checked here, never "the pack is bad"


if __name__ == "__main__":
    raise SystemExit(main())
