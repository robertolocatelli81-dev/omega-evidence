# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""
omega_evidence.interop.aat — Agent Audit Trail (IETF draft-sharif-agent-audit-trail, revisions -04 ... -12) interop.

Why (2026-09-14, brought to -04 on 2026-09-19): the field is converging on the REQUIREMENT (tamper-evident logs
of what an AI agent did, EU AI Act Art. 12: high-risk systems, from 2 December 2027 for Annex III and 2 August 2028
for Annex I, Regulation (EU) 2026/1744) but not yet on the RECORD. The Internet-Draft that proposes one is
"Agent Audit Trail: A Standard Logging Format for Autonomous AI Systems" (R. Sharif; -00 of 29 March 2026,
-04 of 15 September 2026, expires 19 March 2027; individual draft, NOT an IETF standard; an IPR disclosure by
the author is on the IETF datatracker — reading, writing and verifying the format is what this module does).
This module EXPORTS an `AgentEvidenceLog` ledger as AAT chains and VERIFIES an AAT chain (ours or foreign)
offline, fail-closed.

Current revision (18/12/2026): -12 of 11 December 2026, expires 14 June 2027, retitled "Agent Audit Trail: A
Tamper-Evident Record Format for Autonomous AI Systems". A chain is judged by ONE revision, -04 ... -12, named in the
verdict (`verify_chain(revision=)`, else the genesis `action_detail.draft_revision`, else inferred): the rule, what each
revision adds and what is not checked are in the README ("Agent Audit Trail interop") and in `verify_chain`. The export
writes the -12 form, or with revision="04" the form of 0.8.0-0.16.0, byte for byte.

What -04 fixed and this module implements at every revision (transcribed from the draft, section numbers are the draft's):
  §3.1 mandatory fields incl. `record_phase` (pre_execution | post_execution | concurrent; mandatory since -01);
  §3.2 optional fields: `signature` + `sig_alg` (ES256 default, ML-DSA-65) + `signer_kid` (RFC 7638 JWK
       thumbprint — for ML-DSA-65 the AKP thumbprint of RFC 9964 §6, formerly draft-ietf-cose-dilithium-11, over {alg, kty, pub}),
       hybrid `signature_classical` + `signer_kid_classical`, `nonce`, `deny_reasons`, `external_timestamp`
       (RFC 3161), `content_fingerprint`, `recording_component`, `trust_assignment`, detached `batch`;
  §3.3 size bounds (64 KB SHOULD, 256 KB MUST), reserved `aat_` prefix in action_detail;
  §4.2 phase rules (decision/denied, decision/escalated, delegation/denied MUST be pre_execution);
  §5   recording independence (self vs independent; the recorder's key MUST differ from the agent's);
  §5.3 fail-safe trust level for consequential actions (delegation is explicit; tool_call/decision through a
       caller-supplied predicate — the draft's "payment, deletion, deployment, egress" are semantics of the
       action_detail this verifier cannot know by itself);
  §6.1 prev_hash = hex(SHA-256(JCS(previous record without `batch`))); §6.2 signed message =
       SHA-256(JCS(record without signature-value fields and `batch`)), ES256 as IEEE P1363 r||s, ML-DSA-65 raw
       (FIPS 204, empty context — the draft names no context; RFC 9964 §5 says it MUST be empty);
  §6.3 chain verification incl. nonce uniqueness (enforced, the draft says MAY/MUST for untrusted sources);
  §6.4 Merkle batch anchoring with the RFC 6962 construction (leaf 0x00, node 0x01) and audit paths;
  §7   per-action_type REQUIRED action_detail fields; §8 genesis / ordered chain / session close with
       `session_hash`; §9.3 tombstones with `tombstone_hash`; §10.1 JSONL and §10.3 CSV (lossy, declared);
  §13  `reproducibility_class` = "reproducible" only with a closed attestation (weights, tokenizer, chat
       template, engine build digested; inference_config; environment; sealed input).

Declared choices where the draft is silent or ambiguous (each is also reported to the author):
  * §13 field placement: accepted at the record top level or inside action_detail.
  * `external_timestamp` on a record: the token's messageImprint is checked against
    SHA-256(JCS(record without external_timestamp, signature-value fields and batch)) — the draft does not say
    what the token covers; a token whose imprint is something else is a problem. A token over an epoch root cannot
    be carried inside a record of that epoch (it would change the record's leaf hash): such tokens live in the epoch
    anchor and are checked by `verify_epochs`.
  * Epoch anchors: the draft says the RFC 3161 token over an epoch root "MAY be carried in the epoch's genesis
    record" — but every field except `batch` is inside the chain hash, so a token computed after the epoch is
    built cannot be inserted into an already-chained record without breaking prev_hash. Epoch anchors are
    therefore kept in a separate epoch record ({epoch_id, merkle_root, leaf_count, tsa}) that
    `verify_epochs` checks.
  * Merkle trees: the draft's "promote the odd last node" wording is applied as RFC 6962's MTH (split at the
    largest power of two below n); the two coincide (tested against cryptovalid's RFC 6962 implementation).
  * A hybrid record whose `signature_classical` fails is a problem (the record claims hybrid, the claim is
    false), although the draft only says a verifier MAY check it; with strict=False it is a warning.
  * Records of -00 (no `record_phase`) are refused with an explicit reason: re-export them.

Honest scope: JCS (RFC 8785) is implemented for objects, arrays, strings, booleans, null and NUMBERS serialised
the ES6 way; integers outside ±(2^53-1) (RFC 7493 §2.2, RFC 8785 Appendix B note 1 — the same bound as the rest of
the package, `canonical._SAFE_INT`) are refused on EXPORT and serialised as doubles on VERIFY, as ES6 does. Until
0.9.1 the export accepted exactly ±2^53 (the check was `> 2^53`, not `> 2^53-1`); corrected in 0.10.0. The
mapping from omega records is lossy by design but never FABRICATES: an unknown omega action/outcome, a missing
agent id, an unparsable timestamp, or an omega action whose §7 REQUIRED detail fields cannot be derived raise
instead of being guessed. Identifiers are UUID v4-FORMAT values derived deterministically from the omega
digests (RFC 9562 reserves v4 for random generation; determinism is what makes the export reproducible — both
stated). `trust_level` is what the caller declares. Signing happens INSIDE the export. The chain verifier does
not prove the truth of the actions, only that the sequence was not altered since the hashes were written; the
LAST record of an unsigned, unanchored chain can be altered undetected. The draft may change: `AAT_DRAFT`.
"""
from __future__ import annotations
import base64
import hashlib
import json
import uuid
from datetime import datetime, timezone
import csv
import io
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..ledger import kind_unreadable, loads_bounded, read_input
from ..canonical import _SAFE_INT          # ±(2^53-1): ONE integer bound for the whole package (0.10.0, PREREG 2)


AAT_DRAFT = "draft-sharif-agent-audit-trail-12 (2026-12-11, expires 2027-06-14; individual Internet-Draft)"
# The revisions this verifier judges — a CLOSED list (README, "Agent Audit Trail interop"): a chain is judged by ONE of
# them, named in the verdict; a declared revision outside the list is refused, never guessed.
AAT_REVISIONS = ("04", "05", "06", "07", "08", "09", "10", "11", "12")
AAT_REVISION = AAT_REVISIONS[-1]
EXPORT_REVISIONS = ("04", AAT_REVISION)             # what from_omega writes: the form of 0.8.0-0.16.0, and the current one
DRAFT_PREFIX = "draft-sharif-agent-audit-trail-"
ACTION_TYPES = ("tool_call", "tool_response", "decision", "delegation", "escalation", "error", "lifecycle")
OUTCOMES = ("success", "failure", "timeout", "denied", "escalated")
TRUST_LEVELS = ("L0", "L1", "L2", "L3", "L4")
RECORD_PHASES = ("pre_execution", "post_execution", "concurrent")
SIG_ALGS = ("ES256", "ML-DSA-65", "Ed25519")
PRINCIPAL_TYPES = ("human", "organization", "service", "agent")              # §3.1 (-07)
ATTESTATION_FORMATS = ("ear", "ar4si")                                       # §3.2 platform_attestation (-08)
ATTESTATION_STATUS = ("affirming", "warning", "contraindicated", "none")
# the revision that introduced a field / a vocabulary entry: under an older revision it is an unknown name
FIELD_SINCE = {"sequence_number": 5, "prior_generation_tail": 5, "principal": 7, "platform_attestation": 8}
EVENT_SINCE = {"heartbeat": 5, "completeness_statement": 11}
SIG_ALG_SINCE = {"Ed25519": 9}
MANDATORY = ("record_id", "timestamp", "agent_id", "agent_version", "session_id", "action_type",
             "action_detail", "outcome", "trust_level", "parent_record_id", "prev_hash", "record_phase")
DENY_REASONS = ("INSUFFICIENT_TRUST_LEVEL", "CAPABILITY_NOT_GRANTED", "REPLAY_DETECTED", "NONCE_REUSED",
                "TIMESTAMP_STALE", "AGENT_REVOKED", "SANCTIONS_HIT", "SEQUENCE_VIOLATION", "ACTION_UNKNOWN")
LIFECYCLE_EVENTS = ("session_start", "session_end", "pause", "resume", "configuration_change", "key_rotation",
                    "trust_level_change", "record_deleted", "heartbeat", "completeness_statement")
ERROR_CATEGORIES = ("transport", "authentication", "authorization", "validation", "timeout", "internal", "external")
ESCALATION_URGENCY = ("low", "medium", "high", "critical")
REPRODUCIBILITY_CLASSES = ("reproducible", "reconstructable")
# §7: REQUIRED action_detail fields per action_type, with the JSON type the draft gives them
DETAIL_REQUIRED: Dict[str, Tuple[Tuple[str, type], ...]] = {
    "tool_call": (("tool_name", str), ("parameters_hash", str)),
    "tool_response": (("tool_name", str), ("response_hash", str), ("parent_call_id", str)),
    "decision": (("decision_type", str),),
    "delegation": (("delegate_agent_id", str), ("delegate_trust_level", str), ("task_description_hash", str)),
    "escalation": (("escalation_reason", str), ("escalation_target", str)),
    "error": (("error_code", str), ("error_message", str), ("error_category", str), ("recoverable", bool)),
    "lifecycle": (("event", str),),
}
# §4.2: (action_type, outcome) combinations whose record_phase MUST be pre_execution
PRE_EXECUTION_REQUIRED = (("decision", "denied"), ("decision", "escalated"), ("delegation", "denied"))
CLOSURE_DIGESTS = ("model_weights_digest", "tokenizer_digest", "chat_template_digest", "engine_build_digest")
SIGNATURE_VALUE_FIELDS = ("signature", "signature_classical")
S13_FIELDS = CLOSURE_DIGESTS + ("inference_config", "environment", "reproducibility_class", "output_digest", "environment_attestation",
                                "margin_reproducible", "decision_margin", "margin_epsilon")
# every top-level member the draft (-12 §3.1, §3.2, §9.3, §13.3) defines: anything else is reported, never silent
TOP_LEVEL_FIELDS = frozenset(MANDATORY + S13_FIELDS + (
    "principal", "human_override", "risk_score", "model_id", "input_hash", "output_hash", "latency_ms", "cost_estimate",
    "sanctions_check", "jurisdiction", "signature", "deny_reasons", "nonce", "external_timestamp", "content_fingerprint",
    "sequence_number", "prior_generation_tail", "recording_component", "sig_alg", "signer_kid", "signature_classical",
    "signer_kid_classical", "trust_assignment", "batch", "platform_attestation", "tombstone_hash"))
HEARTBEAT_TOLERANCE = 2.0     # §6.3 step 9b says "materially exceeds" and gives no number; 2x is the author's corpus (SPEC-NOTES N9)
RECORD_SHOULD_BYTES = 64 * 1024
RECORD_MAX_BYTES = 256 * 1024
_SESSION_HASH_NOTE = "hex(SHA-256(prev_hash(1) || ... || prev_hash(N))) over the raw 32-byte digests, N = the close record"

# omega → AAT (lossy, declared)
_ACTION_MAP = {"tool_call": "tool_call", "decision": "decision",                       # the two whose §7 fields are derivable
               "file_write": "tool_call", "file_read": "tool_call", "command_exec": "tool_call", "network": "tool_call"}
_OUTCOME_MAP = {"executed": "success", "blocked": "denied", "pending_approval": "escalated"}   # the three the runtime writes
# §4.1: record_phase is DERIVED from the omega outcome (blocked / pending_approval = an enforcement decision, executed = a
# completed action). AgentEvidenceLog records what the caller reports and gates nothing: the phase is the caller's
# discipline, and the exporter says so in every action_detail.
_PHASE_MAP = {"blocked": "pre_execution", "pending_approval": "pre_execution", "executed": "post_execution"}


# ── JCS (RFC 8785), subset ───────────────────────────────────────────────────────────────────
def _es6_number(f: float) -> str:
    """ES6 Number::toString (ECMA-262 §6.1.6.1.20, as required by RFC 8785 §3.2.2.3): shortest round-trip
    digits (Python repr provides them), then ES6 placement rules — fixed notation for 1e-7 <= |x| < 1e21
    (e.g. 0.000001, 295147905179352830000), exponential outside ('1e+21', '1e-7'), '-0' → '0'.
    Checked against RFC 8785 Appendix B vectors in the tests (review of 2026-09-14 round 3)."""
    if f == 0:
        return "0"
    sign = "-" if f < 0 else ""
    r = repr(abs(f))                                   # shortest round-trip, e.g. '1e-07', '2.9514790517935283e+20', '0.1'
    if "e" in r:
        mant, exp = r.split("e")
        exp = int(exp)
    else:
        mant, exp = r, 0
    if "." in mant:
        ip, fp = mant.split(".")
    else:
        ip, fp = mant, ""
    fp = fp.rstrip("0") if fp != "0" else ""
    digits = (ip + fp).lstrip("0")
    # n = position of the decimal point relative to the digit string (ES6 "n")
    n = len(ip.lstrip("0")) + exp if ip.lstrip("0") else exp - (len(fp) - len(fp.lstrip("0")))
    if not ip.lstrip("0"):
        digits = fp.lstrip("0")
    digits = digits.rstrip("0") or "0"
    k = len(digits)
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        out = (digits[0] + ("." + digits[1:] if k > 1 else "")) + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + out


JCS_MAX_DEPTH = 512


def jcs(obj: Any, strict: bool = True) -> bytes:
    """JSON Canonicalization Scheme (RFC 8785): keys sorted by UTF-16 code units, no whitespace, JSON.stringify
    string escapes, ES6 number serialisation. `strict=True` (export) refuses integers outside ±(2^53-1)
    (`canonical._SAFE_INT`, the bound of canonical.py, ledger.py and the Go/JS/Java verifiers; 2^53-1 is the last
    integer every IEEE-754 double represents exactly, RFC 7493 §2.2); verification uses strict=False and serialises
    them as doubles, as ES6 would (±2^53 is exact as a double, so its text is the same either way). Nesting deeper
    than JCS_MAX_DEPTH (512, the acceptance profile shared with the pack verifiers) is refused with ValueError,
    never a RecursionError."""
    def enc(x: Any, depth: int = 0) -> str:
        if depth > JCS_MAX_DEPTH:
            raise ValueError("JCS: nesting deeper than 512 refused")
        if x is None:
            return "null"
        if x is True:
            return "true"
        if x is False:
            return "false"
        if isinstance(x, int):
            if abs(x) > _SAFE_INT:                        # > 2^53-1, i.e. |x| >= 2^53 — the package bound, not a local one
                if strict:
                    raise ValueError("JCS: integer outside the portable range +/-(2^53-1) — refused on export")
                try:
                    return _es6_number(float(x))
                except OverflowError:
                    raise ValueError("JCS: integer beyond the double range (ES6 would give Infinity, which JCS forbids)") from None
            return str(x)
        if isinstance(x, float):
            if x != x or x in (float("inf"), float("-inf")):
                raise ValueError("JCS: NaN/Infinity are not JSON")
            return _es6_number(x)
        if isinstance(x, str):
            return json.dumps(x, ensure_ascii=False)
        if isinstance(x, (list, tuple)):
            parts = []
            for i in x:                                   # a loop, not a generator: one frame per nesting level
                parts.append(enc(i, depth + 1))
            return "[" + ",".join(parts) + "]"
        if isinstance(x, dict):
            if not all(isinstance(k, str) for k in x):
                raise TypeError("JCS: object keys must be strings")
            keys = sorted(x.keys(), key=lambda k: k.encode("utf-16-be"))
            parts = []
            for k in keys:
                parts.append(json.dumps(k, ensure_ascii=False) + ":" + enc(x[k], depth + 1))
            return "{" + ",".join(parts) + "}"
        raise TypeError(f"JCS: unsupported type {type(x).__name__}")
    try:
        return enc(obj).encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("JCS: lone surrogate is not encodable as UTF-8") from None



def _no_batch(rec: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in rec.items() if k != "batch"}


def record_hash(rec: Dict[str, Any], strict: bool = True) -> str:
    """prev_hash of the NEXT record = hex(SHA-256(JCS(this record, all fields, the detached `batch` removed)))."""
    return hashlib.sha256(jcs(_no_batch(rec), strict=strict)).hexdigest()


def leaf_hash(rec: Dict[str, Any], strict: bool = False) -> bytes:
    """§6.4: SHA-256(0x00 || JCS(record without batch))."""
    return hashlib.sha256(b"\x00" + jcs(_no_batch(rec), strict=strict)).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def merkle_root(leaves: List[bytes]) -> bytes:
    """RFC 6962 §2.1 MTH (split at the largest power of two < n); one leaf = its own hash; no leaves = SHA-256('')."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return _node(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def audit_path(leaves: List[bytes], index: int) -> List[Dict[str, str]]:
    """RFC 6962 §2.1.1 PATH(m, D[n]) as the draft's ordered [{hash, side}] list (side = where the SIBLING sits)."""
    if not 0 <= index < len(leaves):
        raise ValueError("leaf index out of range")
    if len(leaves) == 1:
        return []
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    if index < k:
        return audit_path(leaves[:k], index) + [{"hash": merkle_root(leaves[k:]).hex(), "side": "right"}]
    return audit_path(leaves[k:], index - k) + [{"hash": merkle_root(leaves[:k]).hex(), "side": "left"}]


def merkle_levels(leaves: List[bytes]) -> List[List[bytes]]:
    """Bottom-up levels of the RFC 6962 tree (an unpaired last node is promoted unchanged, which gives the same
    tree as the recursive MTH — tested): levels[0] = leaves, levels[-1] = [root]. O(n) hashes."""
    if not leaves:
        return [[hashlib.sha256(b"").digest()]]
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        levels.append([_node(cur[j], cur[j + 1]) if j + 1 < len(cur) else cur[j] for j in range(0, len(cur), 2)])
    return levels


def audit_paths(leaves: List[bytes]) -> List[List[Dict[str, str]]]:
    """Every leaf's audit path from one bottom-up tree build: O(n log n) in total instead of O(n²) (review round 4).
    Identical to audit_path(leaves, i) for each i (tested for n = 1..64)."""
    levels = merkle_levels(leaves)
    out: List[List[Dict[str, str]]] = []
    for i in range(len(leaves)):
        path: List[Dict[str, str]] = []
        pos = i
        for lvl in levels[:-1]:
            sib = pos ^ 1
            if sib < len(lvl):                       # an unpaired node was promoted: no sibling, no step
                path.append({"hash": lvl[sib].hex(), "side": "left" if sib < pos else "right"})
            pos //= 2
        out.append(path)
    return out


def index_from_path(path: List[Dict[str, Any]], n: int) -> int:
    """The leaf index an RFC 6962 audit path of a tree with n leaves proves (descending from the root: the last
    step says whether the leaf is in the left [0, k) or right [k, n) subtree, k = largest power of two < n)."""
    lo, size = 0, n
    for step in reversed(path):
        if size <= 1:
            raise ValueError("audit path longer than the tree depth")
        k = 1
        while k * 2 < size:
            k *= 2
        if step["side"] == "right":
            size = k
        else:
            lo, size = lo + k, size - k
    if size != 1:
        raise ValueError("audit path shorter than the tree depth")
    return lo


def root_from_path(leaf: bytes, path: List[Dict[str, Any]]) -> bytes:
    h = leaf
    for step in path:
        sib = bytes.fromhex(step["hash"])
        h = _node(sib, h) if step["side"] == "left" else _node(h, sib)
    return h


# `$` would accept a trailing newline: every format check uses fullmatch semantics (\Z)
# re.ASCII: RFC 3339 §5.6 DIGIT is %x30-39 (RFC 5234 B.1); without it \d took any Unicode decimal digit ("２０２６-…", "٢٠٢٦-…"),
# which then failed to parse and was let through in silence where the comparison is skipped on ValueError (20/11/2026)
_RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})\Z", re.ASCII)
_URI = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*:[^\s]+\Z")      # RFC 3986: no whitespace
_HEX64 = re.compile(r"^[0-9a-f]{64}\Z")
_NONCE = re.compile(r"^[0-9a-f]{32,}\Z")
# §3.2 platform_attestation.result: "a signed JWT or CWT, encoded as Base64url". Read as: one base64url string (a CWT, or
# a JWT encoded again), or a JWT in its compact form, three base64url parts joined by "." — what the author's corpus writes
_ATT_RESULT = re.compile(r"^[A-Za-z0-9_\-]+(\.[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]+)?\Z")
# Semantic Versioning 2.0.0 (semver.org, the regular expression it suggests; ASCII digits only)
_SEMVER = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
                     r"(?:-((?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
                     r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?\Z")
_SHA256_PREFIXED = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_B64U = re.compile(r"^[A-Za-z0-9_\-]+\Z")
_ISO2 = re.compile(r"^[A-Z]{2}\Z")
_B64_STD = re.compile(r"^[A-Za-z0-9+/]+={0,2}\Z")


def _hex64(v: Any) -> bool:
    return isinstance(v, str) and bool(_HEX64.match(v))


def _num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _uuid4_ok(v: Any) -> bool:
    try:
        u = uuid.UUID(str(v))
        return isinstance(v, str) and u.version == 4 and str(u) == v
    except ValueError:
        return False


# ── export from an omega AgentEvidenceLog ledger ─────────────────────────────────────────────
def _rfc3339(ts: str) -> str:
    """Strict RFC 3339 (extended format with 'T', '-' and ':', numeric offset or 'Z'); output normalised to UTC
    with MILLISECOND precision (finer fractions are truncated — declared)."""
    t = str(ts)
    if not _RFC3339.match(t):
        raise ValueError(f"not RFC 3339 (extended format with offset required): {t!r} — an evidence export never invents a time")
    if t[17:19] == "60":
        raise ValueError(f"leap second {t!r} cannot be exported without moving the instant: refused")
    try:
        d = _parse_ts(t).astimezone(timezone.utc)
    except (OverflowError, ValueError):
        raise ValueError(f"not a representable instant: {t!r}") from None
    return f"{d.year:04d}-" + d.strftime("%m-%dT%H:%M:%S.") + f"{d.microsecond // 1000:03d}Z"


def _parse_ts(ts: str) -> datetime:
    """RFC 3339 → aware datetime for COMPARISON: fraction truncated/padded to 6 digits (Python < 3.11 parses only 3 or 6),
    a leap second (:60) compared as 59.999999, lowercase t/z accepted. Any other text is a ValueError on every Python (0.18.0):
    fromisoformat reads a week date, a comma or "+01" from Python 3.11 on, and 24:00:00 from 3.14 on."""
    t = str(ts)
    if not _RFC3339.match(t) or t[11:13] == "24":
        raise ValueError(f"not RFC 3339 (extended format with offset required): {t!r}")
    t = t[:10] + "T" + t[11:] if len(t) > 10 else t
    t = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], t, count=1)
    if t[17:19] == "60":
        t = t[:17] + "59.999999" + t[26:] if t[19:20] == "." else t[:17] + "59.999999" + t[19:]
    return datetime.fromisoformat(t[:-1] + "+00:00" if t.endswith(("Z", "z")) else t)


def _uuid4_from(seed: str) -> str:
    """UUID with version 4 / RFC 4122 variant bits, derived DETERMINISTICALLY from a digest of `seed`:
    the draft asks for the v4 format; reproducibility asks for determinism. Both, declared."""
    b = bytearray(hashlib.sha256(seed.encode("utf-8")).digest()[:16])
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(b)))


def _urn_agent(aid: str) -> str:
    u = f"urn:omega:agent:{aid}"
    if not _URI.match(u):
        raise ValueError(f"omega agent_id {aid!r} cannot become a URI (whitespace): refused, an export never rewrites an identity")
    return u


def _detail_for(e: Dict[str, Any], aat_type: str, omega_action: str) -> Dict[str, Any]:
    """§7 REQUIRED action_detail fields, DERIVED from what the omega record carries — never invented.
    tool_call: tool_name = the omega action (file_write, command_exec, network, ...) and parameters_hash =
    SHA-256(JCS({"resource": resource})) with the pre-image declared; decision: decision_type = the omega decision.
    Any other action_type needs fields an omega governance record does not have → ValueError."""
    resource = e.get("resource")
    base = {"omega_action": omega_action, "resource": resource, "policy_rule": e.get("policy_rule"),
            "decision": e.get("decision"), "reason": e.get("reason", ""), "record_sha3": e.get("record_sha3"),
            "device_attestation": e.get("device_attestation"), "omega_self_hash": e.get("self_hash"),
            "record_phase_basis": "DERIVED by the exporter from the omega outcome (blocked/pending_approval → pre_execution, executed → post_execution); "
                                  "the omega library records the outcome the caller reports and does not itself gate execution"}
    if aat_type == "tool_call":
        if not isinstance(resource, str) or not resource:
            raise ValueError("omega tool_call record without a string resource: parameters_hash cannot be derived")
        base.update({"tool_name": omega_action,
                     "parameters_hash": hashlib.sha256(jcs({"resource": resource})).hexdigest(),
                     "parameters_hash_over": "sha256(JCS({\"resource\": <resource>}))"})
        if e.get("policy_rule"):
            base["authorization"] = "policy:" + str(e["policy_rule"])
    elif aat_type == "decision":
        if not isinstance(e.get("decision"), str) or not e.get("decision"):
            raise ValueError("omega decision record without a decision value: decision_type cannot be derived")
        base["decision_type"] = e["decision"]
        if e.get("policy_rule"):
            base["policy_ref"] = str(e["policy_rule"])
    else:
        raise ValueError(f"omega action {omega_action!r} → AAT {aat_type!r}: the §7 REQUIRED action_detail fields "
                         f"({', '.join(n for n, _ in DETAIL_REQUIRED[aat_type])}) are not derivable from an omega "
                         "governance record — refused, not guessed")
    return base


def from_omega(entries: List[Dict[str, Any]], agent_version: str, trust_level: str = "L0",
               session_ids: Optional[Dict[str, str]] = None, private_key_pem: Optional[bytes] = None,
               pq_signer: Any = None, recording_component: Optional[str] = None,
               close: bool = False, principal: Optional[Dict[str, Any]] = None,
               revision: str = AAT_REVISION) -> Dict[str, List[Dict[str, Any]]]:
    """Map omega `agent_governance_action` entries to AAT chains, ONE chain per session (§8), in the form of `revision`:
    "12" (the default: the current draft) or "04" (byte for byte what 0.8.0-0.16.0 wrote; nothing else is written).
    The -12 form needs `principal` = {"principal_type", "principal_id", "authority_ref"} (§3.1, mandatory since -07):
    an omega record does not say on whose authority the agent acted, so the CALLER declares it, as it declares
    `trust_level`, and every record of the export carries it — never invented, the export is refused without it. It
    also needs a Semantic Version as `agent_version`, and at L2 and above a non-null `authority_ref` and a
    `recording_component` (§3.1 and §5.2, MUST since -10). The -12 form declares itself: the genesis action_detail
    carries `draft_revision` (the draft has no revision marker; verify_chain reads this one), and every record carries
    `sequence_number` (§3.2, OPTIONAL in the draft: a missing interior record is then a gap in the numbers too).
    Each chain is opened by a
    synthesised genesis record (§8.1: lifecycle/session_start, record_phase concurrent, recording_mode declared) and,
    with `close=True`, closed by a synthesised session_end record carrying `session_hash` (§8.3).
    `trust_level` is DECLARED by the caller. `recording_component` (a URI) declares INDEPENDENT recording (§5.2):
    every record then carries it and the signing key is the recorder's; without it the export is self-recording.
    Signing (§6.2): `private_key_pem` (ECDSA P-256) → ES256; `pq_signer` (an object with `.sign(bytes)` and
    `.public_key_b64`, e.g. `pqbackends.mldsa.MlDsaFileSigner`) → ML-DSA-65; BOTH → hybrid mode (ML-DSA-65 in
    `signature`, ES256 in `signature_classical`, two distinct keys and kids). Every record is signed BEFORE the next
    prev_hash is computed. Unknown action/outcome, missing agent id, unparsable timestamp, or §7 fields that cannot
    be derived → ValueError (never guessed)."""
    if trust_level not in TRUST_LEVELS:
        raise ValueError(f"trust_level must be one of {TRUST_LEVELS}")
    if not isinstance(agent_version, str) or not agent_version:
        raise ValueError("agent_version must be a non-empty string (§3.1)")
    if recording_component is not None and not _URI.match(str(recording_component)):
        raise ValueError("recording_component must be a URI (scheme:...)")
    if recording_component is not None and private_key_pem is None and pq_signer is None:
        raise ValueError("independent recording MUST be signed by the recorder (§5.2): pass private_key_pem and/or pq_signer")
    if revision not in EXPORT_REVISIONS:
        raise ValueError(f"revision must be one of {EXPORT_REVISIONS}: the export writes the current form or the one of 0.16.0, no other")
    current = revision == AAT_REVISION
    if not current and principal is not None:
        raise ValueError("principal is a field of -07 and later: it is not written in the -04 form")
    if current:
        probs: List[Dict[str, Any]] = []
        _check_principal(0, {"principal": principal, "trust_level": trust_level} if principal is not None else {}, int(revision), probs, probs)
        if probs:
            raise ValueError(f"the -{revision} form needs a principal (§3.1): " + probs[0]["why"]
                             + " — pass principal={principal_type, principal_id, authority_ref}, or revision=\"04\" for the form of 0.16.0")
        if not _SEMVER.match(agent_version):
            raise ValueError("agent_version must be a Semantic Version (§3.1; semver.org 2.0.0)"
                             " — or revision=\"04\" for the form of 0.16.0")
        if trust_level in ("L2", "L3", "L4") and recording_component is None:
            raise ValueError("at trust level L2 and above the records MUST be written by an independent component (§5.2, since -10): pass recording_component and its key"
                             " — or revision=\"04\" for the form of 0.16.0")
    chains: Dict[str, List[Dict[str, Any]]] = {}
    prevs: Dict[str, Dict[str, Any]] = {}
    seeds_seen: set = set()
    sess = dict(session_ids or {})
    for k, v in sess.items():
        try:
            u = uuid.UUID(str(v))
        except ValueError:
            raise ValueError(f"session_ids[{k!r}] is not a UUID") from None
        if u.version != 4 or str(u) != str(v):
            raise ValueError(f"session_ids[{k!r}] must be a canonical UUID v4")

    def _sign(rec: Dict[str, Any]) -> Dict[str, Any]:
        if private_key_pem is not None and pq_signer is not None:
            return sign_record_hybrid(rec, pq_signer, private_key_pem)
        if pq_signer is not None:
            return sign_record(rec, pq_signer)
        if private_key_pem is not None:
            return sign_record(rec, private_key_pem)
        return rec

    for n, e in enumerate(entries):
        if kind_unreadable(e):
            raise ValueError(f"omega entry {n}: its kind cannot be read: refused, not left out")
        if e.get("kind") != "agent_governance_action":
            continue
        sid = e.get("session_id")
        if not isinstance(sid, str) or not sid:
            raise ValueError("omega record without session_id: cannot export (a session is never invented)")
        try:
            u = uuid.UUID(sid)
            ok_v4 = u.version == 4
        except ValueError:
            ok_v4 = False
        if ok_v4:
            sid = str(u)                                    # canonical 8-4-4-4-12 lowercase (uppercase/braces = same session)
        else:
            sess.setdefault(sid, _uuid4_from(f"omega-session:{sid}"))
            sid = sess[sid]
        aid = e.get("agent_id")
        if not aid or not isinstance(aid, str):
            raise ValueError("omega record without agent_id: cannot export (never invented)")
        seed = e.get("self_hash") or e.get("record_sha3")
        if not seed:
            raise ValueError("omega record without self_hash/record_sha3: no stable identity, cannot export")
        if seed in seeds_seen:
            raise ValueError("two omega records with the same self_hash: the export would carry a duplicate record_id")
        seeds_seen.add(seed)
        if recording_component is not None and recording_component in (aid, f"urn:omega:agent:{aid}"):
            raise ValueError("recording_component equals the agent: that is self-recording, not independent (§5.1)")
        if e.get("consistent") is False:
            raise ValueError("omega record whose decision and outcome contradict each other (consistent=false): refused, not exported")
        oa, oo = str(e.get("action")), str(e.get("outcome"))
        if oa not in _ACTION_MAP:
            raise ValueError(f"omega action {oa!r} has no AAT mapping: refused, not guessed")
        if oo not in _OUTCOME_MAP:
            raise ValueError(f"omega outcome {oo!r} has no AAT mapping: refused, not guessed")
        aat_type = _ACTION_MAP[oa]
        if e.get("human_approver") is not None and not isinstance(e.get("human_approver"), str):
            raise ValueError("omega human_approver must be a string (AAT operator_id, §3.2): refused, not coerced")
        rec: Dict[str, Any] = {
            "record_id": _uuid4_from(f"omega-record:{seed}"),
            "timestamp": _rfc3339(str(e.get("timestamp_utc", ""))),
            "agent_id": aid if _URI.match(aid) else _urn_agent(aid),
            "agent_version": agent_version,
            "session_id": sid,
            "action_type": aat_type,
            "action_detail": _detail_for(e, aat_type, oa),
            "outcome": _OUTCOME_MAP[oo],
            "trust_level": trust_level,
            "record_phase": _PHASE_MAP[oo],
        }
        if recording_component is not None:
            rec["recording_component"] = recording_component
        if principal is not None:
            rec["principal"] = dict(principal)
        if sid not in chains:
            gd = {"event": "session_start", "new_state": "active",
                  "recording_mode": "independent" if recording_component is not None else "self",
                  "synthesised_by": "omega_evidence.interop.aat",
                  "note": "omega ledgers have no explicit session start; genesis stamped with the first action's time"}
            if recording_component is not None:
                gd["recording_component_id"] = recording_component
            gen = {"record_id": _uuid4_from(f"omega-genesis:{sid}"), "timestamp": rec["timestamp"],
                   "agent_id": rec["agent_id"], "agent_version": agent_version, "session_id": sid,
                   "action_type": "lifecycle", "action_detail": gd, "outcome": "success", "trust_level": trust_level,
                   "record_phase": "concurrent", "parent_record_id": None, "prev_hash": None}
            if recording_component is not None:
                gen["recording_component"] = recording_component
            if current:
                gd["draft_revision"] = DRAFT_PREFIX + revision
                gen["principal"] = dict(principal or {})
                gen["sequence_number"] = 0
            gen = _sign(gen)
            chains[sid] = [gen]
            prevs[sid] = gen
        prev = prevs[sid]
        if rec["agent_id"] != prev["agent_id"]:
            raise ValueError("two agents in one omega session: an AAT chain is one session of one agent — refused, not merged")
        rec["parent_record_id"] = prev["record_id"]
        rec["prev_hash"] = record_hash(prev)
        if e.get("human_approver"):
            rec["human_override"] = {"operator_id": e["human_approver"], "reason": e.get("reason", ""),
                                     "original_action": {"omega_action": oa, "resource": e.get("resource")}}
        if _parse_ts(rec["timestamp"]) < _parse_ts(prev["timestamp"]):
            raise ValueError("omega entries are not in time order within the session: the export never reorders evidence")
        if current:
            rec["sequence_number"] = len(chains[sid])
        rec = _sign(rec)      # BEFORE the next prev_hash: the hash covers all fields
        if len(jcs(rec)) > RECORD_MAX_BYTES:
            raise ValueError("exported record exceeds 256 KB (§3.3 MUST): the resource/reason fields are too large")
        chains[sid].append(rec)
        prevs[sid] = rec
    if close:
        for sid, chain in chains.items():
            chain.append(_sign(close_record(chain, synthesised=True)))
    self_keys: Dict[str, Any] = {}                                  # an export verifies itself before it is handed over
    if private_key_pem is not None:
        from cryptography.hazmat.primitives import serialization
        pub = serialization.load_pem_private_key(private_key_pem, password=None).public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        self_keys[p256_thumbprint(pub)] = pub
    if pq_signer is not None:
        self_keys[mldsa65_thumbprint(_pq_pub_raw(pq_signer))] = _pq_pub_raw(pq_signer)
    for sid, chain in chains.items():
        v = verify_chain(chain, keys=self_keys or None, revision=revision)
        if not v["ok"]:
            raise ValueError(f"export self-check failed for session {sid}: {v['problems'][:3]}")
    return chains


def close_record(chain: List[Dict[str, Any]], synthesised: bool = False, timestamp: Optional[str] = None,
                 trigger: Optional[str] = None) -> Dict[str, Any]:
    """§8.3 session close record for `chain` (unsigned; sign it before appending if the chain is signed).
    `session_hash` = hex(SHA-256(prev_hash(1) || ... || prev_hash(N))) over the raw digests, N being the close
    record itself — so it includes the hash of the last existing record. Timestamp = the last record's unless given."""
    if not chain or not all(isinstance(r, dict) and isinstance(r.get("timestamp"), str) and "record_id" in r for r in chain):
        raise ValueError("cannot close: empty chain or entries that are not records")
    last = chain[-1]
    prev_hashes = [bytes.fromhex(r["prev_hash"]) for r in chain[1:]] + [bytes.fromhex(record_hash(last, strict=False))]
    ts = _rfc3339(timestamp) if timestamp else last["timestamp"]
    if _parse_ts(ts) < _parse_ts(last["timestamp"]):
        raise ValueError("close record timestamp earlier than the last record (§3.3: timestamps MUST NOT be backdated)")
    dur = int((_parse_ts(ts) - _parse_ts(chain[0]["timestamp"])).total_seconds() * 1000)
    # a close written at export time cannot claim how the session ended: trigger "export", state unknown (never task_complete)
    # DECLARED: `outcome` is the outcome of the close ACTION (the chain was sealed), not of the session; the draft's synthetic
    # close for orphaned sessions (§8.3: outcome "failure", trigger "crash_recovery") describes a crash a monitor detected —
    # an export knows neither a crash nor a completion, so it says "unknown" in session_outcome and "export" in trigger.
    detail = {"event": "session_end", "previous_state": "unknown" if synthesised else "active", "new_state": "closed",
              "trigger": trigger or ("export" if synthesised else "task_complete"),
              "session_outcome": "unknown" if synthesised else "completed",
              "session_hash": hashlib.sha256(b"".join(prev_hashes)).hexdigest(),
              "record_count": len(chain) + 1, "duration_ms": dur}
    if synthesised:
        detail["synthesised_by"] = "omega_evidence.interop.aat"
        detail["close_basis"] = "synthesised at export: the omega ledger carries no session end; this record only seals the chain"
    rec = {"record_id": _uuid4_from(f"omega-close:{last['session_id']}:{record_hash(last, strict=False)}"),
           "timestamp": ts, "agent_id": last["agent_id"], "agent_version": last["agent_version"],
           "session_id": last["session_id"], "action_type": "lifecycle", "action_detail": detail,
           "outcome": "success", "trust_level": last["trust_level"], "record_phase": "post_execution",
           "parent_record_id": last["record_id"], "prev_hash": record_hash(last, strict=False)}
    _carry(last, rec)
    return rec


def tombstone(rec: Dict[str, Any], deletion_reason: str, deleted_at: str, key: Any = None,
              classical_private_key_pem: Optional[bytes] = None) -> Dict[str, Any]:
    """§9.3: replace `rec` by a tombstone that keeps record_id, timestamp, parent_record_id, prev_hash,
    content_fingerprint and record_phase, sets lifecycle/record_deleted with `tombstone_hash` = the original record's
    chain hash, so the NEXT record's prev_hash keeps verifying. DECLARED DEVIATION from the draft's "retains the
    signature field": a signature kept over changed content verifies nothing and would let anyone replace any record
    with a tombstone that "has a signature" (review of 2026-09-19). The original signature fields are moved into
    action_detail.original_signature (evidence, not verified) and the tombstone is signed ANEW by the deleting
    authority's `key` (ES256 PEM or ML-DSA-65 signer; with `classical_private_key_pem` too → hybrid). An unsigned
    tombstone is accepted only in an unsigned chain, and the verifier says so."""
    out = {k: rec[k] for k in ("record_id", "timestamp", "agent_id", "agent_version", "session_id",
                               "parent_record_id", "prev_hash", "trust_level", "record_phase",
                               "principal", "sequence_number") if k in rec}      # -07 / -05: a tombstone is still a valid record of its session
    for k in ("content_fingerprint", "recording_component"):
        if k in rec:
            out[k] = rec[k]
    out["action_type"] = "lifecycle"
    out["action_detail"] = {"event": "record_deleted", "deletion_reason": str(deletion_reason),
                            "deleted_at": _rfc3339(deleted_at), "original_action_type": rec.get("action_type")}
    d0 = rec.get("action_detail") if isinstance(rec.get("action_detail"), dict) else {}
    if rec.get("action_type") == "lifecycle" and d0.get("event") != "record_deleted":
        raise ValueError("lifecycle records carry no erasable content and are never tombstoned (§8.1/§8.3; a deleter's claim about which one it was cannot be checked)")
    orig = {k: rec[k] for k in ("signature", "sig_alg", "signer_kid", "signature_classical", "signer_kid_classical") if k in rec}
    is_re = rec.get("action_type") == "lifecycle" and d0.get("event") == "record_deleted"
    if is_re:
        if "original_signature" in d0:
            out["action_detail"]["original_signature"] = d0["original_signature"]     # the ORIGINAL record's signature survives every re-tombstoning
        if orig:
            out["action_detail"]["deleter_signatures"] = list(d0.get("deleter_signatures", [])) + [orig]
    elif orig:
        out["action_detail"]["original_signature"] = orig
    out["outcome"] = "success"
    prev_d = rec.get("action_detail") if isinstance(rec.get("action_detail"), dict) else {}
    if rec.get("action_type") == "lifecycle" and prev_d.get("event") == "record_deleted" and _hex64(rec.get("tombstone_hash")):
        out["tombstone_hash"] = rec["tombstone_hash"]                 # re-tombstoning keeps the ORIGINAL record's hash
        out["action_detail"]["original_action_type"] = prev_d.get("original_action_type")
    else:
        out["tombstone_hash"] = record_hash(rec, strict=False)
    if key is not None and classical_private_key_pem is not None:
        return sign_record_hybrid(out, key, classical_private_key_pem)
    if key is not None:
        return sign_record(out, key)
    return out


# ── §6.4 Merkle batch anchoring ──────────────────────────────────────────────────────────────
def anchor_epoch(records: List[Dict[str, Any]], epoch_id: Optional[str] = None,
                 tsa_url: Optional[str] = None) -> Dict[str, Any]:
    """Attach a detached `batch` object (epoch_id, merkle_root, leaf_index, inclusion_proof) to every record of
    ONE epoch (records are modified in place, in order) and return the epoch anchor record
    {epoch_id, merkle_root, leaf_count, hash: "RFC 6962/SHA-256", tsa}. With `tsa_url` the root is timestamped
    (RFC 3161 over SHA-256 of the raw 32-byte root — declared; `openssl` needed) and the token travels in `tsa`."""
    if not records:
        raise ValueError("an epoch needs at least one record")
    eid = epoch_id or str(uuid.uuid4())
    try:
        u = uuid.UUID(eid)
        if u.version != 4 or str(u) != eid:
            raise ValueError
    except ValueError:
        raise ValueError("epoch_id must be a canonical UUID v4") from None
    for r in records:
        r.pop("batch", None)
    leaves = [leaf_hash(r, strict=True) for r in records]      # export: integers outside ±(2^53-1) refused, as for prev_hash
    root = merkle_root(leaves)
    paths = audit_paths(leaves)
    for i, r in enumerate(records):
        r["batch"] = {"epoch_id": eid, "merkle_root": root.hex(), "leaf_index": i, "inclusion_proof": paths[i]}
    anchor: Dict[str, Any] = {"epoch_id": eid, "merkle_root": root.hex(), "leaf_count": len(records),
                              "hash": "RFC 6962 / SHA-256 (leaf 0x00 || JCS(record without batch), node 0x01)"}
    if tsa_url:
        from .. import timestamp as _ts
        imprint = hashlib.sha256(root).hexdigest()
        st = _ts.stamp(imprint, tsa_url)
        if not st.get("anchored") or not st.get("tsr_b64"):
            raise RuntimeError(f"TSA anchoring requested and failed: {st.get('note')} — no anchor is returned without a token")
        anchor["tsa"] = {"tsa_url": st["tsa"], "message_imprint_sha256": imprint, "over": "SHA-256(raw 32-byte merkle_root)",
                         "token": st["tsr_b64"], "anchored": True}
    return anchor


def verify_epochs(records: List[Dict[str, Any]], anchors: List[Dict[str, Any]],
                  tsa_ca_file: Optional[str] = None, require_complete: bool = False) -> Dict[str, Any]:
    """Check every `batch` object against its epoch anchor: root equality, inclusion proof (OPTIONAL in the draft: a
    record without one is fine when the whole epoch is present and rebuilds the root, a problem otherwise), leaf_index consistency
    (no two records at one index, every index below the anchor's leaf_count, never more distinct leaves than
    leaf_count) and, when every leaf of an epoch is in `records`, the tree rebuilt from them must give the anchored
    root; with `tsa_ca_file` the RFC 3161 token over the root is verified with openssl (without it: recorded, NOT
    verified — never green: `tsa` carries verified None and a warning; openssl present but not runnable here raises
    timestamp.CheckNotRun, never a problem with the token, 0.11.4). Epochs with fewer leaves in `records` than
    the anchor's leaf_count are listed in `incomplete` (a warning; a problem with `require_complete=True` — an epoch
    may legitimately span sessions, but a record stripped of its `batch` or deleted looks exactly the same)."""
    problems: List[Dict[str, Any]] = []
    warnings: List[Dict[str, Any]] = []
    by_id = {}
    if not isinstance(anchors, list):
        problems.append({"why": "anchors is not a list"})
        anchors = []
    for a in anchors:
        if not isinstance(a, dict) or not _HEX64.match(str(a.get("merkle_root", ""))) or not isinstance(a.get("epoch_id"), str) \
                or not (isinstance(a.get("leaf_count"), int) and not isinstance(a.get("leaf_count"), bool) and a["leaf_count"] > 0) \
                or ("tsa" in a and not (isinstance(a["tsa"], dict) and isinstance(a["tsa"].get("token"), str) and a["tsa"]["token"])):
            problems.append({"epoch": a.get("epoch_id") if isinstance(a, dict) else None,
                             "why": "anchor malformed (epoch_id string, merkle_root hex, leaf_count positive integer, tsa object with a non-empty token)"})
            continue
        if a["epoch_id"] in by_id and by_id[a["epoch_id"]] != a:
            problems.append({"epoch": a["epoch_id"], "why": "conflicting anchors for the same epoch_id"})
            continue
        by_id[a["epoch_id"]] = a
    seen: Dict[str, Dict[int, str]] = {}
    leaves_by_epoch: Dict[str, Dict[int, bytes]] = {}
    no_proof: Dict[str, List[int]] = {}
    for i, r in enumerate(records):
        if not isinstance(r, dict):
            problems.append({"i": i, "why": "record is not an object"}); continue
        b = r.get("batch")
        if b is None:
            continue
        if not isinstance(b, dict) or not _HEX64.match(str(b.get("merkle_root", ""))) or not isinstance(b.get("leaf_index"), int) \
                or isinstance(b.get("leaf_index"), bool) or b["leaf_index"] < 0 or not isinstance(b.get("epoch_id"), str):
            problems.append({"i": i, "why": "batch object malformed"}); continue
        try:
            lh = leaf_hash(r)
        except (ValueError, TypeError, RecursionError) as ex:
            problems.append({"i": i, "why": f"record not canonicalizable: {type(ex).__name__}"}); continue
        w = _beyond_safe_int_warning(i, r)       # the leaf hash read such integers as doubles too (verify_epochs runs alone as well)
        if w:
            warnings.append(w)
        a = by_id.get(b.get("epoch_id"))
        if a is None:
            problems.append({"i": i, "why": f"no anchor for epoch {b.get('epoch_id')}"}); continue
        if a["merkle_root"] != b["merkle_root"]:
            problems.append({"i": i, "why": "batch merkle_root differs from the epoch anchor"})
        path = b.get("inclusion_proof")
        if path is None:
            no_proof.setdefault(b["epoch_id"], []).append((i, b["leaf_index"], lh))   # OPTIONAL (§3.2): decided once the epoch is rebuilt
        else:
            try:
                ok = isinstance(path, list) and all(isinstance(s, dict) and _HEX64.match(str(s.get("hash", ""))) and s.get("side") in ("left", "right") for s in path)
                if not ok or root_from_path(lh, path).hex() != b["merkle_root"]:
                    problems.append({"i": i, "why": "inclusion_proof does not lead to merkle_root"})
                elif isinstance(a.get("leaf_count"), int) and not isinstance(a.get("leaf_count"), bool) and a["leaf_count"] > 0 \
                        and index_from_path(path, a["leaf_count"]) != b["leaf_index"]:
                    problems.append({"i": i, "why": f"inclusion_proof proves leaf index {index_from_path(path, a['leaf_count'])}, record says {b['leaf_index']}"})
            except (ValueError, TypeError, RecursionError) as ex:
                problems.append({"i": i, "why": f"inclusion_proof unusable: {type(ex).__name__}"})
        idx = seen.setdefault(b["epoch_id"], {})
        if b["leaf_index"] in idx and idx[b["leaf_index"]] != lh:
            problems.append({"i": i, "why": "two DIFFERENT records claim the same leaf_index in one epoch"})
        idx[b["leaf_index"]] = lh
        lc = a.get("leaf_count")
        if isinstance(lc, int) and not isinstance(lc, bool) and b["leaf_index"] >= lc:
            problems.append({"i": i, "why": f"leaf_index {b['leaf_index']} >= leaf_count {lc} of the epoch anchor"})
        lv_epoch = leaves_by_epoch.setdefault(b["epoch_id"], {})
        if b["leaf_index"] not in lv_epoch or path is not None:       # a proven leaf wins the slot over a proof-less one
            lv_epoch[b["leaf_index"]] = lh
    incomplete: Dict[str, Dict[str, int]] = {}
    for eid, lv in leaves_by_epoch.items():
        a = by_id[eid]
        lc = a.get("leaf_count")
        if isinstance(lc, int) and not isinstance(lc, bool):
            if len(lv) > lc:
                problems.append({"epoch": eid, "why": f"{len(lv)} distinct leaves seen, anchor says leaf_count {lc}"})
            elif len(lv) == lc and sorted(lv) == list(range(lc)):          # every leaf present: rebuild the tree
                if merkle_root([lv[k] for k in range(lc)]).hex() != a["merkle_root"]:
                    problems.append({"epoch": eid, "why": "all leaves present but they do not rebuild the anchored merkle_root"})
                elif eid in no_proof:
                    bad = [i_ for i_, li, lh_ in no_proof[eid] if lv[li] != lh_]
                    for i_ in bad:
                        problems.append({"i": i_, "why": "record without inclusion_proof is NOT the leaf at its leaf_index of the rebuilt epoch"})
                    if len(bad) < len(no_proof[eid]):
                        warnings.append({"epoch": eid, "why": f"{len(no_proof[eid]) - len(bad)} records without inclusion_proof: membership proven by rebuilding the whole epoch, not per record"})
                    no_proof.pop(eid)
            elif len(lv) < lc:
                incomplete[eid] = {"seen": len(lv), "leaf_count": lc}
                (problems if require_complete else warnings).append(
                    {"epoch": eid, "why": f"{lc - len(lv)} of {lc} anchored leaves are not in these records (deleted, stripped of batch, or in another session)"})
    for eid, entries_ in no_proof.items():
        problems.append({"epoch": eid, "why": f"records {[e[0] for e in entries_]} carry no inclusion_proof and the epoch cannot be rebuilt from these records: membership not verifiable"})
    for eid in by_id:
        if eid not in leaves_by_epoch:
            lc = by_id[eid]["leaf_count"]
            incomplete[eid] = {"seen": 0, "leaf_count": lc}
            (problems if require_complete else warnings).append(
                {"epoch": eid, "why": f"{lc} of {lc} anchored leaves are not in these records: epoch unaccounted for (whole-epoch truncation or another session)"})
    if leaves_by_epoch and any(r.get("batch") is None for r in records if isinstance(r, dict)):
        warnings.append({"why": "some records carry no batch object while others are anchored: they are outside every epoch checked here"})
    tsa: Dict[str, Any] = {}
    for eid, a in by_id.items():
        t = a.get("tsa")
        if isinstance(t, dict) and t.get("token"):
            from .. import timestamp as _ts
            imprint = hashlib.sha256(bytes.fromhex(a["merkle_root"])).hexdigest()
            if t.get("message_imprint_sha256") not in (None, imprint):
                problems.append({"epoch": eid, "why": "tsa.message_imprint_sha256 is not SHA-256(root)"})
            v = _ts.verify(t["token"], imprint, ca_file=tsa_ca_file)
            tsa[eid] = v
            if v.get("verified") is False:
                problems.append({"epoch": eid, "why": f"RFC 3161 token over the root does not verify: {v.get('note')}"})
            elif v.get("verified") is None:
                warnings.append({"epoch": eid, "why": "RFC 3161 token recorded, NOT verified (no tsa_ca_file / openssl): the anchor's time is unproven"})
    return {"ok": not problems, "problems": problems, "warnings": warnings, "epochs": len(by_id), "incomplete": incomplete, "tsa": tsa,
            "time_verified": bool(tsa) and all(v.get("verified") is True for v in tsa.values()),
            "scope": "batch/inclusion proofs against the anchors given; an anchor is only as good as what it is "
                     "anchored to (a verified TSA token with tsa_ca_file, WORM storage, or a transparency log)"}


# ── verification (offline, fail-closed) ──────────────────────────────────────────────────────
def _check_detail(i: int, r: Dict[str, Any], problems: List[Dict[str, Any]], warnings: List[Dict[str, Any]],
                  rev: int = int(AAT_REVISION)) -> None:
    at = r.get("action_type")
    d = r.get("action_detail")
    if not isinstance(d, dict):
        return
    if not d:
        problems.append({"i": i, "why": "action_detail is empty (§3.3: at least one relevant field)"})
    for k in d:
        if str(k).startswith("aat_"):
            problems.append({"i": i, "why": f"action_detail key {k!r} uses the reserved aat_ prefix (§3.3)"})
    for name, typ in DETAIL_REQUIRED.get(at if isinstance(at, str) else "", ()):
        v = d.get(name)
        if name not in d:
            problems.append({"i": i, "why": f"action_detail.{name} REQUIRED for {at} (§7) is missing"})
        elif typ is bool and not isinstance(v, bool):
            problems.append({"i": i, "why": f"action_detail.{name} must be a boolean (§7)"})
        elif typ is str and (not isinstance(v, str) or not v):
            problems.append({"i": i, "why": f"action_detail.{name} must be a non-empty string (§7)"})
    if at == "error" and d.get("error_category") not in ERROR_CATEGORIES and isinstance(d.get("error_category"), str):
        problems.append({"i": i, "why": f"error_category not in vocabulary: {d.get('error_category')!r} (§7.6)"})
    if at == "lifecycle" and isinstance(d.get("event"), str) and (d["event"] not in LIFECYCLE_EVENTS or EVENT_SINCE.get(d["event"], 0) > rev):
        problems.append({"i": i, "why": f"lifecycle event not in vocabulary: {d['event']!r} (§7.7/§9.3)"
                         + (f" — defined since -{EVENT_SINCE[d['event']]:02d}, this chain is judged by -{rev:02d}" if d["event"] in EVENT_SINCE else "")})
    if at == "escalation" and "urgency" in d and d["urgency"] not in ESCALATION_URGENCY:
        problems.append({"i": i, "why": "escalation urgency not in vocabulary (§7.5)"})
    if at == "delegation" and isinstance(d.get("delegate_trust_level"), str) and d["delegate_trust_level"] not in TRUST_LEVELS:
        problems.append({"i": i, "why": "delegate_trust_level not in L0..L4 (§7.4)"})
    for name in ("parameters_hash", "response_hash", "reasoning_hash", "task_description_hash", "context_hash", "stack_hash"):
        if name in d and not _hex64(d[name]):
            problems.append({"i": i, "why": f"action_detail.{name} is not a lowercase hex SHA-256"})
    if "confidence" in d and not (isinstance(d["confidence"], (int, float)) and not isinstance(d["confidence"], bool)
                                  and 0.0 <= d["confidence"] <= 1.0):
        problems.append({"i": i, "why": "decision confidence is not a number in [0,1] (§7.3)"})
    # §13: a decision marked reproducible needs a CLOSED attestation; fields at top level or in action_detail
    s13 = S13_FIELDS
    if at != "decision":
        top = [k for k in s13 if k in r]
        if top:
            problems.append({"i": i, "why": f"reproducibility fields {top} on a non-decision record (§13.3: decision records only)"})
        if any(k in d for k in s13):
            warnings.append({"i": i, "why": "action_detail of a non-decision record uses §13 field names (preserved as unknown fields, not checked)"})
        return
    src = {**d, **{k: r[k] for k in r if k in s13}}
    rc = src.get("reproducibility_class")
    if "environment_attestation" in src and not (isinstance(src["environment_attestation"], str) and src["environment_attestation"]
                                                and (_URI.match(src["environment_attestation"]) or _B64_STD.match(src["environment_attestation"]))):
        problems.append({"i": i, "why": "environment_attestation must be a base64 attestation or a URI (§13.3)"})
    if rc is not None and rc not in REPRODUCIBILITY_CLASSES:
        problems.append({"i": i, "why": f"reproducibility_class not in {REPRODUCIBILITY_CLASSES} (§13.3)"})
    for name in CLOSURE_DIGESTS:
        if name in src and not (isinstance(src[name], str) and _SHA256_PREFIXED.match(src[name])):
            problems.append({"i": i, "why": f"{name} is not 'sha256:<64 lowercase hex>' (§13.3)"})
    if "output_digest" in src and not _hex64(src["output_digest"]):
        problems.append({"i": i, "why": "output_digest is not a lowercase hex SHA-256 (§13.3)"})
    if rc == "reproducible":
        missing = [n for n in CLOSURE_DIGESTS if n not in src]
        ic, env = src.get("inference_config"), src.get("environment")
        if not isinstance(ic, dict) or not all(_num(ic.get(k)) for k in ("temperature", "top_k", "top_p", "max_tokens")) \
                or not (ic.get("seed") is None or _num(ic.get("seed"))) or "seed" not in ic:
            missing.append("inference_config{temperature,top_k,top_p,max_tokens: numbers; seed: number or null}")
        if not isinstance(env, dict) or not all(isinstance(env.get(k), str) and env[k] for k in ("engine", "engine_version", "hardware")) \
                or not all(_num(env.get(k)) for k in ("batch_size", "num_threads")):
            missing.append("environment{engine,engine_version,hardware: strings; batch_size,num_threads: numbers}")
        if not _hex64(r.get("content_fingerprint")) and not _hex64(r.get("input_hash")):
            missing.append("sealed input (content_fingerprint or input_hash)")
        if missing:
            problems.append({"i": i, "why": "reproducibility_class=reproducible with an OPEN attestation (§13.6 MUST NOT): "
                                            "missing " + ", ".join(missing)})
    for name in ("decision_margin", "margin_epsilon"):
        if name in src and not _num(src[name]):
            problems.append({"i": i, "why": f"{name} must be a number (§13.3)"})
    if "margin_reproducible" in src:
        dm, me = src.get("decision_margin"), src.get("margin_epsilon")
        if not isinstance(src["margin_reproducible"], bool):
            problems.append({"i": i, "why": "margin_reproducible must be a boolean (§13.8)"})
        elif not (_num(dm) and _num(me)):
            problems.append({"i": i, "why": "margin_reproducible without decision_margin and margin_epsilon (§13.3)"})
        elif me < 0:
            problems.append({"i": i, "why": "margin_epsilon is a bound on a perturbation: it cannot be negative (§13.3)"})
        elif bool(src["margin_reproducible"]) != (dm > 2 * me):
            problems.append({"i": i, "why": "margin_reproducible contradicts decision_margin > 2·margin_epsilon (§13.8)"})


def _check_optional(i: int, r: Dict[str, Any], problems: List[Dict[str, Any]], warnings: List[Dict[str, Any]],
                    rev: int = int(AAT_REVISION)) -> None:
    if "recording_component" in r and not _URI.match(str(r["recording_component"])):
        problems.append({"i": i, "why": "recording_component is not a URI (§3.2)"})
    if "nonce" in r and not (isinstance(r["nonce"], str) and _NONCE.match(r["nonce"])):
        problems.append({"i": i, "why": "nonce is not lowercase hex of at least 32 characters (§3.2)"})
    for name in ("input_hash", "output_hash", "content_fingerprint"):
        if name in r and not _hex64(r[name]):
            problems.append({"i": i, "why": f"{name} is not a lowercase hex SHA-256 (§3.2)"})
    if "risk_score" in r and not (isinstance(r["risk_score"], (int, float)) and not isinstance(r["risk_score"], bool)
                                  and 0.0 <= r["risk_score"] <= 1.0):
        problems.append({"i": i, "why": "risk_score is not a number in [0,1] (§3.2)"})
    if "deny_reasons" not in r and r.get("outcome") == "denied" and r.get("trust_level") in ("L2", "L3", "L4"):
        warnings.append({"i": i, "why": "denied at L2+ without deny_reasons (§3.2 RECOMMENDED)"})
    if "deny_reasons" in r:
        dr = r["deny_reasons"]
        if not isinstance(dr, list) or not all(isinstance(x, str) and x for x in dr):
            problems.append({"i": i, "why": "deny_reasons is not an array of strings (§3.2)"})
        else:
            if r.get("outcome") != "denied":
                warnings.append({"i": i, "why": "deny_reasons present while outcome is not denied"})
            for x in dr:
                if x not in DENY_REASONS and "_" not in x.strip("_"):
                    warnings.append({"i": i, "why": f"deny_reasons code {x!r} neither registered nor prefixed (SHOULD)"})
    if "jurisdiction" in r and not (isinstance(r["jurisdiction"], str) and _ISO2.match(r["jurisdiction"])):
        problems.append({"i": i, "why": "jurisdiction is not an ISO 3166-1 alpha-2 code (§3.2)"})
    ho = r.get("human_override")
    if ho is not None and not (isinstance(ho, dict) and isinstance(ho.get("operator_id"), str)):
        problems.append({"i": i, "why": "human_override needs operator_id (§3.2)"})
    sc = r.get("sanctions_check")
    if sc is not None:
        if not isinstance(sc, dict) or not isinstance(sc.get("provider"), str) or sc.get("result") not in ("clear", "match", "error") \
                or not _RFC3339.match(str(sc.get("checked_at", ""))):
            problems.append({"i": i, "why": "sanctions_check malformed (provider, checked_at RFC 3339, result clear|match|error) (§3.2)"})
    ta = r.get("trust_assignment")
    if ta is not None:
        if not isinstance(ta, dict) or not _URI.match(str(ta.get("classifier_id", ""))) or not isinstance(ta.get("policy_version"), str) \
                or not isinstance(ta.get("downgraded"), bool):
            problems.append({"i": i, "why": "trust_assignment needs classifier_id (URI), policy_version, downgraded (boolean) (§3.2)"})
        elif "policy_digest" in ta and not _hex64(ta["policy_digest"]):
            problems.append({"i": i, "why": "trust_assignment.policy_digest is not a lowercase hex SHA-256"})
    et = r.get("external_timestamp")
    if et is not None:
        if not isinstance(et, dict) or not isinstance(et.get("tsa_url"), str) or not isinstance(et.get("token"), str) \
                or not _RFC3339.match(str(et.get("anchored_at", ""))):
            problems.append({"i": i, "why": "external_timestamp needs tsa_url, token, anchored_at (RFC 3339) (§3.2)"})
    b = r.get("batch")
    if b is not None:
        if not (isinstance(b, dict) and _hex64(b.get("merkle_root")) and _uuid4_ok(b.get("epoch_id"))
                and _num(b.get("leaf_index")) and isinstance(b.get("leaf_index"), int) and b["leaf_index"] >= 0):
            problems.append({"i": i, "why": "batch needs epoch_id (UUID v4), merkle_root (hex), leaf_index (non-negative integer) (§3.2)"})
        elif "inclusion_proof" in b and not (isinstance(b["inclusion_proof"], list) and all(
                isinstance(st, dict) and _hex64(st.get("hash")) and st.get("side") in ("left", "right") for st in b["inclusion_proof"])):
            problems.append({"i": i, "why": "inclusion_proof must be an array of {hash: 64 lowercase hex, side: left|right} (§3.2)"})
    algs = tuple(a for a in SIG_ALGS if SIG_ALG_SINCE.get(a, 0) <= rev)
    if "sig_alg" in r and (not isinstance(r["sig_alg"], str) or r["sig_alg"] not in algs):
        problems.append({"i": i, "why": f"sig_alg not in the registry {algs} (§15.3)"})
    for k in ("signer_kid", "signer_kid_classical"):
        if k in r and not (isinstance(r[k], str) and _B64U.match(r[k]) and len(r[k]) == 43):
            problems.append({"i": i, "why": f"{k} is not a base64url SHA-256 thumbprint without padding (RFC 7638)"})
    if "signature_classical" in r:
        if r.get("sig_alg") != "ML-DSA-65":
            problems.append({"i": i, "why": "signature_classical only in hybrid mode with sig_alg ML-DSA-65 (§6.2)"})
        if "signer_kid_classical" not in r:
            problems.append({"i": i, "why": "signature_classical without signer_kid_classical (§3.2)"})
        elif r.get("signer_kid_classical") == r.get("signer_kid"):
            problems.append({"i": i, "why": "hybrid mode needs two DISTINCT keys (§6.2)"})
    if "signer_kid_classical" in r and "signature_classical" not in r:
        problems.append({"i": i, "why": "signer_kid_classical without signature_classical: hybrid claimed, classical half missing"})


def _beyond_safe_int(obj: Any) -> List[str]:
    """JSON Pointers (RFC 6901; "" is the whole value) of every integer outside +/-(2^53-1) in `obj`, members in
    code-point key order, array elements (a list or a tuple: jcs() writes both as arrays) in index order. Iterative:
    callers run it only on a value jcs() accepted, so the depth is bounded by JCS_MAX_DEPTH and every object key is a
    string."""
    return _numbers_where(obj, lambda x: isinstance(x, int) and abs(x) > _SAFE_INT)     # bool included: |True| = 1 is never outside


def _off_profile_float(x: Any) -> bool:
    """A double outside the JCS numeric profile of -12 §6.1 (integers within +/-(2^53-1)): not an integer, negative
    zero, or beyond the bound. RFC 8785 gives each of them ONE serialisation; the draft asks that they be reported."""
    return isinstance(x, float) and (x != int(x) or abs(x) > _SAFE_INT or (x == 0 and str(x)[0] == "-"))


def _numbers_where(obj: Any, pred: Callable[[Any], bool]) -> List[str]:
    """JSON Pointers of every number of `obj` for which `pred` holds (see _beyond_safe_int for order and bounds)."""
    out: List[str] = []
    stack = [("", obj)]
    while stack:
        path, x = stack.pop()
        if isinstance(x, (int, float)):
            if pred(x):
                out.append(path)
        elif isinstance(x, dict):
            for k in sorted(x, reverse=True):
                stack.append((path + "/" + str(k).replace("~", "~0").replace("/", "~1"), x[k]))
        elif isinstance(x, (list, tuple)):
            for j in range(len(x) - 1, -1, -1):
                stack.append((f"{path}/{j}", x[j]))
    return out


def _beyond_safe_int_warning(i: int, r: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The warning for record `i` when its hashed content (the record without the detached `batch`, which no hash or
    signature covers) holds integers outside +/-(2^53-1): the first five JSON Pointers and how many more."""
    beyond = _beyond_safe_int(_no_batch(r))
    if not beyond:
        return None
    more = f" (+{len(beyond) - 5} more)" if len(beyond) > 5 else ""
    return {"i": i, "why": f"integer(s) outside +/-(2^53-1) at {', '.join(beyond[:5])}{more}: hashed and checked as the "
                          "nearest double (RFC 8785 §3.1 / RFC 7493 §2.2), so the value read here may not be the one that was signed"}



def _refuse_beyond_safe_int(rec: Dict[str, Any], what: str) -> None:
    """Producing side (closed by construction, 2026-11-20): a record this package signs is refused when its signed
    content (the record without the detached `batch`) holds an integer outside +/-(2^53-1) — the bound of from_omega and
    anchor_epoch — because the signature would also verify for the nearest double (2^53 and 2^53+1 sign alike).
    jcs() runs first, so a record it refuses (a key that is not a string, nesting too deep) is refused with its reason."""
    jcs(_no_batch(rec), strict=False)
    beyond = _beyond_safe_int(_no_batch(rec))
    if beyond:
        more = f" (+{len(beyond) - 5} more)" if len(beyond) > 5 else ""
        raise ValueError(f"{what}: integer(s) outside +/-(2^53-1) at {', '.join(beyond[:5])}{more} are refused "
                         "(RFC 7493 §2.2): carry them as strings")


def _resolve_revision(records: List[Any], revision: Optional[str], problems: List[Dict[str, Any]],
                      warnings: List[Dict[str, Any]]) -> Tuple[int, str]:
    """The ONE revision a chain is judged by, and why: the caller's `revision`; else the one the genesis declares in
    action_detail.draft_revision (what this module's export writes since the -12 form: the draft has no revision
    marker — the author's SPEC-NOTES N8 propose a top-level `aat_rev`, not in the draft as of -12); else INFERRED by
    the draft's own mixed-revision rule (§3.1): no record carries `principal` -> -06, the last revision without it;
    otherwise the current one. A revision outside AAT_REVISIONS is a problem (closed list), never a guess."""
    g = records[0] if records and isinstance(records[0], dict) else {}
    gd = g.get("action_detail") if isinstance(g.get("action_detail"), dict) else {}
    declared = gd.get("draft_revision", gd)      # gd itself: no such member (a null one is a declaration, and a bad one)
    dec = None
    if declared is not gd:
        if isinstance(declared, str) and declared.startswith(DRAFT_PREFIX) and declared[len(DRAFT_PREFIX):] in AAT_REVISIONS:
            dec = declared[len(DRAFT_PREFIX):]
        else:
            problems.append({"i": 0, "why": f"genesis declares draft_revision {str(declared)[:80]!r}: not a revision this verifier "
                                            f"judges ({DRAFT_PREFIX}{AAT_REVISIONS[0]} ... -{AAT_REVISION}) — refused, not guessed"})
    if revision is not None:
        if not isinstance(revision, str) or revision not in AAT_REVISIONS:
            problems.append({"i": -1, "why": f"revision {str(revision)[:20]!r} is not one of {AAT_REVISIONS}"})
            return int(AAT_REVISION), f"{AAT_REVISION} (the revision asked for is unknown: the current one)"
        if dec is not None and dec != revision:
            warnings.append({"i": 0, "why": f"the genesis declares -{dec}; judged by -{revision}, as the caller asked"})
        return int(revision), f"{revision} (given by the caller)"
    if dec is not None:
        if dec != AAT_REVISION:
            warnings.append({"i": 0, "why": f"judged by -{dec}, the revision the genesis declares — what -{AAT_REVISION} requires "
                                            f"beyond it is NOT checked; pass revision=\"{AAT_REVISION}\" to judge by the current draft"})
        return int(dec), f"{dec} (declared in the genesis record)"
    if declared is not gd:
        return int(AAT_REVISION), f"{AAT_REVISION} (the declared one is unknown: the current one)"
    if any(isinstance(r, dict) and "principal" in r for r in records):
        return int(AAT_REVISION), f"{AAT_REVISION} (inferred: a record carries principal, mandatory since -07; the current revision)"
    warnings.append({"i": -1, "why": "no record carries principal (mandatory since -07): read as an archive of -06 or earlier, "
                                     "principal not recorded (§3.1) — what -07 ... -" + AAT_REVISION + " require is NOT checked; pass "
                                     f"revision=\"{AAT_REVISION}\" to judge by the current draft"})
    return 6, "06 (inferred: no record carries principal, mandatory since -07)"


def _check_principal(i: int, r: Dict[str, Any], rev: int, problems: List[Dict[str, Any]], warnings: List[Dict[str, Any]]) -> None:
    """§3.1 (-07): who the agent acted for; -10: at L2 and above authority_ref MUST NOT be null."""
    if "principal" not in r:
        if rev >= FIELD_SINCE["principal"]:
            problems.append({"i": i, "why": "missing mandatory field principal (§3.1, mandatory since -07)"})
        return
    pr = r["principal"]
    if not isinstance(pr, dict):
        problems.append({"i": i, "why": "principal is not an object (§3.1)"})
        return
    if not isinstance(pr.get("principal_type"), str) or pr["principal_type"] not in PRINCIPAL_TYPES:
        problems.append({"i": i, "why": f"principal.principal_type not in {PRINCIPAL_TYPES} (§3.1)"})
    if not (isinstance(pr.get("principal_id"), str) and _URI.match(pr["principal_id"])):
        problems.append({"i": i, "why": "principal.principal_id is not a URI (§3.1)"})
    ar = pr.get("authority_ref")
    if "authority_ref" not in pr or not (ar is None or (isinstance(ar, str) and ar)):
        problems.append({"i": i, "why": "principal.authority_ref must be present: a non-empty string, or null (§3.1)"})
    elif ar is None and rev >= 10 and r.get("trust_level") in ("L2", "L3", "L4"):
        problems.append({"i": i, "why": "principal.authority_ref is null at trust level L2 or above: non-conforming at its stated "
                                        "trust level (§3.1 MUST since -10: an agent cannot attest to its own authority)"})
    extra = sorted(str(k) for k in pr if k not in ("principal_type", "principal_id", "authority_ref"))
    if extra:
        warnings.append({"i": i, "why": f"principal carries members the draft does not define ({', '.join(extra[:5])[:200]}): hashed and chained, not checked"})


def _check_platform_attestation(i: int, r: Dict[str, Any], prev: Optional[Dict[str, Any]], problems: List[Dict[str, Any]],
                                warnings: List[Dict[str, Any]]) -> None:
    """§3.2 / §5.4 / §14.6 (-08): the shape of the object and its BINDING — bound_value MUST equal the chain head the
    attestation accompanies: the record_hash of the record before it. On a record that carries a batch the draft asks
    for the epoch merkle_root, which cannot be checked (below): that is a problem. An unbound attestation is rejected (MUST). The attestation RESULT itself (a signed JWT/CWT of a RATS
    Verifier) is recorded, NOT verified here: neither its signature nor its appraisal tier."""
    pa = r["platform_attestation"]
    if not (isinstance(pa, dict) and isinstance(pa.get("format"), str) and pa["format"] in ATTESTATION_FORMATS
            and isinstance(pa.get("result"), str) and _ATT_RESULT.match(pa["result"]) and _hex64(pa.get("bound_value"))
            and ("status" not in pa or (isinstance(pa["status"], str) and pa["status"] in ATTESTATION_STATUS))
            and ("attested_at" not in pa or _is_ts(pa["attested_at"]))):
        problems.append({"i": i, "why": f"platform_attestation needs format {ATTESTATION_FORMATS}, result (base64url, or a JWT in compact form), bound_value "
                                        f"(64 lowercase hex); status {ATTESTATION_STATUS} and attested_at (RFC 3339) if present (§3.2)"})
        return
    extra = sorted(str(k) for k in pa if k not in ("format", "result", "bound_value", "status", "attested_at"))
    if extra:
        warnings.append({"i": i, "why": f"platform_attestation carries members the draft does not define ({', '.join(extra[:5])[:200]}): hashed and chained, not checked"})
    if "batch" in r:
        # 19/12/2026: bound_value was compared with batch.merkle_root. A batch object is neither hashed nor signed (§6.1):
        # anyone can attach one naming any root, and a replayed attestation passed as "bound" next to a batch that named
        # its bound_value (check_batches said the records did not rebuild that root: a warning). The root of an epoch
        # that holds this record depends on bound_value itself (the author's SPEC-NOTES N1), so no record can carry it
        problems.append({"i": i, "why": "platform_attestation on a record that carries a batch: the binding to the epoch merkle_root is NOT "
                                        "verifiable — a batch object is neither hashed nor signed, so the root it names is nobody's word, and "
                                        "the root of an epoch that holds this record would depend on bound_value itself (§3.2, §5.4 MUST "
                                        "reject an unbound attestation, §14.6): refused, not guessed"})
        return
    if prev is not None:
        try:
            head, what = record_hash(prev, strict=False), "the record_hash of the record before it"
        except (ValueError, TypeError, RecursionError):
            head, what = None, "the record before it, which is not canonicalizable"
    else:
        # the draft's own gap (the author's SPEC-NOTES N1): §5.4 wants the attestation on the genesis, which has no
        # record before it, and no rule says what bound_value is then
        warnings.append({"i": i, "why": "platform_attestation on a genesis record without a batch: the draft defines no chain head "
                                        "for it to be bound to (§3.2/§5.4) — the attestation is NOT bound to this trail"})
        return
    if pa["bound_value"] != head:
        problems.append({"i": i, "why": f"platform_attestation.bound_value is not {what}: an unbound attestation proves only that "
                                        "some platform was genuine, not that this trail was produced on it (§5.4 MUST reject, §14.6)"})
    else:
        warnings.append({"i": i, "why": "platform_attestation bound to the chain head; its result is recorded, NOT verified here "
                                        "(the signature and the appraisal tier of the RATS Verifier are not checked)"})


def _is_ts(v: Any) -> bool:
    """An RFC 3339 timestamp that is also a date that exists (the expression alone lets 2026-13-45T99:99:99Z through)."""
    try:
        return isinstance(v, str) and bool(_RFC3339.match(v)) and _parse_ts(v) is not None
    except ValueError:
        return False


def _scope_of(d: Dict[str, Any]) -> Optional[str]:
    """None when action_detail `d` is a well-formed §8.5 completeness statement, else what is wrong with it. CLOSED: a
    scope member the draft does not define would change what the statement claims, so it is refused, not ignored."""
    sc = d.get("scope")
    if not isinstance(sc, dict) or not sc:
        return "scope must be an object with one or more of agent_ids, session_ids, from, to"
    for k in sc:
        if k not in ("agent_ids", "session_ids", "from", "to"):
            return f"scope member {str(k)[:40]!r} is not one the draft defines"
    for k in ("agent_ids", "session_ids"):
        if k in sc and not (isinstance(sc[k], list) and sc[k] and all(isinstance(x, str) and x for x in sc[k])):
            return f"scope.{k} must be a non-empty array of strings"
    for k in ("from", "to"):
        if k in sc:
            try:
                if not (isinstance(sc[k], str) and _RFC3339.match(sc[k])):
                    raise ValueError
                _parse_ts(sc[k])
            except ValueError:
                return f"scope.{k} is not an RFC 3339 timestamp"
    try:
        if not (isinstance(d.get("as_of"), str) and _RFC3339.match(d["as_of"])):
            raise ValueError
        _parse_ts(d["as_of"])
    except ValueError:
        return "as_of is not an RFC 3339 timestamp"
    rc = d.get("record_count")
    if isinstance(rc, bool) or not isinstance(rc, int) or rc < 0:
        return "record_count must be a non-negative integer"
    if not _hex64(d.get("set_digest")):
        return "set_digest is not a 64-character lowercase hex string"
    if d.get("set_digest_alg", "sha-256-merkle") != "sha-256-merkle":
        return "set_digest_alg is not sha-256-merkle, the only one the draft defines"
    return None


def completeness_set(statement: Dict[str, Any], records: List[Dict[str, Any]]) -> Tuple[int, str]:
    """(record_count, set_digest) of §8.5 over `records` for the scope and as_of of `statement`: the records inside the
    scope whose timestamp is at or before as_of, the statement itself excluded (its own leaf would contain the digest),
    ordered by (timestamp, prev_hash), Merkle root with the §6.4 leaf and node rules. DECLARED where the draft is
    silent: timestamps are compared as instants, a null prev_hash sorts first, records equal in both (two genesis
    records of the same instant) are ordered by their leaf hash so that the digest does not depend on the order the
    records are given in, and the root of an empty set is SHA-256 of the empty string (RFC 6962 §2.1). Raises ValueError on a statement that is not well formed."""
    d = statement.get("action_detail") if isinstance(statement, dict) and isinstance(statement.get("action_detail"), dict) else {}
    why = _scope_of(d)
    if why:
        raise ValueError(why)
    sc, as_of = d["scope"], _parse_ts(d["as_of"])
    lo = _parse_ts(sc["from"]) if "from" in sc else None
    hi = _parse_ts(sc["to"]) if "to" in sc else None
    inside = []
    for r in records:
        if not isinstance(r, dict) or r is statement or (r.get("record_id") == statement.get("record_id") and r.get("record_id") is not None):
            continue
        if "agent_ids" in sc and r.get("agent_id") not in sc["agent_ids"]:
            continue
        if "session_ids" in sc and r.get("session_id") not in sc["session_ids"]:
            continue
        t = _parse_ts(str(r.get("timestamp", "")))
        if t > as_of or (lo is not None and t < lo) or (hi is not None and t > hi):
            continue
        inside.append((t, r.get("prev_hash") if isinstance(r.get("prev_hash"), str) else "", r))
    inside = [(t, ph, leaf_hash(r, strict=False)) for t, ph, r in inside]
    inside.sort()          # (timestamp, prev_hash), then the leaf itself: two genesis records of one instant have no order in the draft
    leaves = [x[2] for x in inside]
    return len(leaves), (merkle_root(leaves).hex() if leaves else hashlib.sha256(b"").hexdigest())


def completeness_statement(chain: List[Dict[str, Any]], as_of: Optional[str] = None, scope: Optional[Dict[str, Any]] = None,
                           records: Optional[List[Dict[str, Any]]] = None, timestamp: Optional[str] = None) -> Dict[str, Any]:
    """§8.5 (-11): the next record of `chain` — unsigned; sign it before appending if the chain is signed — claiming that
    the log holds every record it produced for `scope` (default: this session) as of `as_of` (default: the last record's
    time). The count and the digest are computed over `records` (default: `chain`), by completeness_set. It is a CLAIM
    of whoever signs it (§14.7): this function computes what the records given to it say, it cannot know what was withheld."""
    if not chain or not all(isinstance(r, dict) and isinstance(r.get("timestamp"), str) and "record_id" in r for r in chain):
        raise ValueError("cannot state completeness: empty chain or entries that are not records")
    if any(not isinstance(r, dict) or not isinstance(r.get("session_id"), str) or not isinstance(r.get("agent_id"), str) for r in records or ()):
        raise ValueError("cannot state completeness: a record that is not an object, or whose session_id or agent_id cannot be read")
    last = chain[-1]
    ts = _rfc3339(timestamp) if timestamp else last["timestamp"]
    detail: Dict[str, Any] = {"event": "completeness_statement", "scope": scope if scope is not None else {"session_ids": [last["session_id"]]},
                              "as_of": _rfc3339(as_of) if as_of else last["timestamp"], "record_count": 0, "set_digest": "0" * 64}
    if _parse_ts(ts) < _parse_ts(last["timestamp"]) or _parse_ts(detail["as_of"]) > _parse_ts(ts):
        raise ValueError("a completeness statement is not backdated and does not claim an instant after its own timestamp (§3.3, §8.5)")
    rec = {"record_id": _uuid4_from(f"omega-completeness:{last['session_id']}:{record_hash(last, strict=False)}"),
           "timestamp": ts, "agent_id": last["agent_id"], "agent_version": last["agent_version"],
           "session_id": last["session_id"], "action_type": "lifecycle", "action_detail": detail,
           "outcome": "success", "trust_level": last["trust_level"], "record_phase": "post_execution",
           "parent_record_id": last["record_id"], "prev_hash": record_hash(last, strict=False)}
    _carry(last, rec)
    detail["record_count"], detail["set_digest"] = completeness_set(rec, records if records is not None else chain)
    return rec


def _is_tombstone(r: Any) -> bool:
    return (isinstance(r, dict) and r.get("action_type") == "lifecycle" and isinstance(r.get("action_detail"), dict)
            and r["action_detail"].get("event") == "record_deleted")


def _carry(last: Dict[str, Any], rec: Dict[str, Any]) -> None:
    """What a record synthesised after `last` inherits from it: the recorder, the principal (-07) and the next
    sequence_number (-05) when the session uses them."""
    for k in ("recording_component", "principal"):
        if k in last:
            rec[k] = last[k]
    sn = last.get("sequence_number")
    if isinstance(sn, int) and not isinstance(sn, bool):
        rec["sequence_number"] = sn + 1


def check_batches(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """§6.3 step 8 WITHOUT an anchor: {"state": "absent" | "pass" | "fail", "problems": [...]}. "pass" means every
    epoch named by a `batch` object is WHOLE in `records` (leaf_index 0 ... n-1, each once), all its records give one
    merkle_root, the RFC 6962 tree rebuilt from them in index order has that root, and every inclusion proof present
    leads from its record's leaf to that root at that index. Anything else is "fail" — an epoch only part of which is
    here included: without the leaf_count of an anchor (verify_epochs) a missing leaf and an inconsistent batch look
    the same. A pass proves no more than consistency: the root is the chain's own word until an anchor fixes it."""
    epochs: Dict[str, Dict[int, int]] = {}
    roots: Dict[str, str] = {}
    probs: List[Dict[str, Any]] = []
    n_batches = 0
    for i, r in enumerate(records):
        b = r.get("batch") if isinstance(r, dict) else None
        if b is None:
            continue
        n_batches += 1
        if not (isinstance(b, dict) and isinstance(b.get("epoch_id"), str) and _hex64(b.get("merkle_root"))
                and isinstance(b.get("leaf_index"), int) and not isinstance(b.get("leaf_index"), bool) and b["leaf_index"] >= 0):
            probs.append({"i": i, "why": "batch malformed (epoch_id, merkle_root, leaf_index)"})
            continue
        if roots.setdefault(b["epoch_id"], b["merkle_root"]) != b["merkle_root"]:
            probs.append({"i": i, "why": "two merkle_root values for one epoch_id"})
        if epochs.setdefault(b["epoch_id"], {}).setdefault(b["leaf_index"], i) != i:
            probs.append({"i": i, "why": f"leaf_index {b['leaf_index']} twice in one epoch"})
    for eid, by_index in epochs.items():
        n = len(by_index)
        first = min(by_index.values())
        if sorted(by_index) != list(range(n)):
            probs.append({"i": first, "why": f"epoch not whole in these records (leaf_index values are not 0 ... {n - 1}): not checkable without an anchor"})
            continue
        try:
            leaves = [leaf_hash(records[by_index[k]], strict=False) for k in range(n)]
        except (ValueError, TypeError, RecursionError) as ex:
            probs.append({"i": first, "why": f"a record of the epoch is not canonicalizable: {type(ex).__name__}"})
            continue
        if merkle_root(leaves).hex() != roots[eid]:
            probs.append({"i": first, "why": f"the {n} records of the epoch, in leaf_index order, do not rebuild its merkle_root: leaves are "
                                             "missing or the batch objects are inconsistent (an anchor with leaf_count tells which)"})
            continue
        for k in range(n):
            i = by_index[k]
            path = records[i]["batch"].get("inclusion_proof")
            if path is None:
                continue
            try:
                if not isinstance(path, list) or len(path) > 64 or not all(
                        isinstance(st, dict) and _hex64(st.get("hash")) and st.get("side") in ("left", "right") for st in path):
                    raise ValueError("inclusion_proof malformed")
                if root_from_path(leaves[k], path).hex() != roots[eid]:
                    raise ValueError("inclusion proof does not lead to merkle_root")
                if index_from_path(path, n) != k:
                    raise ValueError("inclusion proof proves another leaf_index")
            except ValueError as ex:
                probs.append({"i": i, "why": f"batch: {ex}"})
    return {"state": "absent" if not n_batches else ("fail" if probs else "pass"), "problems": probs}


def verify_chain(records: List[Dict[str, Any]], pubkey_pem: Optional[bytes] = None,
                 keys: Optional[Dict[str, Any]] = None, agent_kid: Optional[str] = None,
                 require_signatures: bool = False, consequential: Optional[Callable[[Dict[str, Any]], bool]] = None,
                 external_timestamp_ca_file: Optional[str] = None, allow_legacy_03: bool = False,
                 tombstone_kids: Optional[List[str]] = None, recorder_kid: Optional[str] = None,
                 revision: Optional[str] = None, strict: bool = True, require_complete: bool = False,
                 anchored_head: Optional[Dict[str, Any]] = None, heartbeat_tolerance: float = HEARTBEAT_TOLERANCE,
                 prior_tail_hash: Optional[str] = None) -> Dict[str, Any]:
    """Verify one AAT chain offline, fail-closed, by ONE revision of the draft (-04 ... -12), named in the verdict.

    WHICH REVISION (`revision`, `_resolve_revision`): the caller's; else the one the genesis declares
    (action_detail.draft_revision); else inferred — no record carries `principal` -> -06 (the draft's mixed-revision
    rule, §3.1: such a chain is judged as 0.16.0 judged it, and what it would owe to -07 ... -12 is NOT checked: said in
    a warning), otherwise -12. What each revision adds here: -05 `sequence_number` (all or none, 0 on the genesis, +1),
    heartbeat records and the genesis `heartbeat_interval_s` (a silence longer than `heartbeat_tolerance` x the cadence
    is evidence of missing records: completeness "gaps"), `prior_generation_tail` on a genesis only (compared with
    `prior_tail_hash` when given, else recorded, not verified); -06 `completeness`: "complete" only when the chain ends
    in a close record, else "inconclusive" (§6.3 step 10), "gaps" when step 9 found evidence of missing records —
    `require_complete=True` makes anything but "complete" a problem; `anchored_head` = {record_hash, record_count}
    (§6.3 step 9c): the record at that position must hash to it, a shorter chain is a problem (with strict=False:
    "gaps"); -07 `principal` mandatory and typed, and two rules the text has had since -04 and 0.16.0 did
    not enforce: `agent_version` a Semantic Version, `downgraded: true` at L2+ a problem (through -06: as 0.16.0); -08 `platform_attestation` typed and BOUND to the chain head (its result is not verified here) and
    recording_mode "hardware-attested"; -09 `Ed25519`; -10 at L2+ a self-recorded session and a null `authority_ref`
    are problems (MUST); -11 completeness statements (§8.5): typed, and recomputed when their scope is this session
    alone; -12 the JCS numeric profile (§6.1): an integer outside +/-(2^53-1) is a problem (the recomputation is
    indeterminate), other out-of-profile numbers are named in a warning; a close record that is neither signed nor
    anchored is reported as not integrity-protected (§8.3). At every revision a top-level member the draft does not
    define is named in a warning (hashed and chained, not checked).
    `strict=False` is the draft's minimum as its author's conformance corpus reads it: a hybrid record whose
    `signature_classical` fails is accepted on its ML-DSA-65 signature with a warning (§6.2 MAY), a `delegation` below
    L2 without `trust_assignment` is a warning (§5.3 names tool_call and decision), a chain shorter than the anchored
    head is "gaps". The default is the stricter reading this module has always applied.

    Checks (draft sections): mandatory fields and vocabularies
    (§3.1), UUID v4 identifiers, RFC 3339 UTC monotonic timestamps, sizes and the aat_ prefix (§3.3), §7 REQUIRED
    action_detail fields, record_phase rules (§4.2, §8.1, §8.3), recording independence (§5.1/5.2 — with
    `agent_kid`, the RFC 7638 thumbprint of the agent's key, an independently recorded record signed by that key
    is a problem), §5.3 fail-safe trust level (delegation; plus `consequential(record)` for tool_call/decision),
    genesis nulls, parent_record_id and prev_hash linking (§6.1/6.3), tombstones (§9.3), nonce uniqueness, the
    session close `session_hash` (§8.3), §13 closure, and every signature present: the key is resolved from
    `keys` = {signer_kid: key} (key = P-256 public PEM bytes, or the raw 1952-byte ML-DSA-65 public key as bytes or
    strict base64) — `pubkey_pem` is also matched by its thumbprint; a signed record WITHOUT `signer_kid` violates §3.3 (MUST) and is a
    problem unless `allow_legacy_03=True`, which then resolves it with `pubkey_pem` (the -03 rule). A signature that cannot be verified on this host (no `cryptography`, or no ML-DSA in it)
    is a problem, never a pass. `require_signatures=True` makes an unsigned record a problem. `external_timestamp`
    tokens are verified with openssl when `external_timestamp_ca_file` is given (else recorded, NOT verified); openssl
    present but not runnable here raises timestamp.CheckNotRun, never a problem with the token (0.11.4).
    With `agent_kid`, a self-recorded record signed by another key is a problem (§6.3 step 3a; a key rotation mid-session
    therefore needs a new session). Independence (§5.2) is decided for the whole session (genesis `recording_mode`, or any
    record naming a recording component other than the agent) and then required of every record. DECLARED DEVIATION: a
    tombstone must carry a valid signature of the deleting authority over the tombstone content (`tombstone(..., key=)`);
    the draft's retained original signature cannot verify and is reported as such; a tombstoned genesis is refused
    (§8.1 wins over §9.3's "any record"). WHO may sign: in a self-recorded session every record must be signed by the agent (`agent_kid`, §6.3 step 3a); in an
    independent session by the recorder — `recorder_kid` if given, else the first signing key seen, which becomes the
    session's recorder and any later different key on a non-tombstone record is a problem (a second signing key in one
    independent session). WHO may delete: a tombstone's signer must be the agent (self-recorded) / the recorder
    (independent) or one of `tombstone_kids` (deleting authorities the relying party names); any other key in `keys` is a
    problem, and without an applicable authority a signed tombstone is accepted with a warning naming its signer. The kid a
    signature is judged by is the thumbprint of the key that VERIFIED it (so the -03 fallback key is judged like any other). With `keys` (even empty) or `pubkey_pem`, every record must be signed;
    with `agent_kid` or `recorder_kid` too, and with `tombstone_kids` every tombstone (20/11/2026: an unsigned chain was ok with a pin never compared).
    Returns {ok, records, problems, warnings, signatures_verified, hybrid_verified, tombstones, keys_rejected, draft,
    revision, revision_basis, completeness, close_summary_protected, principal_not_recorded, unknown_fields, merkle,
    completeness_statements, scope}."""
    problems: List[Dict[str, Any]] = []
    warnings: List[Dict[str, Any]] = []
    if not isinstance(records, list):
        return {"ok": False, "records": 0, "problems": [{"i": -1, "why": "records is not a list"}], "warnings": [],
                "signatures_verified": 0, "hybrid_verified": 0, "tombstones": 0, "keys_rejected": [], "draft": AAT_DRAFT,
                "revision": None, "revision_basis": "", "completeness": "inconclusive", "close_summary_protected": None,
                "principal_not_recorded": 0, "unknown_fields": [], "merkle": "absent", "completeness_statements": [], "scope": ""}
    keyset = _KeySet(keys, pubkey_pem)
    keyset.allow_legacy = allow_legacy_03
    keyset.hybrid_required = bool(strict)
    rev, rev_basis = _resolve_revision(records, revision, problems, warnings)
    if isinstance(heartbeat_tolerance, bool) or not isinstance(heartbeat_tolerance, (int, float)) or not 1 <= heartbeat_tolerance < float("inf"):
        problems.append({"i": -1, "why": "heartbeat_tolerance must be a finite number >= 1"})
        heartbeat_tolerance = HEARTBEAT_TOLERANCE
    if prior_tail_hash is not None and not _hex64(prior_tail_hash):
        problems.append({"i": -1, "why": "prior_tail_hash must be a 64-character lowercase hex string"})
        prior_tail_hash = None
    gaps: List[str] = []                       # §6.3 step 9: evidence of missing records
    unknown_fields: set = set()
    no_principal = 0
    statements: List[Dict[str, Any]] = []
    attested = False
    l2_self_reported = False
    last_sig_ok = False
    seq_used = rev >= FIELD_SINCE["sequence_number"] and any(isinstance(r, dict) and "sequence_number" in r for r in records)
    if tombstone_kids is not None and not (isinstance(tombstone_kids, (list, tuple, set)) and all(isinstance(k, str) for k in tombstone_kids)):
        problems.append({"i": -1, "why": "tombstone_kids must be a list of kid strings"})
        tombstone_kids = None
    fallback_kid = None
    if keyset.fallback is not None:
        try:
            fallback_kid = p256_thumbprint(keyset.fallback)
        except Exception:  # noqa: BLE001
            fallback_kid = None
    session_recorder_kid = recorder_kid
    session_agent_kid = agent_kid
    prev: Optional[Dict[str, Any]] = None
    signed_ok = hybrid_ok = tombstones = 0
    seen_ids: set = set()
    seen_nonces: set = set()
    call_ids: set = set()
    if not records:
        problems.append({"i": -1, "why": "empty chain: nothing to verify (not a valid audit trail)"})
    session0 = None
    agent0 = None
    last_ts = None
    recording_mode = None
    # §5.2 independence is a property of the SESSION, decided fail-closed before the loop: the genesis says so, or any
    # record names a recording component other than the agent (a forger cannot opt a record out by omitting the field)
    g0 = records[0] if records and isinstance(records[0], dict) else {}
    gd0 = g0.get("action_detail") if isinstance(g0.get("action_detail"), dict) else {}
    recorders = {r["recording_component"] for r in records if isinstance(r, dict) and isinstance(r.get("recording_component"), str)
                 and r["recording_component"] != r.get("agent_id")}
    if isinstance(gd0.get("recording_component_id"), str) and gd0.get("recording_mode") == "independent":
        recorders.add(gd0["recording_component_id"])
    session_independent = gd0.get("recording_mode") == "independent" or bool(recorders) \
        or (rev >= FIELD_SINCE["platform_attestation"] and gd0.get("recording_mode") == "hardware-attested")   # §5.4: MUST satisfy §5.2
    hb = gd0.get("heartbeat_interval_s") if rev >= EVENT_SINCE["heartbeat"] else None
    if rev >= EVENT_SINCE["heartbeat"] and "heartbeat_interval_s" in gd0 and (type(hb) is not int or hb <= 0):
        problems.append({"i": 0, "why": "genesis heartbeat_interval_s must be a positive integer number of seconds (§8.4)"})
        hb = None
    # The session's recorder (§5.2: one independent recorder): the genesis' recording_component_id when it is among the
    # recorders, else the first in code point order. Chosen ONCE: it was a min() over all recorders for every record,
    # quadratic in a chain whose records each name their own (measured 20/11/2026: 4000 records 4.13 s, 0.29 s with one)
    session_recorder = min(recorders, key=lambda x: (x != gd0.get("recording_component_id"), x)) if recorders else None
    keys_given = keys is not None or pubkey_pem is not None
    prev_hashes_raw: List[bytes] = []
    for i, r in enumerate(records):
        last_sig_ok = False
        if not isinstance(r, dict):
            problems.append({"i": i, "why": "record is not an object"}); continue      # prev is NOT reset (no genesis mid-chain)
        rid = r.get("record_id") if isinstance(r.get("record_id"), str) else repr(type(r.get("record_id")))
        if rid in seen_ids:
            problems.append({"i": i, "why": "duplicate record_id"})
        seen_ids.add(rid)
        for f in MANDATORY:
            if f not in r:
                problems.append({"i": i, "why": f"missing mandatory field {f}" +
                                 (" (mandatory since -01: a -00 chain must be re-exported)" if f == "record_phase" else "")})
        if "principal" not in r:
            no_principal += 1
        _check_principal(i, r, rev, problems, warnings)
        unknown_fields.update(str(k)[:60] for k in r if k not in TOP_LEVEL_FIELDS or FIELD_SINCE.get(k, 0) > rev)
        if r.get("action_type") not in ACTION_TYPES:
            problems.append({"i": i, "why": f"action_type not in vocabulary: {r.get('action_type')!r}"})
        if r.get("outcome") not in OUTCOMES:
            problems.append({"i": i, "why": f"outcome not in vocabulary: {r.get('outcome')!r}"})
        if r.get("trust_level") not in TRUST_LEVELS:
            problems.append({"i": i, "why": f"trust_level not in L0..L4: {r.get('trust_level')!r}"})
        if "record_phase" in r and r.get("record_phase") not in RECORD_PHASES:
            problems.append({"i": i, "why": f"record_phase not in vocabulary: {r.get('record_phase')!r} (§3.1)"})
        if not isinstance(r.get("action_detail"), dict):
            problems.append({"i": i, "why": "action_detail is not an object"})
        if not isinstance(r.get("agent_version"), str) or not r.get("agent_version"):
            problems.append({"i": i, "why": "agent_version is not a non-empty string"})
        elif rev >= 7 and not _SEMVER.match(r["agent_version"]):
            problems.append({"i": i, "why": "agent_version is not a Semantic Version (§3.1; semver.org 2.0.0)"})
        for f in ("record_id", "session_id"):
            try:
                u = uuid.UUID(str(r.get(f)))
                if u.version != 4:
                    problems.append({"i": i, "why": f"{f} is not a UUID v4 (draft requires v4)"})
                elif str(u) != str(r.get(f)):
                    problems.append({"i": i, "why": f"{f} is not in canonical 8-4-4-4-12 lowercase form"})
            except ValueError:
                problems.append({"i": i, "why": f"{f} is not a UUID"})
        ts = str(r.get("timestamp", ""))
        if not _RFC3339.match(ts):
            problems.append({"i": i, "why": "timestamp is not RFC 3339 (extended format with offset)"})
        else:
            if not (ts.endswith(("Z", "z")) or ts.endswith("+00:00")):
                warnings.append({"i": i, "why": "timestamp not in UTC (§3.1 SHOULD use UTC)"})
            try:
                d = _parse_ts(ts)
            except ValueError:
                d = None
                problems.append({"i": i, "why": "timestamp is not a valid calendar date/time"})
            if d is not None:
                if last_ts is not None and d < last_ts:
                    problems.append({"i": i, "why": "timestamp earlier than the previous record (not monotonic)"})
                elif last_ts is not None and hb is not None and (d - last_ts).total_seconds() > heartbeat_tolerance * hb:
                    gaps.append(f"heartbeat silence before record {i}")
                    warnings.append({"i": i, "why": f"{(d - last_ts).total_seconds():g} s without a record, more than {heartbeat_tolerance:g} x the declared "
                                                    f"heartbeat_interval_s ({hb}): evidence of recorder silence or of missing records (§8.4, §6.3 step 9b)"})
                last_ts = d
        if session0 is None:
            session0 = r.get("session_id")
        elif r.get("session_id") != session0:
            problems.append({"i": i, "why": "session_id differs: one chain must be one session (§8)"})
        if agent0 is None:
            agent0 = r.get("agent_id")
        elif r.get("agent_id") != agent0:
            problems.append({"i": i, "why": "agent_id differs from the genesis record: one chain is one session of one agent (§3.1/§8)"})
        if not _URI.match(str(r.get("agent_id", ""))):
            problems.append({"i": i, "why": "agent_id is not a URI (scheme:...)"})
        canonical_ok = True
        try:
            size = len(jcs(r, strict=False))
            if size > RECORD_MAX_BYTES:
                problems.append({"i": i, "why": f"record is {size} bytes > 256 KB (§3.3 MUST reject)"})
            elif size > RECORD_SHOULD_BYTES:
                warnings.append({"i": i, "why": f"record is {size} bytes > 64 KB (§3.3 SHOULD NOT)"})
        except (ValueError, TypeError, RecursionError) as ex:
            canonical_ok = False
            problems.append({"i": i, "why": f"record not canonicalizable: {type(ex).__name__}"})
        if canonical_ok:
            w = _beyond_safe_int_warning(i, r)
            if w and rev >= 12:
                # §6.1 (-12): "MUST NOT silently coerce it: it either rejects the record or reports the recomputation as indeterminate"
                problems.append({"i": i, "why": w["why"].split(": hashed and checked")[0] + ": outside the JCS numeric profile (§6.1, -12) — "
                                 "the recomputation is indeterminate (the value read here may not be the one that was hashed or signed), the record is refused"})
            elif w:
                warnings.append(w)
            off = _numbers_where(_no_batch(r), _off_profile_float) if rev >= 12 else []
            if off:
                more = f" (+{len(off) - 5} more)" if len(off) > 5 else ""
                warnings.append({"i": i, "why": f"number(s) outside the JCS numeric profile of §6.1 (-12: integers within +/-(2^53-1)) at {', '.join(off[:5])[:300]}{more}: "
                                                "hashed with the one serialisation RFC 8785 gives them; an implementation without a conformant serializer may disagree"})
        _check_detail(i, r, problems, warnings, rev)
        _check_optional(i, r, problems, warnings, rev)
        if seq_used:
            sn = r.get("sequence_number")
            if "sequence_number" not in r:
                problems.append({"i": i, "why": "sequence_number missing while other records of the session carry it (§3.3: all or none)"})
            elif type(sn) is not int or sn != i:
                problems.append({"i": i, "why": f"sequence_number is not {i}, the position of the record: MUST be 0 on the genesis and increase "
                                                "by exactly 1 (§3.3) — a gap, a reorder or a missing record"})
        if "prior_generation_tail" in r and rev >= FIELD_SINCE["prior_generation_tail"]:
            pt = r["prior_generation_tail"]
            if i != 0:
                problems.append({"i": i, "why": "prior_generation_tail on a record that is not the genesis (§3.3 MUST NOT)"})
            if not (isinstance(pt, dict) and isinstance(pt.get("prev_generation_id"), str) and (_URI.match(pt["prev_generation_id"]) or _uuid4_ok(pt["prev_generation_id"]))
                    and _hex64(pt.get("tail_record_hash"))
                    and ("tail_signer_kid" not in pt or (isinstance(pt["tail_signer_kid"], str) and _B64U.match(pt["tail_signer_kid"]) and len(pt["tail_signer_kid"]) == 43))
                    and ("tail_signature" not in pt or (isinstance(pt["tail_signature"], str) and pt["tail_signature"]))):
                problems.append({"i": i, "why": "prior_generation_tail needs prev_generation_id (URI or UUID) and tail_record_hash (64 lowercase hex); "
                                                "tail_signer_kid (thumbprint) and tail_signature (string) if present (§3.2)"})
            elif prior_tail_hash is not None and pt["tail_record_hash"] != prior_tail_hash:
                problems.append({"i": i, "why": "prior_generation_tail.tail_record_hash is not the hash of the prior generation's last record (prior_tail_hash): "
                                                "this chain does not continue that generation (§14.4)"})
            elif i == 0:
                warnings.append({"i": i, "why": "prior_generation_tail " + ("matches prior_tail_hash" if prior_tail_hash is not None else
                                                "recorded, NOT verified (pass prior_tail_hash, the record_hash of the prior generation's last record)")
                                 + ("; tail_signature recorded, NOT verified (the draft names neither its algorithm nor its encoding)" if "tail_signature" in pt else "")})
            extra_pt = sorted(str(k) for k in pt if k not in ("prev_generation_id", "tail_record_hash", "tail_signer_kid", "tail_signature")) if isinstance(pt, dict) else []
            if extra_pt:
                warnings.append({"i": i, "why": f"prior_generation_tail carries members the draft does not define ({', '.join(extra_pt[:5])[:200]}): hashed and chained, not checked"})
        if "platform_attestation" in r and rev >= FIELD_SINCE["platform_attestation"]:
            attested = True
            _check_platform_attestation(i, r, prev, problems, warnings)
        d = r.get("action_detail") if isinstance(r.get("action_detail"), dict) else {}
        is_tomb = r.get("action_type") == "lifecycle" and d.get("event") == "record_deleted"
        if r.get("action_type") == "tool_response" and isinstance(d.get("parent_call_id"), str) and d["parent_call_id"] not in call_ids:
            problems.append({"i": i, "why": "tool_response.parent_call_id does not name an earlier tool_call of this session (§7.2)"})
        if r.get("action_type") == "tool_call" or (is_tomb and d.get("original_action_type") == "tool_call"):
            call_ids.add(rid)
        # §4.2 / §8 phase rules
        if (r.get("action_type"), r.get("outcome")) in PRE_EXECUTION_REQUIRED and r.get("record_phase") != "pre_execution":
            problems.append({"i": i, "why": f"{r.get('action_type')}/{r.get('outcome')} MUST be record_phase pre_execution (§4.2)"})
        if r.get("action_type") == "lifecycle" and d.get("event") == "session_start" and r.get("record_phase") != "concurrent":
            problems.append({"i": i, "why": "genesis record_phase MUST be concurrent (§8.1)"})
        if r.get("action_type") == "lifecycle" and d.get("event") == "session_end" and r.get("record_phase") != "post_execution":
            problems.append({"i": i, "why": "close record_phase MUST be post_execution (§8.3)"})
        # §5.3 fail-safe trust level
        low = r.get("trust_level") in ("L0", "L1")
        ta = r.get("trust_assignment") if isinstance(r.get("trust_assignment"), dict) else None
        downgraded = bool(ta and ta.get("downgraded") is True)
        if low and not downgraded and consequential is not None and r.get("action_type") in ("tool_call", "decision") and _safe_pred(consequential, r):
            problems.append({"i": i, "why": "consequential action below L2 without trust_assignment.downgraded=true (§5.3)"})
        elif low and not downgraded and r.get("action_type") == "delegation":
            # §5.3 lists "any tool_call or decision whose action_detail indicates ... transfer of authority (delegation)": a
            # `delegation` RECORD is a transfer of authority by definition (this module's reading); the author's corpus accepts it
            (problems if strict else warnings).append({"i": i, "why": "consequential action below L2 without trust_assignment.downgraded=true (§5.3)"})
        # §5 recording independence
        if i == 0:
            recording_mode = d.get("recording_mode")
            if recording_mode not in (None, "self", "independent") and not (recording_mode == "hardware-attested" and rev >= FIELD_SINCE["platform_attestation"]):
                problems.append({"i": i, "why": "genesis recording_mode must be self or independent (§5)" + ("" if rev < 8 else " or hardware-attested (§5.4)")})
            if recording_mode == "independent" and not _URI.match(str(d.get("recording_component_id", ""))):
                problems.append({"i": i, "why": "independent recording: genesis needs recording_component_id (URI) (§5.2)"})
        if session_independent and "recording_component" not in r:
            problems.append({"i": i, "why": "independent recording: every record MUST carry recording_component (§5.2)"})
        if session_independent and "recording_component" in r and r["recording_component"] == r.get("agent_id"):
            problems.append({"i": i, "why": "independent recording declared but recording_component equals agent_id (§5.1/§5.2)"})
        if session_independent and len(recorders) > 1 and isinstance(r.get("recording_component"), str) \
                and r["recording_component"] != session_recorder:
            problems.append({"i": i, "why": f"a second recording component in one session ({r['recording_component']!r}; the session's is "
                                            f"{session_recorder!r}) (§5.2: one independent recorder)"})
        if session_independent:
            if "signature" not in r:
                problems.append({"i": i, "why": "independent recording: the recorder MUST sign every record with its own key (§5.2)"})
            elif "signer_kid" not in r:
                problems.append({"i": i, "why": "independent recording: signed record without signer_kid — the -03 fallback (the agent's key) does not apply to an independent recorder (§5.2)"})
            elif agent_kid is not None and agent_kid in (r.get("signer_kid"), r.get("signer_kid_classical")):
                problems.append({"i": i, "why": "independently recorded record signed with the AGENT's key (§5.2)"})     # either half: the agent must not appear at all
            elif agent_kid is None and i == 0:
                warnings.append({"i": i, "why": "independent recording: pass agent_kid to check that the recorder's key differs from the agent's (§5.2)"})
            if recording_mode is None and i == 0:
                warnings.append({"i": i, "why": "records name a recording component other than the agent but the genesis declares no recording_mode (§8.1 SHOULD)"})
        if recording_mode == "self" and session_independent:
            problems.append({"i": i, "why": "self-recording declared but records name another recording component (§5.1)"})
        # effective signer kids: what the signature will be judged by — the record's kids, or the -03 fallback key's thumbprint
        eff = [k for k in (r.get("signer_kid"), r.get("signer_kid_classical")) if isinstance(k, str)]
        if "signature" in r and not eff and allow_legacy_03 and fallback_kid is not None:
            eff = [fallback_kid]
        # the PRIMARY signer (signer_kid) is what a pin is compared with; a hybrid record's classical half is judged as the
        # companion of that principal (pinned by `*_classical` companions the caller may pass), never as an alternative
        primary = eff[0] if eff else None
        if not session_independent and "signature" in r and not is_tomb and primary is not None:
            if session_agent_kid is None:
                session_agent_kid = primary                         # the first signing key of a self-recorded session is its agent
                warnings.append({"i": i, "why": f"agent key not pinned: taking {primary!r} as the session's agent (pass agent_kid)"})
            elif session_agent_kid != primary:
                problems.append({"i": i, "why": "self-recorded record not signed by the agent's key (§6.3 step 3a)"})
        if session_independent and "signature" in r and not is_tomb and primary is not None:
            if session_recorder_kid is None:
                session_recorder_kid = primary                      # the first signing key of the session is its recorder
                if recorder_kid is None:
                    warnings.append({"i": i, "why": f"recorder key not pinned: taking {primary!r} as the session's recorder (pass recorder_kid)"})
            elif session_recorder_kid != primary:
                problems.append({"i": i, "why": f"record signed by {primary!r}, not the session's recorder {session_recorder_kid!r} (§5.2: a second signing key in one independent session)"})
        if is_tomb and "signature" in r and eff:
            allowed = set(tombstone_kids or [])
            if not session_independent and session_agent_kid is not None:
                allowed.add(session_agent_kid)
            if session_independent and session_recorder_kid is not None:
                allowed.add(session_recorder_kid)
            if allowed and primary not in allowed:
                problems.append({"i": i, "why": f"tombstone signed by {primary!r}, not a deleting authority (agent_kid / recorder / tombstone_kids)"})
            elif rev >= 6 and not session_independent and primary == session_agent_kid:
                warnings.append({"i": i, "why": "tombstone signed by the agent's own key (§9.3 SHOULD NOT since -06: a compromised agent key could erase its own signed history)"})
            elif not allowed:
                warnings.append({"i": i, "why": f"tombstone signed by {primary!r}: deleting authority not pinned (pass agent_kid / recorder_kid / tombstone_kids)"})
        if rev >= 10:
            if r.get("trust_level") in ("L2", "L3", "L4") and not session_independent and not l2_self_reported:
                l2_self_reported = True
                problems.append({"i": i, "why": "record at trust level L2 or above in a session recorded by the agent itself (§5.2 MUST since -10: independent recording)"})
        elif not low and i == 0 and not session_independent:
            warnings.append({"i": i, "why": "L2+ session recorded by the agent itself (§5.2 SHOULD: independent recording)"})
        if low is False and ta is not None and ta.get("downgraded") is True:
            # §3.2: downgraded is true "if this action was assigned a trust level below its fail-safe default", and §5.3 puts that default at L2
            (problems if rev >= 7 else warnings).append({"i": i, "why": "trust_assignment.downgraded true on an L2+ record (§3.2: true only below the fail-safe default)"})
        # nonce uniqueness (§14.5)
        n = r.get("nonce")
        if isinstance(n, str):
            if n in seen_nonces:
                problems.append({"i": i, "why": "duplicate nonce within the session (§14.5)"})
            seen_nonces.add(n)
        # chain linking
        if i == 0:
            if r.get("parent_record_id") is not None or r.get("prev_hash") is not None:
                problems.append({"i": i, "why": "genesis record must have null parent_record_id and prev_hash"})
            if r.get("action_type") != "lifecycle" or d.get("event") != "session_start":
                problems.append({"i": i, "why": "genesis must be action_type=lifecycle with action_detail.event=session_start (§8.1)"})
        else:
            if prev is None:
                problems.append({"i": i, "why": "previous record unusable"})
            else:
                if r.get("parent_record_id") != prev.get("record_id"):
                    problems.append({"i": i, "why": "parent_record_id does not link to the previous record"})
                if not _hex64(r.get("prev_hash")):
                    problems.append({"i": i, "why": "prev_hash is not a 64-character lowercase hex string"})
                else:
                    try:
                        exp = record_hash(prev, strict=False)      # foreign chains: ES6 numbers, never refused
                    except (ValueError, TypeError, RecursionError) as ex:
                        exp = None
                        problems.append({"i": i, "why": f"previous record not canonicalizable: {type(ex).__name__}"})
                    pd = prev.get("action_detail") if isinstance(prev.get("action_detail"), dict) else {}
                    prev_tomb = prev.get("action_type") == "lifecycle" and pd.get("event") == "record_deleted"
                    if exp is not None and r.get("prev_hash") != exp:
                        if prev_tomb and r.get("prev_hash") == prev.get("tombstone_hash"):
                            pass                                     # §9.3: the chain break is accepted through tombstone_hash
                        else:
                            problems.append({"i": i, "why": "prev_hash mismatch (previous record altered or reordered)"})
                    prev_hashes_raw.append(bytes.fromhex(r["prev_hash"]))
            if r.get("action_type") == "lifecycle" and d.get("event") == "session_start":
                problems.append({"i": i, "why": "session_start after the genesis record (§8.1: one genesis per session)"})
        if is_tomb:
            tombstones += 1
            if not _hex64(r.get("tombstone_hash")):
                problems.append({"i": i, "why": "tombstone without tombstone_hash (§9.3 MUST)"})
            if not _RFC3339.match(str(d.get("deleted_at", ""))) or not isinstance(d.get("deletion_reason"), str):
                problems.append({"i": i, "why": "tombstone needs deletion_reason and deleted_at (RFC 3339) (§9.3)"})
            if d.get("original_action_type") not in ACTION_TYPES:
                problems.append({"i": i, "why": "tombstone original_action_type not in vocabulary (§9.3)"})
            try:
                if _RFC3339.match(str(d.get("deleted_at", ""))) and _RFC3339.match(ts) and _parse_ts(d["deleted_at"]) < _parse_ts(ts):
                    problems.append({"i": i, "why": "tombstone deleted_at earlier than the record's own timestamp"})
            except ValueError:
                pass
            if r.get("outcome") != "success":
                problems.append({"i": i, "why": "tombstone outcome MUST be success (§9.3)"})
            if d.get("original_action_type") == "lifecycle":
                problems.append({"i": i, "why": "tombstone of a lifecycle record: lifecycle records carry no erasable content and a deleted genesis or close "
                                                "would reopen the chain — refused anywhere in the chain (§8.1/§8.3; any original_event claim is written by the deleter)"})
            if i == len(records) - 1:
                problems.append({"i": i, "why": "tombstone as the last record: its tombstone_hash is bound to nothing and anything could follow — re-close the session"})
        elif "tombstone_hash" in r:
            problems.append({"i": i, "why": "tombstone_hash on a record that is not a tombstone"})
        if r.get("action_type") == "lifecycle" and d.get("event") == "heartbeat" and hb is None and rev >= EVENT_SINCE["heartbeat"]:
            warnings.append({"i": i, "why": "heartbeat record in a session whose genesis declares no heartbeat_interval_s (§8.4 SHOULD): silence cannot be measured"})
        if r.get("action_type") == "lifecycle" and d.get("event") == "completeness_statement" and rev >= EVENT_SINCE["completeness_statement"]:
            why_cs = _scope_of(d)
            st: Dict[str, Any] = {"i": i, "checked": False, "ok": None}
            if why_cs:
                problems.append({"i": i, "why": f"completeness statement: {why_cs} (§8.5)"})
            else:
                try:
                    if _parse_ts(d["as_of"]) > _parse_ts(ts):
                        problems.append({"i": i, "why": "completeness statement claims an instant (as_of) after its own timestamp (§8.5)"})
                    sc = d["scope"]
                    if sc.get("session_ids") == [r.get("session_id")] and canonical_ok:
                        # the records chained BEFORE the statement: one chained after it was produced after it, and a
                        # record of the same millisecond as as_of could otherwise not be placed (declared reading)
                        cnt, dig = completeness_set(r, records[:i])
                        st.update(checked=True, ok=(cnt == d["record_count"] and dig == d["set_digest"]), record_count=cnt)
                        # §9.3 after §8.5 (19/12/2026): a record of the set deleted AFTER the statement is a tombstone now, its
                        # leaf (§6.4, over the whole record) is another one, and the draft has no rule to recompute the digest
                        # (tombstone_hash is a record hash, not a leaf). The count is still the one claimed: not checkable,
                        # said — a lawful deletion does not make the chain invalid, and the statement does not verify
                        gone = cnt - completeness_set(r, [x for x in records[:i] if not _is_tombstone(x)])[0] if not st["ok"] else 0
                        if gone and cnt == d["record_count"]:
                            st.update(checked=False, ok=None, tombstones=gone)
                            warnings.append({"i": i, "why": f"completeness statement NOT checkable: {gone} of the {cnt} record(s) it counts are tombstones (§9.3), and "
                                                            "the set digest of §8.5 cannot be recomputed over a record deleted after the statement (the draft "
                                                            "gives no rule) — the count matches; the statement does NOT verify here, so the absence of a "
                                                            "record is evidence of nothing (§8.5)"})
                        elif not st["ok"]:
                            problems.append({"i": i, "why": f"completeness statement does not hold for the records presented: {cnt} in scope at as_of, it claims "
                                                            f"{d['record_count']}" + ("" if cnt != d["record_count"] else ", and the set digest differs")
                                                            + " (§8.5: records are missing, were added, or the claim is false — §14.7)"})
                    else:
                        warnings.append({"i": i, "why": "completeness statement whose scope is not this session alone: NOT checked here "
                                                        "(completeness_set recomputes it from the custodian's records for the scope)"})
                except (ValueError, TypeError, RecursionError) as ex:
                    problems.append({"i": i, "why": f"completeness statement not checkable: {type(ex).__name__}"})
            statements.append(st)
        # §8.3 close
        if r.get("action_type") == "lifecycle" and d.get("event") == "session_end":
            if i != len(records) - 1:
                problems.append({"i": i, "why": "session_end is not the last record (§8.3)"})
            if i > 0 and prev is not None:
                if not _hex64(d.get("session_hash")):
                    problems.append({"i": i, "why": "close record without session_hash (§8.3 MUST)"})
                elif len(prev_hashes_raw) == i:
                    exp_sh = hashlib.sha256(b"".join(prev_hashes_raw)).hexdigest()
                    if d["session_hash"] != exp_sh:
                        problems.append({"i": i, "why": f"session_hash mismatch (expected {_SESSION_HASH_NOTE})"})
                if "record_count" in d and d["record_count"] != len(records):
                    warnings.append({"i": i, "why": f"record_count {d['record_count']} != {len(records)} records in the chain (§8.3 SHOULD)"})
        # signatures — a tombstone is verified like any record (its signature must be the deleting authority's, over
        # the tombstone content); an UNSIGNED tombstone is accepted only when nothing asked for signatures, with a warning
        if "signature" in r:
            if not canonical_ok:
                problems.append({"i": i, "why": "signature not verifiable: record not canonicalizable"})
            else:
                ok, why, hyb = _verify_record_signatures(r, keyset, rev)
                last_sig_ok = ok
                if ok:
                    signed_ok += 1
                    hybrid_ok += 1 if hyb else 0
                    if why.startswith("hybrid: signature_classical NOT valid"):
                        warnings.append({"i": i, "why": why + " — accepted on the ML-DSA-65 signature alone (§6.2 MAY; strict=False), NOT hybrid-verified"})
                    if "high-S" in why:
                        warnings.append({"i": i, "why": "ES256 signature in high-S form: malleable (r, n−s) — an outsider can change this record's hash, not its content"})
                elif is_tomb:
                    problems.append({"i": i, "why": f"tombstone signature does not verify over the tombstone content ({why}): either the draft's "
                                                    "retained original signature (unverifiable — this module requires the deleting authority's) or a forgery"})
                else:
                    problems.append({"i": i, "why": f"signature invalid: {why}"})
        elif agent_kid is not None or recorder_kid is not None or (is_tomb and tombstone_kids is not None):
            # 20/11/2026: a signer pinned by the caller and an unsigned record — the pin was never compared and the chain was ok
            problems.append({"i": i, "why": "unsigned " + ("tombstone" if is_tomb else "record") + " while a signer was pinned ("
                             + ", ".join(n for n, v in (("agent_kid", agent_kid), ("recorder_kid", recorder_kid),
                                                        ("tombstone_kids", tombstone_kids if is_tomb else None)) if v is not None)
                             + "): the pin cannot be checked on it"})
        elif require_signatures or keys_given:
            problems.append({"i": i, "why": ("tombstone without a signature of the deleting authority while the chain is verified with keys (§9.3 + review 2026-09-19)"
                                             if is_tomb else "unsigned record while signatures are required / a verification key was given "
                                                             "(a signed prefix with an unsigned continuation is a rewrite)")})
        elif is_tomb:
            warnings.append({"i": i, "why": "unsigned tombstone accepted on tombstone_hash alone (§9.3): in an unsigned chain any record can be replaced this way"})
        et = r.get("external_timestamp")
        if isinstance(et, dict) and isinstance(et.get("token"), str) and not external_timestamp_ca_file:
            warnings.append({"i": i, "why": "external_timestamp recorded, NOT verified (no external_timestamp_ca_file): its time is unproven"})
        if isinstance(et, dict) and isinstance(et.get("token"), str) and external_timestamp_ca_file and canonical_ok:
            from .. import timestamp as _ts
            # ONE pre-image: the record's own digest. A token over an epoch root cannot sit inside a record of that epoch
            # (adding it changes the record's leaf hash, so no inclusion proof can bind the two — measured, review round 4):
            # epoch-root tokens live in the epoch anchor and are checked by verify_epochs.
            imprint = hashlib.sha256(jcs({k: v for k, v in r.items() if k not in SIGNATURE_VALUE_FIELDS + ("batch", "external_timestamp")},
                                         strict=False)).hexdigest()
            verdicts = [_ts.verify(et["token"], imprint, ca_file=external_timestamp_ca_file)]
            if not any(v.get("verified") is True for v in verdicts):
                problems.append({"i": i, "why": "external_timestamp token not verified over this record's digest: " + str(verdicts[0].get("note"))})
        prev = r
    ld = records[-1].get("action_detail") if records and isinstance(records[-1], dict) and isinstance(records[-1].get("action_detail"), dict) else {}
    if records and isinstance(records[-1], dict) and not (records[-1].get("action_type") == "lifecycle" and ld.get("event") == "session_end"):
        warnings.append({"i": len(records) - 1, "why": "no session close: the session is orphaned or the chain was truncated to a valid prefix (§8.3) — undetectable without the close or an external anchor"})
    if keyset.bad:
        problems.append({"i": -1, "why": f"keys rejected (not a P-256 PEM / 32-byte Ed25519 key / 1952-byte ML-DSA-65 key, or kid != thumbprint of the key): {keyset.bad}"})
    closed = bool(records) and isinstance(records[-1], dict) and records[-1].get("action_type") == "lifecycle" and ld.get("event") == "session_end"
    anchored_at_tail = False
    if anchored_head is not None:
        rc = anchored_head.get("record_count") if isinstance(anchored_head, dict) else None
        if not (isinstance(anchored_head, dict) and set(anchored_head) == {"record_hash", "record_count"} and _hex64(anchored_head["record_hash"])
                and isinstance(rc, int) and not isinstance(rc, bool) and rc >= 1):
            problems.append({"i": -1, "why": "anchored_head must be {record_hash: 64 lowercase hex, record_count: a positive integer}"})
        elif len(records) < rc:
            gaps.append("shorter than the anchored head")
            (problems if strict else warnings).append({"i": -1, "why": f"the chain has {len(records)} records, the anchored head fixed {rc}: shorter than "
                                                       "the anchored head — records are missing (a rollback or a truncation; §6.3 step 9c)"})
        else:
            try:
                at_head = isinstance(records[rc - 1], dict) and record_hash(records[rc - 1], strict=False) == anchored_head["record_hash"]
            except (ValueError, TypeError, RecursionError):
                at_head = False
            if not at_head:
                problems.append({"i": rc - 1, "why": "this record does not hash to the anchored head: the chain presented is not the one that was anchored (§6.3 step 9c)"})
            else:
                anchored_at_tail = rc == len(records)
    if rev >= FIELD_SINCE["platform_attestation"] and recording_mode == "hardware-attested" and not attested:
        problems.append({"i": 0, "why": "recording_mode hardware-attested without any platform_attestation (§5.4 MUST)"})
    completeness = "gaps" if gaps else ("complete" if closed else "inconclusive")
    if require_complete and completeness != "complete":
        problems.append({"i": len(records) - 1, "why": f"completeness is {completeness}, and a complete session was required (§6.3 steps 9-10)"})
    close_protected = (last_sig_ok or anchored_at_tail) if closed else None
    if closed and not close_protected and rev >= 12:
        warnings.append({"i": len(records) - 1, "why": "close record neither signed (with a signature verified here) nor externally anchored: its record_count, "
                                                       "duration_ms and other summary fields are NOT integrity-protected (§8.3, -12)"})
    if rev < FIELD_SINCE["principal"] and no_principal and not rev_basis.startswith("06 (inferred"):
        warnings.append({"i": -1, "why": f"principal not recorded on {no_principal} record(s) (records of -06 and earlier predate the field, §3.1)"})
    if unknown_fields:
        warnings.append({"i": -1, "why": f"top-level member(s) this revision of the draft (-{rev:02d}) does not define: {', '.join(sorted(unknown_fields)[:10])}"
                                         + (f" (+{len(unknown_fields) - 10} more)" if len(unknown_fields) > 10 else "") + " — hashed and chained, NOT checked"})
    batches = check_batches(records)
    for pb in batches["problems"][:5]:
        warnings.append({"i": pb["i"], "why": "batch objects, checked without an anchor (§6.3 step 8): " + pb["why"]})
    return {"ok": not problems, "records": len(records), "problems": problems, "warnings": warnings,
            "signatures_verified": signed_ok, "hybrid_verified": hybrid_ok, "tombstones": tombstones,
            "keys_rejected": list(keyset.bad), "draft": AAT_DRAFT,
            "revision": f"{rev:02d}", "revision_basis": rev_basis, "completeness": completeness, "gaps": gaps,
            "close_summary_protected": close_protected, "principal_not_recorded": no_principal,
            "unknown_fields": sorted(unknown_fields), "merkle": batches["state"], "completeness_statements": statements,
            "scope": ("chain + vocabularies + §4.2/§5/§7/§8/§9/§13 rules + every signature present (ES256, ML-DSA-65, Ed25519, hybrid), "
                      "offline, by the revision named in `revision`; `completeness` is about the tail (§6.3 step 10), never an inference "
                      "from record_count; the absence of a record is evidence of nothing outside the scope of a completeness statement "
                      "that verifies (§8.5); does not prove the truth of the actions, only that the sequence was not altered since the "
                      "hashes were written. DECLARED LIMIT: without signatures the LAST record can be altered undetected "
                      "and a whole chain can be regenerated from scratch, and any record can be replaced by an unsigned "
                      "tombstone (§9.3); even with signatures, truncation to a valid prefix is undetectable here — a session close "
                      "carried elsewhere, or an external anchor (verify_epochs with a verified TSA token and require_complete) "
                      "make it detectable. §4.3 (a pre-execution record before every state-changing action of a high-risk "
                      "system) is not checked: which actions change state is not in the record. Batch objects are checked by verify_epochs "
                      "against their anchors, not here.")}


def _safe_pred(fn: Callable[[Dict[str, Any]], bool], r: Dict[str, Any]) -> bool:
    try:
        return bool(fn(r))
    except Exception:  # noqa: BLE001 — a failing predicate never silently clears a record
        return True


# ── keys, thumbprints (RFC 7638 / AKP) and signatures (§6.2) ─────────────────────────────────
def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _b64u_dec(s: str) -> bytes:
    if "=" in s or "+" in s or "/" in s or not s:
        raise ValueError("base64url without padding required (RFC 4648 §5)")
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if _b64u(raw) != s:
        raise ValueError("base64url not canonical")
    return raw


def _thumbprint(members: Dict[str, str]) -> str:
    """RFC 7638 §3: SHA-256 over the UTF-8 of the JSON object with ONLY the required members, keys in lexicographic
    order, no whitespace, then base64url without padding."""
    return _b64u(hashlib.sha256(json.dumps(members, separators=(",", ":"), sort_keys=True).encode()).digest())


def p256_thumbprint(pubkey_pem: bytes) -> str:
    """RFC 7638 JWK thumbprint of an EC P-256 key: {"crv":"P-256","kty":"EC","x":...,"y":...}."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    pk = serialization.load_pem_public_key(pubkey_pem)
    if not isinstance(pk, ec.EllipticCurvePublicKey) or pk.curve.name != "secp256r1":
        raise ValueError("ES256 needs an ECDSA P-256 (secp256r1) public key")
    nums = pk.public_numbers()
    return _thumbprint({"crv": "P-256", "kty": "EC", "x": _b64u(nums.x.to_bytes(32, "big")), "y": _b64u(nums.y.to_bytes(32, "big"))})


def mldsa65_thumbprint(public_key: bytes) -> str:
    """AKP JWK thumbprint (RFC 9964 §6, formerly draft-ietf-cose-dilithium-11): {"alg":"ML-DSA-65","kty":"AKP",
    "pub":b64url(raw key)}; reproduces the kid of the ML-DSA-65 JWK example of RFC 9964 Appendix A (tested)."""
    if len(public_key) != 1952:
        raise ValueError("ML-DSA-65 public key is 1952 bytes")
    return _thumbprint({"alg": "ML-DSA-65", "kty": "AKP", "pub": _b64u(public_key)})


def ed25519_thumbprint(public_key: bytes) -> str:
    """RFC 7638 JWK thumbprint of an Ed25519 key, with the required members of RFC 8037 §2: {"crv":"Ed25519",
    "kty":"OKP","x":b64url(raw key)}."""
    if len(public_key) != 32:
        raise ValueError("Ed25519 public key is 32 bytes")
    return _thumbprint({"crv": "Ed25519", "kty": "OKP", "x": _b64u(public_key)})


def _signing_input(rec: Dict[str, Any]) -> bytes:
    """§6.2 step 3: SHA-256(JCS(record without the signature-VALUE fields and the detached batch))."""
    return hashlib.sha256(jcs({k: v for k, v in rec.items() if k not in SIGNATURE_VALUE_FIELDS and k != "batch"}, strict=False)).digest()


def _pq_pub_raw(pq_signer: Any) -> bytes:
    pk = getattr(pq_signer, "public_key_b64", None)
    raw = base64.b64decode(pk, validate=True) if isinstance(pk, str) else b""
    if len(raw) != 1952:
        raise ValueError("pq_signer must expose a strict base64 ML-DSA-65 public_key_b64 (1952 bytes)")
    return raw


P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _es256_sign(msg: bytes, private_key_pem: bytes) -> Tuple[str, str]:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, Prehashed
    sk = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(sk, ec.EllipticCurvePrivateKey) or sk.curve.name != "secp256r1":
        raise ValueError("ES256 signatures require an ECDSA P-256 (secp256r1) key")
    der = sk.sign(msg, ec.ECDSA(Prehashed(hashes.SHA256())))
    r, s = decode_dss_signature(der)
    s = min(s, P256_ORDER - s)                     # low-S: one canonical signature per (key, message) — see _es256_verify
    pub = sk.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return _b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big")), p256_thumbprint(pub)


def sign_record(rec: Dict[str, Any], key: Any) -> Dict[str, Any]:
    """§6.2: `key` = ECDSA P-256 private PEM bytes → ES256 (IEEE P1363 r||s, base64url), or an ML-DSA-65 signer object
    (`.sign(bytes)`, `.public_key_b64`) → ML-DSA-65 raw signature (empty context) over the 32-byte hash, or an Ed25519
    identity (`signing.Identity`: `.sign(bytes)` → base64, a 32-byte `.public_key_b64`) → Ed25519 (-09). Sets `sig_alg`
    and `signer_kid` BEFORE signing (they are covered). Sign BEFORE computing the next record's prev_hash."""
    out = {k: v for k, v in rec.items() if k not in SIGNATURE_VALUE_FIELDS + ("signer_kid_classical",)}
    _refuse_beyond_safe_int(out, "sign_record")
    if isinstance(key, (bytes, bytearray)):
        out["sig_alg"] = "ES256"
        from cryptography.hazmat.primitives import serialization
        sk = serialization.load_pem_private_key(bytes(key), password=None)
        out["signer_kid"] = p256_thumbprint(sk.public_key().public_bytes(serialization.Encoding.PEM,
                                                                          serialization.PublicFormat.SubjectPublicKeyInfo))
        out["signature"], _ = _es256_sign(_signing_input(out), bytes(key))
        return out
    pk = getattr(key, "public_key_b64", None)
    if isinstance(pk, str) and len(pk) == 44:           # 32 bytes in base64: an Ed25519 identity (signing.Identity), -09 §6.2 step 4c
        raw = base64.b64decode(pk, validate=True)
        out["sig_alg"] = "Ed25519"
        out["signer_kid"] = ed25519_thumbprint(raw)
        sig = base64.b64decode(key.sign(_signing_input(out)), validate=True)       # pure EdDSA over the 32-byte hash
        if len(sig) != 64:
            raise ValueError("Ed25519 signature is 64 bytes")
        out["signature"] = _b64u(sig)
        return out
    out["sig_alg"] = "ML-DSA-65"
    out["signer_kid"] = mldsa65_thumbprint(_pq_pub_raw(key))
    sig = key.sign(_signing_input(out))
    if len(sig) != 3309:
        raise ValueError("ML-DSA-65 signature is 3309 bytes")
    out["signature"] = _b64u(sig)
    return out


def sign_record_hybrid(rec: Dict[str, Any], pq_signer: Any, classical_private_key_pem: bytes) -> Dict[str, Any]:
    """§6.2 hybrid mode: `signature` = ML-DSA-65 under `signer_kid`, `signature_classical` = ES256 under a DISTINCT
    `signer_kid_classical`, both over the single signed message (which covers sig_alg and both kids)."""
    out = {k: v for k, v in rec.items() if k not in SIGNATURE_VALUE_FIELDS}
    _refuse_beyond_safe_int(out, "sign_record_hybrid")
    out["sig_alg"] = "ML-DSA-65"
    out["signer_kid"] = mldsa65_thumbprint(_pq_pub_raw(pq_signer))
    from cryptography.hazmat.primitives import serialization
    sk = serialization.load_pem_private_key(classical_private_key_pem, password=None)
    out["signer_kid_classical"] = p256_thumbprint(sk.public_key().public_bytes(serialization.Encoding.PEM,
                                                                                 serialization.PublicFormat.SubjectPublicKeyInfo))
    if out["signer_kid_classical"] == out["signer_kid"]:
        raise ValueError("hybrid mode needs two distinct keys")
    msg = _signing_input(out)
    sig = pq_signer.sign(msg)
    if len(sig) != 3309:
        raise ValueError("ML-DSA-65 signature is 3309 bytes")
    out["signature"] = _b64u(sig)
    out["signature_classical"], _ = _es256_sign(msg, classical_private_key_pem)
    return out


class _KeySet:
    """kid → ("ES256", pem bytes) | ("ML-DSA-65", raw 1952 bytes) | ("Ed25519", raw 32 bytes), each kid CHECKED to be the RFC 7638 / AKP thumbprint of
    its key (a poisoned map cannot relabel a key as the agent's or the recorder's — review round 5); `pubkey_pem` doubles
    as the -03 fallback key."""

    def __init__(self, keys: Optional[Dict[str, Any]], pubkey_pem: Optional[bytes]):
        self.by_kid: Dict[str, Tuple[str, bytes]] = {}
        self.fallback: Optional[bytes] = pubkey_pem
        self.allow_legacy = False
        self.hybrid_required = True
        self.bad: List[str] = []
        if keys is not None and not isinstance(keys, dict):
            self.bad.append("<keys is not a dict>")
            keys = {}
        for kid, k in (keys or {}).items():
            try:
                if isinstance(k, str):
                    k = k.encode() if k.lstrip().startswith("-----") else base64.b64decode(k, validate=True)
                if isinstance(k, (bytes, bytearray)) and bytes(k).lstrip().startswith(b"-----"):
                    alg, tp = "ES256", p256_thumbprint(bytes(k))
                elif isinstance(k, (bytes, bytearray)) and len(k) == 1952:
                    alg, tp = "ML-DSA-65", mldsa65_thumbprint(bytes(k))
                elif isinstance(k, (bytes, bytearray)) and len(k) == 32:
                    alg, tp = "Ed25519", ed25519_thumbprint(bytes(k))
                else:
                    self.bad.append(str(kid)); continue
                if tp != str(kid):                        # signer_kid is self-certifying: a mislabelled key set is not a key set
                    self.bad.append(str(kid)); continue
                self.by_kid[str(kid)] = (alg, bytes(k))
            except Exception:  # noqa: BLE001 — unparsable key, or no cryptography: rejected, reported
                self.bad.append(str(kid))
        if pubkey_pem is not None:
            try:
                self.by_kid.setdefault(p256_thumbprint(pubkey_pem), ("ES256", pubkey_pem))
            except Exception:  # noqa: BLE001 — no cryptography, or not a P-256 key: reported, never silent
                self.bad.append("<pubkey_pem is not a P-256 public PEM>")
                self.fallback = None

    def resolve(self, kid: Optional[str], alg: str) -> Optional[Tuple[str, bytes]]:
        if kid is None:
            return ("ES256", self.fallback) if (self.allow_legacy and alg == "ES256" and self.fallback is not None) else None
        return self.by_kid.get(kid)


def _es256_verify(sig_b64u: str, pubkey_pem: bytes, msg: bytes) -> Tuple[bool, str]:
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature, Prehashed
    except ImportError:
        return False, "cryptography not installed: signature NOT verified"
    try:
        raw = _b64u_dec(sig_b64u)
    except ValueError as ex:
        return False, str(ex)
    try:
        pk = serialization.load_pem_public_key(pubkey_pem)
        if not isinstance(pk, ec.EllipticCurvePublicKey) or pk.curve.name != "secp256r1":
            return False, "key is not P-256"
        if len(raw) != 64:
            return False, "signature is not 64 bytes (IEEE P1363 r||s)"
        r_, s_ = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
        der = encode_dss_signature(r_, s_)
        pk.verify(der, msg, ec.ECDSA(Prehashed(hashes.SHA256())))
        # ECDSA malleability: (r, n−s) verifies too, and `signature` is inside the next prev_hash / the Merkle leaf, so a
        # third party can change a record's HASH (not its content) — the draft mandates no low-S; this module emits low-S
        # and reports a high-S signature (declared, review round 5) rather than refusing foreign chains
        return True, ("ok" if s_ <= P256_ORDER // 2 else "ok (high-S: malleable ECDSA form, the record's hash is not unique)")
    except Exception as ex:  # noqa: BLE001
        return False, type(ex).__name__


def _mldsa_verify(sig_b64u: str, pub_raw: bytes, msg: bytes) -> Tuple[bool, str]:
    try:
        from ..pqbackends import mldsa as _m
    except ImportError:
        return False, "ML-DSA-65 backend not present in this build: NOT verified"
    if not _m.available():
        return False, "ML-DSA-65 not verifiable on this host (cryptography >= 48 needed): NOT verified"
    try:
        raw = _b64u_dec(sig_b64u)
    except ValueError as ex:
        return False, str(ex)
    if len(raw) != 3309:
        return False, "signature is not 3309 bytes (ML-DSA-65)"
    return (True, "ok") if _m.verify_raw(pub_raw, msg, raw) else (False, "ML-DSA-65 verification failed")


def _ed25519_verify(sig_b64u: str, pub_raw: bytes, msg: bytes) -> Tuple[bool, str]:
    """-09 §6.2 step 4c: pure EdDSA (RFC 8032) over the 32-byte hash, through signing.verify_signature — the package's
    one Ed25519 check (a weak key never verifies; `cryptography`, or the pure-Python fallback without it)."""
    from ..signing import verify_signature as _edv
    try:
        raw = _b64u_dec(sig_b64u)
    except ValueError as ex:
        return False, str(ex)
    if len(raw) != 64:
        return False, "signature is not 64 bytes (Ed25519)"
    ok = _edv(base64.b64encode(pub_raw).decode(), base64.b64encode(raw).decode(), msg)
    return (True, "ok") if ok else (False, "Ed25519 verification failed")


def _verify_record_signatures(rec: Dict[str, Any], keyset: _KeySet, rev: int = int(AAT_REVISION)) -> Tuple[bool, str, bool]:
    """(ok, reason, hybrid_ok). §6.3 step 3 with -03 fallback; hybrid: both must pass (declared, stricter than MAY) unless
    the key set says otherwise (`hybrid_required` False: verify_chain(strict=False)). Never raises: a record that cannot
    be canonicalized or a malformed field is (False, reason, False)."""
    try:
        return _verify_record_signatures_inner(rec, keyset, rev)
    except (ValueError, TypeError, RecursionError) as ex:
        return False, f"not verifiable: {type(ex).__name__}", False


def _verify_record_signatures_inner(rec: Dict[str, Any], keyset: _KeySet, rev: int) -> Tuple[bool, str, bool]:
    alg = rec.get("sig_alg", "ES256")
    if not isinstance(alg, str) or alg not in SIG_ALGS or SIG_ALG_SINCE.get(alg, 0) > rev:
        return False, "sig_alg not in the registry", False
    kid = rec.get("signer_kid")
    if kid is not None and not isinstance(kid, str):
        return False, "signer_kid is not a string", False
    key = keyset.resolve(kid, alg)
    if key is None:
        return False, (f"no key for signer_kid {kid!r}" if kid is not None else
                       "signed record without signer_kid (§3.3 MUST; allow_legacy_03 with pubkey_pem accepts the -03 form)"), False
    if key[0] != alg:
        return False, f"key for {kid!r} is {key[0]}, record says {alg}", False
    msg = _signing_input(rec)
    if not isinstance(rec.get("signature"), str):
        return False, "signature is not a string", False
    ok, why = (_es256_verify(rec["signature"], key[1], msg) if alg == "ES256" else
               _ed25519_verify(rec["signature"], key[1], msg) if alg == "Ed25519" else _mldsa_verify(rec["signature"], key[1], msg))
    if not ok:
        return False, why, False
    if "signature_classical" in rec:
        ck = keyset.resolve(rec.get("signer_kid_classical"), "ES256") if isinstance(rec.get("signer_kid_classical"), str) else None
        if ck is None or ck[0] != "ES256":
            cok, cwhy = False, "no ES256 key for signer_kid_classical"
        elif not isinstance(rec["signature_classical"], str):
            cok, cwhy = False, "signature_classical is not a string"
        else:
            cok, cwhy = _es256_verify(rec["signature_classical"], ck[1], msg)
            cwhy = cwhy if cok else f"signature_classical invalid: {cwhy}"
        if not cok and not keyset.hybrid_required:
            return True, f"hybrid: signature_classical NOT valid ({cwhy})", False
        if not cok:
            return False, f"hybrid: {cwhy}", False
        return True, cwhy, True
    return True, why, False


def verify_signature(rec: Dict[str, Any], pubkey_pem: bytes) -> Tuple[bool, str]:
    """Back-compatible single-key check (ES256; a record without signer_kid is accepted with the -03 rule)."""
    ks = _KeySet(None, pubkey_pem)
    ks.allow_legacy = True
    ok, why, _ = _verify_record_signatures(rec, ks)
    return ok, why


def generate_p256_keypair() -> Tuple[bytes, bytes]:
    """(private_pem, public_pem) — test/pilot helper; production keys belong in an HSM."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    sk = ec.generate_private_key(ec.SECP256R1())
    priv = sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    pub = sk.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return priv, pub


# ── §10 export formats ───────────────────────────────────────────────────────────────────────
def to_jsonl(records: List[Dict[str, Any]]) -> str:
    """§10.1: one JSON object per line, chain order, UTF-8 without BOM, '\n' separators (the JSON is the JCS form so
    the file re-reads to the same hashes). An integer whose JCS text is not its own digits is refused rather than
    written changed (2026-11-20): 2^53+1 would be written 9007199254740992 and 2^60 1152921504606847000, both another
    integer for a reader that does not go through a double; 2^53 (written 9007199254740992) is written as it is, so
    such a foreign chain that verify_chain accepts with a warning still exports."""
    lines = []
    for i, r in enumerate(records):
        try:                                              # first: what jcs() refuses is refused with its own reason
            lines.append(jcs(r, strict=False).decode())
        except (ValueError, TypeError) as ex:
            raise type(ex)(f"to_jsonl: record {i}: {ex}") from None
        bad = [p for p in _beyond_safe_int(r) if not _written_as_is(_at_pointer(r, p))]
        if bad:
            more = f" (+{len(bad) - 5} more)" if len(bad) > 5 else ""
            raise ValueError(f"to_jsonl: record {i}: integer(s) whose JCS text is another number at {', '.join(bad[:5])}"
                             f"{more}: writing them would change their value (RFC 8785 §3.2.2.3)")
    return "".join(line + "\n" for line in lines)


def _written_as_is(x: int) -> bool:
    """True when the JCS text of the integer `x` is its own decimal digits."""
    try:
        return _es6_number(float(x)) == str(x)
    except OverflowError:
        return False


def _at_pointer(obj: Any, ptr: str) -> Any:
    """The value at a JSON Pointer produced by _beyond_safe_int (RFC 6901 §4 unescaping)."""
    for tok in ptr.split("/")[1:]:
        tok = tok.replace("~1", "/").replace("~0", "~")
        obj = obj[int(tok)] if isinstance(obj, (list, tuple)) else obj[tok]
    return obj


def from_jsonl(text: str) -> List[Dict[str, Any]]:
    """§10.1: one JSON object per line, lines separated by ONE U+000A. "Each line MUST be a valid JSON object": an empty
    line between records, or more than one after the last, is refused (until 0.16.0 empty lines were skipped); the
    file may or may not end with a newline. A leading byte order mark is read over (§10.1: SHOULD be without one —
    the CLI says so in a warning)."""
    out = []
    lines = text[1:].split("\n") if text[:1] == "\ufeff" else text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()                                     # the newline that ends the last record
    for n, line in enumerate(lines):
        if line == "":
            raise ValueError(f"JSONL line {n + 1}: empty line (§10.1: each line MUST be a valid JSON object)")
        try:
            obj = loads_bounded(line, parse_constant=_no_constant, parse_float=_finite_float, object_pairs_hook=_no_dup_keys)
        except json.JSONDecodeError as ex:
            raise ValueError(f"JSONL line {n + 1}: {ex.msg}") from None
        except ValueError as ex:
            raise ValueError(f"JSONL line {n + 1}: {ex}") from None
        except RecursionError:
            raise ValueError(f"JSONL line {n + 1}: nesting too deep") from None
        if not isinstance(obj, dict):
            raise ValueError(f"JSONL line {n + 1}: not a JSON object")
        out.append(obj)
    return out


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _finite_float(text: str) -> float:
    if not text.isascii():   # 0.20.0: json without its C module, up to Python 3.11, takes a digit of any script, and so does float
        raise ValueError(f"number {text!r} has a digit that is not 0-9")
    f = float(text)
    if f != f or f in (float("inf"), float("-inf")):
        raise ValueError(f"number {text} is not representable as a finite double")
    return f


def _no_dup_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    d: Dict[str, Any] = {}
    for k, v in pairs:
        if k in d:
            raise ValueError(f"duplicate key {k!r} (first-wins and last-wins parsers would read different evidence)")
        d[k] = v
    return d


CSV_COLUMNS = ("record_id", "timestamp", "agent_id", "agent_version", "session_id", "action_type", "outcome",
               "trust_level", "record_phase", "parent_record_id", "prev_hash", "action_detail")


def to_csv(records: List[Dict[str, Any]]) -> str:
    """§10.3: RFC 4180 CSV with the draft's header row; action_detail as its JCS form (RFC 8785; §10.4 MUST since -05 —
    until 0.16.0 it was json.dumps with sorted keys, which escapes non-ASCII and writes 1.0 where JCS writes 1). LOSSY (optional fields, signatures and
    batch objects are not exported) and MUST NOT be the authoritative record — keep the JSONL."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(CSV_COLUMNS)
    for r in records:
        w.writerow([_csv_safe(jcs(r.get(c), strict=False).decode() if c == "action_detail"       # JCS: §10.3/§10.4 MUST since -05
                              else ("" if r.get(c) is None else str(r.get(c)))) for c in CSV_COLUMNS])
    return buf.getvalue()


def _csv_safe(v: str) -> str:
    """A cell starting with = + - @ or a tab/CR would be run as a formula by spreadsheet tools (CSV injection): prefixed
    with a single quote, as OWASP recommends. The CSV is for human review, never the authoritative record (§10.3)."""
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


# ── CLI ─────────────────────────────────────────────────────────────────────────────────────
def _load_key_arg(spec: str) -> Tuple[str, Any]:
    """`kid=path` → (kid, key bytes): a PEM file is an ES256 key, a 1952-byte file (raw) or a base64 text file is
    ML-DSA-65 (1952 bytes) or Ed25519 (32 bytes)."""
    if "=" not in spec:
        raise ValueError("--key expects kid=path")
    kid, path = spec.split("=", 1)
    data = read_input(path)
    if data.lstrip().startswith(b"-----"):
        return kid, data
    if len(data) == 1952:
        return kid, data
    return kid, base64.b64decode(data.strip(), validate=True)


def _text_of(data: bytes) -> str:
    """The bytes of an input file as the text `open(path, encoding="utf-8").read()` gave: UTF-8, CR LF and CR read
    as LF (universal newlines)."""
    return data.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")


def _refuse_empty(p, parser, a) -> None:
    """0.18.0: an optional option given "" (an unset variable of a script), or "--", which argparse makes a [] on
    some versions of Python (3.9 to 3.11), passed for "not given": what it asks for was left out in silence. An empty --prior-tail-hash was never passed over: it is
    no hash, a problem of the chain (exit 1)"""
    for act in parser._actions:
        v = getattr(a, act.dest, None) if act.option_strings else None
        if v is not act.default and (act.nargs is None and v == [] or v == "" and act.dest != "prior_tail_hash" or isinstance(v, list) and ([] in v or "" in v)):
            p.error(f"{act.option_strings[-1]} needs a value (got {'' if v == '' or '' in v else '--'!r})")


def main(argv: Optional[List[str]] = None) -> int:
    """`python -m omega_evidence.interop.aat verify <chain.jsonl> [--key kid=file ...] [--pubkey pem] [--agent-kid KID]
    [--require-signatures] [--epochs anchors.json] [--tsa-ca pem]` prints the verdict as JSON (exit 0 only when ok);
    `... csv <chain.jsonl>` prints the §10.3 CSV, in UTF-8 whatever the encoding of stdout, rows ending in CR LF on
    every system (until the -12 port its text went through stdout's encoding: on Windows cp1252 could not write the
    JCS of action_detail, exit 74, and each CR LF became CR CR LF). Whatever was computed, an output not written whole (stdout full, closed,
    or its reader gone) is exit 74 with one `receipt not written: <reason>` line on stderr (0.11.3). With `--tsa-ca`, an
    RFC 3161 check that cannot be run here (openssl not started, no answer within the timeout, no temporary file) is
    exit 74 with one `receipt not written: cannot run openssl here: <reason>` line (`receipt not written: cannot write a
    temporary file for openssl: <reason>` without one) and nothing on stdout, never a verdict
    on the chain (0.11.4; 0.11.3 reported the token as not verifying, exit 1).

    Every input file (the chain, `--key`, `--pubkey`, `--epochs`) is read with `ledger.read_input`, the rule of the pack
    verifier: a regular file only, opened without blocking, at most `ledger.MAX_INPUT_BYTES` (64 MiB), read once;
    anything else is exit 2 with the reason. Until 0.12.0 this CLI read them with `open().read()`: a FIFO in place of
    the chain blocked it and a file of any size was read whole (measured 20/11/2026). Line ends are read as before
    (CR LF and CR are LF)."""
    from ..timestamp import CheckNotRun
    from ..verifier import EX_IOERR, CliParser, _say, write_receipt

    def not_run(ex: BaseException) -> int:
        _say(f"receipt not written: {ex}\n")
        return EX_IOERR

    def emit(text: str, code: int, utf8: bool = False) -> int:
        return code if write_receipt(text, utf8) else EX_IOERR
    p = CliParser(prog="omega-evidence-aat", allow_abbrev=False)   # each subcommand says it too: it is not inherited
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", allow_abbrev=False, help=f"verify an AAT chain offline, by one revision of the draft (-{AAT_REVISIONS[0]} ... -{AAT_REVISION})")
    v.add_argument("chain", help="JSONL, one record per line, genesis first")
    v.add_argument("--key", action="append", default=[], help="kid=path (P-256 PEM; ML-DSA-65 raw or base64; Ed25519 base64)")
    v.add_argument("--pubkey", help="P-256 public PEM: -03 fallback key (records without signer_kid)")
    v.add_argument("--agent-kid", help="RFC 7638 / AKP thumbprint of the agent's key: pins self-recorded records and tombstones to it, and forbids it in independent sessions")
    v.add_argument("--require-signatures", action="store_true")
    v.add_argument("--epochs", help="JSON array of epoch anchors (from anchor_epoch) to check batch objects against")
    v.add_argument("--tsa-ca", help="PEM trust anchor for RFC 3161 tokens (epoch anchors and external_timestamp)")
    v.add_argument("--allow-legacy-03", action="store_true", help="accept signed records without signer_kid, resolved with --pubkey (-03 rule)")
    v.add_argument("--epochs-complete", action="store_true", help="an epoch with anchored leaves missing from the chain is a problem")
    v.add_argument("--tombstone-kid", action="append", default=[], help="kid of a deleting authority allowed to sign tombstones (repeatable)")
    v.add_argument("--recorder-kid", help="RFC 7638 / AKP thumbprint of the independent recorder's key (independent sessions)")
    v.add_argument("--revision", choices=AAT_REVISIONS, help="judge the chain by this revision (default: the one the genesis declares, else inferred: no principal anywhere = -06, otherwise the current one)")
    v.add_argument("--draft-reading", action="store_true", help="the draft's minimum instead of this module's stricter reading (verify_chain strict=False)")
    v.add_argument("--require-complete", action="store_true", help="a chain whose completeness is not 'complete' (no close record, or evidence of missing records) is a problem")
    v.add_argument("--anchored-head", help="HASH:COUNT — an externally anchored head: the record_hash of record COUNT-1 (section 6.3 step 9c)")
    v.add_argument("--heartbeat-tolerance", type=float, default=HEARTBEAT_TOLERANCE, help="a silence longer than this many declared heartbeat intervals is a gap (default 2)")
    v.add_argument("--prior-tail-hash", help="record_hash of the last record of the prior generation, compared with the genesis prior_generation_tail")
    c = sub.add_parser("csv", allow_abbrev=False, help="print the chain as §10.3 CSV (lossy, not authoritative)")
    c.add_argument("chain")
    a = p.parse_args(argv)
    _refuse_empty(p, sub.choices[a.cmd], a)
    try:
        text = _text_of(read_input(a.chain))
        records = from_jsonl(text)
    except (OSError, ValueError, UnicodeDecodeError) as ex:
        return emit(json.dumps({"ok": False, "error": f"{type(ex).__name__}: {ex}"}) + "\n", 2)
    if a.cmd == "csv":
        try:   # a lone surrogate (a "\ud800" escape in the chain) is not UTF-8 (§3.3, RFC 8785): the input's fault, exit 2
            text = to_csv(records)
            text.encode("utf-8")
        except ValueError as ex:
            return emit(json.dumps({"ok": False, "error": f"{type(ex).__name__}: {ex}"}) + "\n", 2)
        return emit(text, 0, utf8=True)   # JCS (§10.3) is UTF-8 and RFC 4180 ends rows in CRLF: bytes as they are
    try:
        keys = dict(_load_key_arg(k) for k in a.key)
        pub = None
        if a.pubkey:
            pub = read_input(a.pubkey)
    except (OSError, ValueError) as ex:
        return emit(json.dumps({"ok": False, "error": f"{type(ex).__name__}: {ex}"}) + "\n", 2)
    head = None
    if a.anchored_head:
        h, _, c = a.anchored_head.partition(":")
        head = {"record_hash": h, "record_count": int(c) if c.isascii() and c.isdigit() else c}       # a malformed one is a problem of the verdict
    try:
        out = verify_chain(records, pubkey_pem=pub, keys=keys or None, agent_kid=a.agent_kid, require_signatures=a.require_signatures,
                           external_timestamp_ca_file=a.tsa_ca, allow_legacy_03=a.allow_legacy_03, tombstone_kids=a.tombstone_kid or None, recorder_kid=a.recorder_kid,
                           revision=a.revision, strict=not a.draft_reading, require_complete=a.require_complete, anchored_head=head,
                           heartbeat_tolerance=a.heartbeat_tolerance, prior_tail_hash=a.prior_tail_hash)
        if text[:1] == "\ufeff":
            out["warnings"].append({"i": -1, "why": "the file starts with a byte order mark (§10.1: SHOULD be UTF-8 without one)"})
    except CheckNotRun as ex:   # 0.11.4: neither ok nor a problem with the chain
        return not_run(ex)
    except Exception as ex:  # noqa: BLE001 — a verifier prints a verdict, never a traceback
        return emit(json.dumps({"ok": False, "error": f"verifier error: {type(ex).__name__}: {ex}"}) + "\n", 2)
    if a.epochs:
        try:
            anchors = loads_bounded(_text_of(read_input(a.epochs)), parse_constant=_no_constant)
            if not isinstance(anchors, list):
                raise ValueError("epochs file must be a JSON array")
        except (OSError, ValueError, RecursionError) as ex:
            return emit(json.dumps({"ok": False, "error": f"{type(ex).__name__}: {ex}"}) + "\n", 2)
        try:
            out["epochs"] = verify_epochs(records, anchors, tsa_ca_file=a.tsa_ca, require_complete=a.epochs_complete)
        except CheckNotRun as ex:   # 0.11.4
            return not_run(ex)
        except Exception as ex:  # noqa: BLE001
            return emit(json.dumps({"ok": False, "error": f"verifier error: {type(ex).__name__}: {ex}"}) + "\n", 2)
        out["ok"] = bool(out["ok"] and out["epochs"]["ok"])
    return emit(json.dumps(out, indent=1) + "\n", 0 if out["ok"] else 1)


if __name__ == "__main__":
    raise SystemExit(main())
