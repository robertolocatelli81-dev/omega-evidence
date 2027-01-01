# OMEGA Open Evidence

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.22539633.svg)](https://doi.org/10.5281/zenodo.22539633)

An open, standard toolkit for **verifiable, long-term compliance evidence** —
so anyone can prove that a record was not altered, and anyone can verify it
**offline, without trusting the producer**.

**Licence: Apache-2.0.** Self-contained: Python standard library +
[`cryptography`](https://cryptography.io) (for Ed25519). Optional OpenSSL 3.0 or later, as `openssl` on PATH, for
RFC 3161 timestamping. The openssl of macOS is LibreSSL: with it a token is not checked (`CheckNotRun`, never a verdict).
There: `brew install openssl@3`, then `export PATH="$(brew --prefix openssl@3)/bin:$PATH"`.

This is the open reference layer of the OMEGA project. It does **not** include
OMEGA's proprietary sector engines; those remain private and interoperate with,
but do not derive from, this toolkit.

## Install

```bash
# from PyPI (since 0.11.4, uploaded from the GitHub Release by Trusted Publishing, PEP 740 attestations)
pip install omega-evidence==0.20.0

# or straight from the tagged source
pip install git+https://github.com/robertolocatelli81-dev/omega-evidence@v0.20.0
```

Release artifacts (`.whl` / `.tar.gz`) are attached to each
[GitHub Release](https://github.com/robertolocatelli81-dev/omega-evidence/releases);
the index links carry `#sha256=` fragments, so pip verifies every download.

## Building blocks

| Module | What it does |
|---|---|
| `canonical` | Deterministic canonical SHA3 hashing (injective type-tagging) |
| `ledger` | Append-only, hash-chained, **fail-closed** ledger (a tampered file raises on load); two durability modes — `sync` (fsync per entry, the safe default) and `batch` (fsync every `batch_size`, ~40–100× faster, small crash-window, declared) |
| `pack` | Self-describing evidence pack — a **mandatory `honest_scope`** stating what it does *not* prove; a recomputable `pack_sha3` |
| `signing` | Ed25519 producer identity and signatures (bound to the payload) |
| `trust` | TOFU trust registry with explicit rotation and revocation |
| `timestamp` | RFC 3161 trusted timestamping; a token whose signer is named by subjectKeyIdentifier is verified too, and so is a token that does not carry its TSA certificate when the caller gives it (`untrusted=`), now, at an instant or at the token's own genTime (0.12.0). A refused token says why. It never calls a token qualified (see Standards) |
| `evidence_record` | Evidence records of **RFC 4998** in DER on any file, the format other archives write and read: verify, create, renew the time-stamp or the hash tree (0.19.0) |
| `attestation` | PII-free attestation primitive — salted per-record digests, **no linkability** |
| `verifier` | One offline verifier with **graduated authenticity** |
| `interop.dsse` | A pack as a DSSE envelope over an in-toto Statement v1 (Ed25519), and the check of DSSE envelopes made by others: Ed25519 or ECDSA P-256 / SHA-256, with a public key or an X.509 certificate the caller gives (0.12.0) |
| `interop.sigstore` | Reads a sigstore bundle v0.1–v0.3 (GitHub artifact attestations are such bundles) and checks offline the signature, the artifact digest and the RFC 3161 tokens; with a sigstore `trusted_root.json` the caller gives, also the certificate's chain and SCTs, the Rekor entries, the validity windows and the expected identity (0.16.0); what it did not check is listed in every result (0.12.0) |
| `interop.sdjwt` | SD-JWT (RFC 9901) issue / verify, SD-JWT VC issuer JWS in EdDSA or ES256, the issuer key from the `x5c` chain under the caller's CA certificates (0.16.0), Key Binding JWT |
| `interop.aat` | Export/verify **Agent Audit Trail** chains (draft-sharif-agent-audit-trail-**12**; chains of -04 … -12 are read, each by its own revision): JCS hash chain, record phases, §7 detail fields, ES256 / Ed25519 / ML-DSA-65 / hybrid signatures resolved by RFC 7638 thumbprint, Merkle epochs (RFC 6962), tombstones, session close, JSONL/CSV |

## Graduated authenticity

A pack's trust level is *stated, not implied*:

```
trusted-signed  producer signature valid AND key trusted in the registry       authenticated: true
signed          producer signature valid under the key the sidecar carries;     authenticated: false
                no registry given, so that key is NOT checked (integrity, not identity)
anchored        valid ledger chain (integrity/time) — an RFC 3161 token is      authenticated: false
                recorded and bound to the pack, not a tier
none            internal consistency only  →  rejected, cannot authenticate     authenticated: false
```

Rule (0.14.0, the same in the four verifiers):

- `authenticated` is true only for `trusted-signed`: a valid signature, the pack body matching `pack_sha3`, and a
  trust registry that binds this `signer_id` to this key and has not revoked it. `signer_id` is a label in the
  sidecar that the signature does not cover; only a registry binds it to the key. Until 0.13.0 `authenticated` was
  also true for the `signed` tier, i.e. for a signature by any key under any `signer_id` (measured 20/11/2026).
- Every record of a trust registry has the `action` `trust`, `rotate` or `revoke`; one with another value, or without it, is a
  broken store (0.18.0), as one with an unreadable `signer_id` or key already is: it may be a revocation that cannot be read.
  So is a `revoke` of a signer the registry does not know (0.18.0): it revokes nothing, and may be the name of a trusted signer
  written wrongly. `TrustRegistry.revoke` has always refused to write one.
- A trust registry given (`--trust-store`, `trust_store=`) asks for an identity, so it requires a signature: a pack
  with no signature sidecar, or with a signature whose algorithm this verifier cannot check, is a FAIL, as with
  `--require-signed`. Until 0.13.0 both were exit 0 with no `trusted-signer` layer (measured 20/11/2026).

A bare fabricated pack (no ledger, no signature) **cannot pass**. A signed pack whose signature this verifier cannot check
does not fall silently to `anchored`: a `sig_alg` that is a non-canonical spelling of a supported name (`"eD25519"`,
`"ed2 5519"`) is a **FAIL**; a genuinely unknown algorithm is a SKIP that says "signature present, algorithm unsupported,
not verified", in the signature layer and in the authenticity layer, and `--require-signed` (`require_signed=True`)
turns it, and a missing signature, into a FAIL (0.10.0, below).

## Quick start

```python
from omega_evidence import pack, signing, trust, verify_pack
from omega_evidence.ledger import Ledger

# 1. record events in a hash-chained ledger next to the pack
Ledger("pack.ledger.jsonl").append({"event": "something auditable"})

# 2. build a self-describing pack (honest_scope is mandatory)
p = pack.build_pack("my_evidence", {"payload": "..."},
                    "reference evidence; NOT a conformity assessment")
pack.write_pack("pack.json", p)

# 3. sign it and (optionally) timestamp it with a real TSA
ident = signing.Identity("acme-compliance")
pack.sign_pack("pack.json", ident)
pack.stamp_pack("pack.json", "http://tsa.izenpe.com")

# 4. record THIS pack's pack_sha3 in the ledger: the anchored tier binds the pack, not just "a ledger beside it"
pack.anchor_pack("pack.json", "pack.ledger.jsonl")

# 5. trust the producer's key, then verify — reaches trusted-signed
trust.TrustRegistry("trust.jsonl").trust("acme-compliance", ident.public_key_b64)
result = verify_pack("pack.json", trust_store="trust.jsonl")
assert result["valid"]
```

A GitHub artifact attestation (a sigstore bundle), checked offline:

```python
import json
from omega_evidence.interop import sigstore

# gh api repos/OWNER/REPO/attestations/sha256:DIGEST > attestation.json
with open("attestation.json", encoding="utf-8") as f:
    bundle = json.load(f)["attestations"][0]["bundle"]
r = sigstore.verify_bundle(bundle, artifact_sha256="DIGEST",          # or artifact=<the file's bytes>
                           tsa_ca_file="tsa_roots.pem",               # the TSA root(s) you trust
                           tsa_untrusted="tsa_untrusted.pem")         # the TSA leaf and intermediates
print(r["verified"], r["checks"], r["error"])
print(r["not_verified"])   # the chain to Fulcio / GitHub's CA, the identity, Rekor: NOT checked here

# with a trusted root the chain, the SCTs, the log entries and the identity are checked too (0.16.0). One line of
# `gh attestation trusted-root` (GitHub's or Sigstore's), or targets/trusted_root.json of sigstore/root-signing
with open("trusted_root.json", encoding="utf-8") as f:
    root = f.read()
r = sigstore.verify_bundle(bundle, artifact_sha256="DIGEST", trusted_root=root, identity={
    "san": "https://github.com/OWNER/REPO/.github/workflows/release.yml@refs/tags/v1.0.0",
    "issuer": "https://token.actions.githubusercontent.com"})
print(r["verified"], r["checks"], r["error"])
```

The TSA certificates are in the trusted root (`gh attestation trusted-root`, `timestampAuthorities`);
`tools/real_github_check.py` splits them into the two files. On 18 November 2026 this verified 25 of 25 real bundles
of 24 public repositories and refused the 25 altered copies (0.12.0 section below).

## Agent Audit Trail interop (draft -12 of 2026-12-11; reads -04 … -12)

Compared with the 2026 field (observability schemas, security-event schemas, EU AI Act Art. 12, which applies to
high-risk AI systems from 2 December 2027 for Annex III and 2 August 2028 for Annex I as amended by Regulation (EU)
2026/1744, in force since 27 July 2026): the requirement has
converged, the record has not. The Internet-Draft that proposes one is `draft-sharif-agent-audit-trail` (R. Sharif; an
individual draft, not an IETF standard; -00 of 29 March 2026, **-04 of 15 September 2026, expires 19 March 2027**;
the author has an IPR disclosure on the datatracker: reading, writing and verifying the format is what this module does).
**The current revision is -12** (11 December 2026, expires 14 June 2027; IETF datatracker, read on 18 December 2026:
"Agent Audit Trail: A Tamper-Evident Record Format for Autonomous AI Systems"). Until 0.16.0 this module implemented -04.

**Rule (written on 18 December 2026, before the code; released in 0.17.0): a chain is judged by ONE revision of the draft, and the verdict
names it.** The revision is the caller's (`verify_chain(revision="04" … "12")`, CLI `--revision`); else the one the
genesis record declares in `action_detail.draft_revision` (`"draft-sharif-agent-audit-trail-NN"` — the draft has no
revision marker, so this member is this module's own and its export writes it); else it is inferred with the draft's
mixed-revision rule (§3.1): no record carries `principal` → **-06**, with the warning "principal not recorded" and the
statement that what -07 … -12 require was NOT checked; otherwise -12. A revision outside the list, given or declared, is
a problem, never a guess. The result carries `revision` and `revision_basis`. What each revision adds (from the diff of
the nine texts -04 … -12 as published under https://www.ietf.org/archive/id/; the -12 text read has sha256
`c257ba2ec55eee727fa86b3b61728d70385050ddc08ac82939e1765d53209769`) and what this verifier does with it:

| from | the draft adds | `verify_chain` |
|---|---|---|
| -05 | OPTIONAL `sequence_number`; `prior_generation_tail`; heartbeat records and the genesis `heartbeat_interval_s`; JCS for the CSV `action_detail` (§10.4) | numbers: all records or none, an integer, 0 on the genesis, +1 (a deletion re-chained by hand is then a gap in the numbers); the tail only on a genesis, compared with `prior_tail_hash` when given, else "recorded, NOT verified" (`tail_signature` is never verified: the draft names neither its algorithm nor its encoding); a silence longer than `heartbeat_tolerance` × the cadence (default 2: the draft says "materially exceeds" and gives no number; 2 is what the author's corpus uses) is in `gaps` and `completeness` is `"gaps"`; `to_csv` writes JCS |
| -06 | a tombstone in a signed chain carries a new signature of the deleting authority; a chain without a close record is inconclusive (§6.3 step 10) | tombstones as before (this module already required it); `completeness` is `complete`, `inconclusive` or `gaps`, and `require_complete=True` makes anything but `complete` a problem; `anchored_head={"record_hash", "record_count"}` (§6.3 step 9c): the record at that position must hash to it |
| -07 | mandatory `principal` (`principal_type` human / organization / service / agent, `principal_id` a URI, `authority_ref` a string or null) | typed; a missing one is a problem. Two rules the text has had since -04 and 0.16.0 did not enforce are problems from this revision on, and not before (chains judged by -04 … -06 are judged as 0.16.0 judged them): `agent_version` is a Semantic Version 2.0.0 (§3.1), and `downgraded: true` appears only below L2 (§3.2; a warning before) |
| -08 | OPTIONAL `platform_attestation` (`format` ear / ar4si, `result`, `bound_value`, `status`, `attested_at`); `recording_mode: "hardware-attested"` | shape (`attested_at` a date that exists), and the BINDING: `bound_value` must be the hash of the record before it, an unbound one is a problem (§5.4). On a record that carries a `batch` the draft asks for the epoch `merkle_root`: that binding is a problem here, not a pass — a batch object is neither hashed nor signed (anyone can attach one naming any root), and the root of an epoch that holds the record would depend on `bound_value` itself (until 19 December 2026 the unreleased prototype compared `bound_value` with the root the batch named, and a replayed attestation passed next to a batch naming its value). The `result` — a signed JWT or CWT of a RATS Verifier — is recorded, NOT verified. On a genesis without a batch the draft defines no head to bind to: a warning says the attestation is not bound. In hardware-attested mode the attestation is accepted on any record (the draft: in the genesis; there it cannot be bound). |
| -09 | `Ed25519` as `sig_alg` | verified (over the 32-byte hash, like the others); its `signer_kid` is the RFC 7638 thumbprint with the members of RFC 8037 |
| -10 | at L2 and above: independent recording is a MUST (§5.2), `authority_ref` MUST NOT be null (§3.1). The draft's own change log has no "-09 to -10" entry: read from the diff | both are problems from -10 (before: a warning, and nothing) |
| -11 | completeness statements (§8.5: `scope`, `as_of`, `record_count`, `set_digest`) | typed, and recomputed when the scope is exactly this session (`{"session_ids": [the session]}`) over the records chained before the statement (declared reading: a record chained after it was produced after it, whatever its millisecond); when the digest differs, the count matches and records of the set are tombstones (§9.3: deleted after the statement — the leaf of §6.4 is over the whole record and the draft gives no rule to recompute it), the statement is reported as NOT checkable in a warning, with `checked: false` and the number of tombstones, and is not a problem: a lawful deletion does not make the chain invalid, and a statement that does not verify proves no absence; for any other scope the statement is typed and reported as "NOT checked here" — `completeness_set(statement, records)` recomputes it from the custodian's records (the draft orders them by timestamp and `prev_hash`, which leaves two genesis records of the same instant without an order: here the leaf hash decides, so the digest does not depend on the order the records are given in) |
| -12 | the JCS numeric profile (§6.1: a verifier "MUST NOT silently coerce" a number outside it); the close record's summary fields are protected only if signed or anchored (§8.3) | an integer outside ±(2^53−1) is a problem (through -11: the warning of 0.13.0); any other number outside the profile is named in a warning and hashed with the one serialisation RFC 8785 gives it — declared reading: the draft's own fields (`risk_score`, `confidence`) are non-integers, so they are not refused; a close record neither signed (with a signature verified here) nor anchored gives `close_summary_protected: false` and a warning; completeness is never inferred from `record_count` |

**Where a name the draft does not define is reported.** At the top level of a record (also a field of a
later revision than the one the chain is judged by) it is in `unknown_fields` and in a warning: hashed and chained, not
checked. Inside `principal`, `platform_attestation` and `prior_generation_tail` it is named in a warning; in the `scope`
of a completeness statement it is a problem (the scope decides what is counted). Inside `action_detail` (the draft
leaves it open to the implementation, reserving only the `aat_` prefix, which is refused) and inside `batch` a member
the draft does not define is hashed and chained WITHOUT being named — measured on 19 December 2026. The export writes none.

**Two readings, declared.** `strict=True` (the default) is what this module has always applied; `strict=False` (CLI
`--draft-reading`) is the draft's minimum as its author's conformance corpus reads it: a hybrid record whose
`signature_classical` fails is accepted on its ML-DSA-65 signature with a warning (§6.2 MAY), a `delegation` below L2
without `trust_assignment` is a warning, a chain shorter than the anchored head is `gaps` and not a problem.

**The export.** `from_omega(..., principal={...})` writes the -12 form: `principal` (declared by the caller, as
`trust_level` is — an omega record does not say on whose authority the agent acted, and it is never invented), a
Semantic Version, `sequence_number`, `draft_revision` on the genesis, and at L2 and above a `recording_component` and a
non-null `authority_ref`; without what the form needs the export is refused. `revision="04"` writes the form of
0.8.0–0.16.0. **A change for callers: `from_omega` without `principal` (or with an `agent_version` that is not a Semantic
Version, or at L2 and above without `recording_component`) now raises; pass `revision="04"` for the old form.**

**Chains already written (the -04 form).** Measured on 19 December 2026 against v0.16.0 (same inputs, the two trees in
two processes, ES256 signed with the same deterministic nonce in both so that bytes compare): 240 exports with
`revision="04"` (two ledgers; five trust levels; unsigned and ES256; with and without close, recording component and
session ids; two agent versions) are byte for byte the ones of 0.16.0, and the 80 combinations 0.16.0 refuses are
refused with the same message; of 1,476 chains (36 written by 0.16.0, signed and unsigned, and 40 seeded mutations of
each) the 1,235 whose mutation adds nothing of -05 … -12 have the same `ok` and the same problems in both, and here one
more warning (the inferred revision), two when a record carries a top-level member the draft does not define (113 of
them: that member is now named, below); the other 241 carry a field or an event of a later revision (`sequence_number`, `principal`, `platform_attestation`,
`prior_generation_tail`, `heartbeat`, `completeness_statement`; in the genesis `action_detail` also
`heartbeat_interval_s` and `draft_revision`), which 0.16.0 hashed without checking or refused as
out of vocabulary and this version checks. Two more changes: `from_jsonl` refuses an empty line inside a file and more
than one final line end (§10.1; a leading BOM is read over and the CLI says so), and the CSV `action_detail` is JCS —
characters above U+007F are written as themselves, so a CSV written by 0.16.0 differs in those cells.

**The author's conformance corpus** (`razashariff/aat-conformance`, commit `c8e3d94` of 1 November 2026, written for
-09: 184 vectors, 182 normative; named in Appendix E of -12). Measured on 18 December 2026 with
`tools/aat_conformance.py`, an adapter written from the corpus README and its `context.json` files without reading the
corpus's own verifier: this version at `--revision 09` with the draft reading 182 of 182, with the
strict reading 178 (the four declared above: vectors 010, 012, 167, 184); at -12 (and with no `--revision`: every vector
carries `principal`), 169 — thirteen vectors written for -09 have a null `authority_ref` at L2 or above, non-conforming
since -10 — and 166 with the strict reading, which is what `verify_chain` applies when nothing is passed. v0.16.0, whose
`verify_chain` has none of these options, was measured with an adapter of its own (same key set, completeness read
from its "no session close" warning): 148 of 182. A verifier that accepts everything scores 37 of 182 on this bench. The author's verifier gives 182 of 182 on its
own corpus. No file of the corpus is in this repository (its code is BUSL-1.1; its README lets vectors, keys and notes
be used to test any implementation); `tests/test_aat12_20261218.py` runs it when `OE_AAT_CONFORMANCE` names a clone at
that commit. The six example records of Appendix A of -12 are not a verifiable chain (the text says the hashes are
truncated; besides, `session_id` is not a UUID): read, not usable as vectors.
Other implementations found on 18 December 2026: `aat-mcp` 0.1.0 (PyPI, Apache-2.0, declares -06), run on the same
bench on 19 December 2026 through an adapter that maps its accept to complete / no Merkle (it judges neither): 70 of
182 (92 chains to reject accepted, 8 valid ones rejected, 12 accepted with another completeness; how much of that is
the distance between -06 and -09 was not separated); `cyl-castillo/agent-console` (exports -08) was NOT compared.

**Not checked, at any revision:** the result of a platform attestation; `tail_signature`; a completeness statement
whose scope is wider than the session; the deployment facts of §5.2 (which OS principal holds the recorder's key);
§4.3. The draft is an individual Internet-Draft and may change again.

`omega_evidence.interop.aat` exports an `AgentEvidenceLog` ledger as AAT chains — one chain per
session, opened by a synthesised (and so labelled) genesis record and, on request, closed by a `session_end` record with
the draft's `session_hash` — and verifies any AAT chain offline, fail-closed: chain (`prev_hash` = SHA-256 over the JCS
of the previous record), vocabularies, UUID v4 identifiers, UTC monotonic timestamps, **`record_phase`** and the §4.2
pre-execution rules, the §7 REQUIRED `action_detail` fields per action type, recording independence (§5), the §5.3
fail-safe trust level, nonces, tombstones (§9.3), size bounds, the §13 rule that a decision may be called `reproducible`
only with a closed attestation, and every signature present: **ES256** (P-256, IEEE P1363), **ML-DSA-65** (FIPS 204,
empty context, through `cryptography` ≥ 48) and the **hybrid** mode, each key resolved by its `signer_kid` — the RFC 7638
JWK thumbprint for P-256 (checked against jwcrypto 1.6.1) and the AKP thumbprint of RFC 9964 §6 (May 2026, formerly
draft-ietf-cose-dilithium-11) for ML-DSA-65 (reproduces the `kid` of the ML-DSA-65 JWK example in RFC 9964 Appendix A;
the same `pub` and `kid` as in the -11 draft, compared byte for byte on 17 November 2026). Optional §6.4 **Merkle batch anchoring** builds RFC 6962 epochs with
audit paths (roots and paths identical to cryptovalid's implementation for 1…20 leaves) and anchors the root with an
RFC 3161 token (verified only against a trust anchor, never green without one). Exports: JSONL (§10.1, the JCS form, so
the file re-reads to the same hashes) and CSV (§10.3, lossy, declared).

Six independent review rounds (19 September 2026; the dossier lists every finding;
every guard is asserted by its own message in the tests and ablated) found and we fixed, each re-measured — round 1: a **forged tombstone** (`tombstone_hash` := the next record's public `prev_hash`, stale signature kept)
made any signed record disappear with `ok: true` — the draft's §9.3 "retains the signature field" is exactly that hole,
so this module DEVIATES: a tombstone is signed anew by the deleting authority (`tombstone(..., key=)`) and verified like
any record, an unsigned tombstone passes only in an unsigned chain and is reported; hostile inputs crashed the verifier
(invalid calendar dates that match the RFC 3339 regex, lone surrogates and NaN in signed records, 600-deep nesting,
list-valued `action_type`) — all problems now, never exceptions; independent recording was not required to be signed
(§5.2 MUST) and was keyed on the genesis SHOULD field rather than on `recording_component` itself; a signed record without
`signer_kid` (§3.3 MUST) was accepted through the -03 fallback — now `allow_legacy_03=True` is explicit; `verify_epochs`
claimed a `leaf_count` check it did not do (now: index bound, index proven by the audit path, incomplete epochs
reported, complete epochs rebuilt); non-UTC offsets (a SHOULD) were refused; booleans passed as numbers in the §13.8
margin rule; truncation of a signed chain to a valid prefix was silent (now a warning, and stated as undetectable
without the close or an anchor). Round 2 added: with `keys` given, an unsigned record is a problem (a signed prefix
with an unsigned continuation is a rewrite — round 1 had left that open for the `keys` path); the -03 fallback never
applies to an independent recorder; `recording_component` equal to the agent is not independence; `verify_epochs`
survives hostile anchors and records (non-objects, unhashable ids, NaN, deep nesting), refuses conflicting anchors for
one epoch and reports anchors no record accounts for; integers beyond the double range are "not canonicalizable"
instead of an `OverflowError`; the export refuses a missing session, an outcome the runtime never writes, a duplicate
record identity, a backdated close and a `recording_component` equal to the agent; leap seconds and 7-9 digit fractions
parse. Round 3 added: one agent per chain (`agent_id` is checked against the genesis, the export refuses two agents in
one session); with `agent_kid`, a self-recorded record signed by another key in the key set is a problem (§6.3 step 3a
— a key rotation mid-session needs a new session); `leaf_count` is mandatory in an epoch anchor (an anchor without it
would hide a dropped record); every format check uses fullmatch (a trailing newline is not a digest); fractional seconds
of any length parse on Python 3.9-3.13; the synthesised close never claims `task_complete` (`trigger: "export"`,
`close_basis`); §13 fields on a non-decision record are a problem; an L2+ session recorded by the agent itself is a
warning (§5.2 SHOULD). Also declared: an agent whose key is compromised can tombstone its own self-recorded records with a
valid signature — only an independent recorder or an anchored epoch reveals it. Round 4 added: independence is decided
for the whole session (genesis `recording_mode`, or any record naming a recording component other than the agent) and
required of every record, tombstones and appended tails included — a record cannot opt out by omitting the field; one
recorder per session; a whole epoch missing from the chain is a problem under `require_complete` (an attacker cuts on
an epoch boundary); a record's `external_timestamp` is verified over the record's own digest only — a token over some
Merkle root never counts for a record (adding the token changes the record's leaf hash, so no inclusion proof can bind
the two: epoch-root tokens live in the epoch anchor); audit paths are built bottom-up (O(n log n), 4 000 records in
well under a second instead of quadratic); `anchor_epoch` refuses integers outside ±(2^53−1) like every export (until
0.9.1 the AAT export alone let exactly ±2^53 through: see the 0.10.0 notes); uppercase or
braced session ids are the same session; `keys={}` still means every record must be signed; a tombstone's `deleted_at`
before the record's own timestamp is a problem. Not checked and stated: §4.3 (a pre-execution record before every
state-changing action of a high-risk system) — which actions change state is not in the record; `time_verified` in
`verify_epochs` is the only green about time, `ok` is about structure. Round 5 added: a key-set entry whose `kid` is not
the RFC 7638 / AKP thumbprint of its key is rejected (a mislabelled or poisoned map cannot pass a key off as the agent's
or the recorder's); ES256 signatures are emitted in low-S form and a high-S signature is reported as malleable — the
`(r, n−s)` twin verifies, so an outsider can change a signed record's HASH (never its content; the draft mandates no
low-S, reported to the author); §13 field names inside the `action_detail` of a non-decision record are preserved as
unknown fields with a warning (the draft reserves only `aat_`), at the record's top level they are a problem;
`environment_attestation` must be base64 or a URI; `inclusion_proof` is OPTIONAL — a complete epoch rebuilds without them;
a CSV cell that would start a spreadsheet formula is prefixed with `'` (the CSV is never the record); a leap second, an
empty `agent_version` and a negative `margin_epsilon` are refused. Round 6 added: epoch membership is decided by the leaf
hash, not by `record_id` (a copied record with altered content is not a member); an RFC 3161 anchoring that fails raises
instead of returning an unanchored anchor, and an anchor declaring a TSA without a token is malformed; the exported
`record_phase_basis` says what is true — the phase is DERIVED from the omega outcome, the omega library gates nothing — and an
omega entry whose decision and outcome contradict each other (`consistent: false`) is refused; a tombstone of a tombstone
keeps the original record's hash; **who may delete is pinned**: in a self-recorded session a tombstone must be signed by
the agent (`agent_kid`) or by one of `tombstone_kids`, any other key in the key set is a problem, and without either the
signer is named in a warning; the synthesised close states `session_outcome: "unknown"` (its `outcome` is that of the
close action, declared — the draft's synthetic close for orphaned sessions describes a crash a monitor detected, which an
export cannot claim either); `1e999` in a JSONL is refused as non-finite, the `--epochs` file cannot crash the CLI, an
unparsable `pubkey_pem` or a non-dict `keys` is reported in `keys_rejected`; every guard of rounds 1-6 is now asserted by
its own message in the tests, on chains re-linked and re-signed so that neither `prev_hash` nor the signature masks it.

**0.8.1 (20 September 2026) — round 7**, run after 0.8.0 shipped and applied the same day: the **recorder of an
independent session is pinned** (`recorder_kid`, or the first signing key of the session), so a deleting-only key or any
other non-agent key in the key set can no longer rewrite the tail of an independent session with `ok: true` (0.8.0's "who
may delete is pinned" held only for self-recorded sessions — corrected, measured); the -03 fallback key is judged by its
thumbprint like any other, so `agent_kid` and the deleting authorities also bind legacy records; a tombstone whose
`signer_kid_classical` is not a string is a verdict, not a `TypeError`; `tombstone_kids` is type-checked; a tombstoned session
close is refused like a tombstoned genesis (a deleted close would reopen the chain to appends); `tool_response.parent_call_id`
must name an earlier `tool_call` of the session; the RFC 6962 comparison with cryptovalid is vendored as 20 root/path
vectors in `tests/fixtures/`, so it reproduces in any clone. **Round 8** (the last, its findings applied and re-measured
without a further round): a tombstoned close followed by appends was refused only while the tombstone was still the last
record — and 0.8.1's `original_event` guard could be written by the deleter ("pause" on a deleted close reopened the
chain: found by the same round, measured against the shipped 0.8.1). **0.8.2** closes it the only way that does not trust
the deleter: **no lifecycle record is ever tombstoned** (`tombstone()` raises; a chain carrying one is refused anywhere;
lifecycle records carry no erasable content, §9.3 exists for content), and a tombstone as the LAST record is a problem
(its `tombstone_hash` is bound to nothing). Also from round 8: a self-recorded session without `agent_kid` pins the genesis
signer as the agent (warning), so a second key in the key set cannot rewrite the tail without a problem; the PRIMARY
signer (`signer_kid`) is what every pin is compared with — a hybrid record whose classical half is the agent's key while
the primary is foreign is not the agent's; re-tombstoning keeps the ORIGINAL record's signature as evidence and lists the
deleters' signatures; the export verifies its own chains with the keys it just used before returning them, and refuses an
omega `agent_id` that cannot become a URI or a non-string `human_approver`; `inference_config` and `environment` values
are typed for the §13.6 closure.

Corrections to 0.7.0 (measured, not softened): 0.7.0 implemented -00 and its exports **violated the draft's REQUIRED
per-action `action_detail` fields** (`tool_name`, `parameters_hash`, `decision_type` were not emitted; the verifier did
not check them) — fixed and enforced; -00 chains have no `record_phase` and are refused with an explicit reason
(re-export them). Declared choices where the draft is silent (also reported to the author): §13 fields accepted at the
record top level or in `action_detail`; a record's `external_timestamp` token is checked over
SHA-256(JCS(record without external_timestamp, signature-value fields and batch)); epoch tokens live in a separate
epoch anchor (a token computed after the epoch is built cannot sit inside an already-chained record — only `batch` is
detached); a hybrid record whose classical signature fails is a problem. Declared limits: the mapping from omega
records is lossy and derives only what the record carries (`tool_call` and `decision`; other action types raise);
identifiers are UUID v4-format values derived deterministically from the omega digests (RFC 9562 reserves v4 for random
generation); `trust_level` is what the caller declares; AAT chains are verified by the Python module only (the Go/Java/JS
verifiers cover packs); the draft may change again.

```python
from omega_evidence.interop import aat
chains = aat.from_omega(list(log._ledger.entries()), agent_version="1.2.3", trust_level="L1",
                        principal={"principal_type": "human", "principal_id": "urn:user:alice", "authority_ref": None},
                        private_key_pem=p256_priv, pq_signer=mldsa_signer, close=True)     # -12 form, hybrid-signed, closed
for session_id, chain in chains.items():
    kid = aat.p256_thumbprint(p256_pub); pkid = aat.mldsa65_thumbprint(pq_pub_raw)
    aat.verify_chain(chain, keys={kid: p256_pub, pkid: pq_pub_raw})          # {"ok": True, "hybrid_verified": N, ...}
    anchor = aat.anchor_epoch(chain, tsa_url="https://freetsa.org/tsr")        # RFC 6962 epoch + RFC 3161 over the root
    aat.verify_epochs(chain, [anchor], tsa_ca_file="freetsa-cacert.pem")
```

```
python -m omega_evidence.interop.aat verify chain.jsonl --key <kid>=agent.pem --key <pkid>=agent.pq.pub --epochs epochs.json --require-signatures
```

The competitor table with the primary sources of 19 September 2026 (OpenTelemetry GenAI semantic conventions, OCSF
1.9.0, RFC 5848) is in the 0.8.0 release dossier: none of them carries a hash chain, a signature or a pre-execution
phase for agent records — they are observability and security-event schemas, not evidence formats.

## Independent verifiers (Go, Java, Node) and the differential oracle

### The absence side of the verdict

A check that could not run is not a finding about the pack. The **CLI** reports three verdicts, with a total order
`FAIL > NOT_ASSESSED > PASS` (the library returns `valid` and `assessed`; `verdict` is the CLI's rendering of the pair):

| `verdict` | exit | meaning |
|---|---|---|
| `PASS` | 0 | every layer that ran passed |
| `FAIL` | 1 | at least one layer was checked and is adverse |
| `NOT_ASSESSED` | 77 | nothing adverse was found, and a required check could not run on this host — or the verifier itself failed (layer `internal`, see *0.9.1* below) |
| any of the three, not delivered | 74 | a verdict was computed but its receipt could not be written whole — stdout full (ENOSPC), its reader gone (EPIPE), stdout closed, a file that took only part of it (a short write, then EFBIG or ENOSPC) — whatever the verdict was; one line `receipt not written: <reason>` on stderr (0.11.3) |

Exit 74 (sysexits `EX_IOERR`, since 0.11.3) is the same in the four pack CLIs and in `python -m omega_evidence.interop.aat
verify|csv`, so an exit of 0 also means the receipt reached stdout whole — with `python -u` / `PYTHONUNBUFFERED` too, and on
a stdout that is non-blocking: a full one is waited for, as a blocking write waits (a slow reader does not lose the receipt;
one that goes away does, and that is 74). A limit of two runtimes, not of the code: with
stdout closed at start (`>&-`), Node and Go reopen fd 1 on `/dev/null` before the program runs, so for them `>&-` is
`>/dev/null` — the program cannot see it and the exit stays the verdict's. Python sees the closed descriptor and exits 74;
the JVM opens one of its own files read-only on the free fd 1 (measured: `lib/modules` on JDK 27), so Java's write fails
(EBADF) and the exit is 74 too. A usage error is exit 2 with its message on stderr, also when stderr is full, closed or its
reader gone (nothing goes to stdout); the AAT CLI's `-h` prints the help as its output, so a help not written whole is 74.
Measured for the Python CLIs on Linux, macOS and Windows since 0.14.1 (the CI's test matrix; Node, Go and Java on Linux).
On Windows `select` waits on sockets only: a full non-blocking stdout is waited for there by a 10 ms sleep and another
try, measured on Python 3.12 to 3.14. Not covered: Windows with Python 3.9 to 3.11, where a full non-blocking pipe answers
a write with ENOSPC (measured), which no writer can tell from a full disk, so it is exit 74; a short write to a file on
Windows, which has no file-size limit (on a full FAT volume a file with room left in its cluster took 0 bytes).

This holds whether the check was **required or optional**. Measured 24/09/2026: with the PQ layer optional and a
co-signature present but unverifiable here, a runtime without the backend used to answer `PASS` / exit 0 on the very
pack a capable runtime rejects with `FAIL` / exit 1 — an absence turning into a pass, which is the fail-open half of
the same defect. A present layer this runtime cannot read now marks the run `NOT_ASSESSED` even when it is optional,
so exit 0 means "checked, and nothing adverse", never "did not look". A layer that is genuinely absent from the pack
changes nothing: there was nothing to read.

Whether the artifact is well-formed is judged before the backend is probed, because that needs no backend: a
required co-signature of a known algorithm that is not strict base64 is a `FAIL` on every runtime, capable or not.

`valid` stays false under `NOT_ASSESSED` (fail-closed: a check that did not run is never a pass), and a layer carries
`assessed: false` when it failed only because this runtime lacks the capability — today, a known PQ algorithm with no
backend registered here. An **unknown** algorithm name stays a judgment: it can never be pq-protected. An absence
never hides a finding: one adverse layer beside a missing backend still gives `FAIL`.

Measured 24/09/2026, the same `OeVerify.java` on the same signed pack with `-require-pq`: on JDK 17, which has no
ML-DSA, `NOT_ASSESSED` / exit 77; on JDK 27, which has it, `FAIL` / exit 1 — because there the co-signature really is
invalid. Before this change both answered `FAIL`, and the first of the two was declaring a defect it had not checked.

All four verifiers carry the same split, and agree on it (measured on one signed pack with `--require-pq`):

| `pq_sig_alg` | Python | Node | Java 27 | Go 1.27 |
|---|---|---|---|---|
| `slh-dsa-sha2-128s` — known to the project, no backend in any of these runtimes | `NOT_ASSESSED` / 77 | `NOT_ASSESSED` / 77 | `NOT_ASSESSED` / 77 | `NOT_ASSESSED` / 77 |
| an unknown name — never pq-protected, so a judgment | `FAIL` / 1 | `FAIL` / 1 | `FAIL` / 1 | `FAIL` / 1 |
| `ml-dsa-65` with a backend present — the co-signature is really invalid | `FAIL` / 1 | `FAIL` / 1 | `FAIL` / 1 | `FAIL` / 1 |



`verifiers/` holds three stdlib-only re-implementations of the pack verifier — Go (`verifiers/go`, `crypto/mldsa`
for ML-DSA-65 with Go ≥ 1.27), Java (`verifiers/java/OeVerify.java`, JDK 24+ for ML-DSA-65, single file) and Node
(`verifiers/js/oeverify.mjs`: Ed25519, SHA3 and — since 0.8.0 — **ML-DSA-65 through the Node build's OpenSSL ≥ 3.5**,
feature-detected: the raw key is wrapped in a SubjectPublicKeyInfo and checked with `crypto.verify`, measured on Node
24.21.0 and 22.23.2; on an older OpenSSL the layer is reported present-but-unverified, never true) — plus
`verifiers/differential_oracle.py`, which builds packs, sidecars, ledgers and trust registries with the toolkit and
demands the same `(verdict, pq_protected, authenticated)` from Python, Go, Java and Node on every case — except from
a verifier that answers `NOT_ASSESSED`, which is neither agreement nor disagreement and is reported with its own
denominator (24/09/2026: counting it as agreement is how a shared incapacity used to read as consensus) — (tampered
packs, lenient base64, uppercase digests, unknown or non-string algorithms, classical algorithm declared as PQ,
overclaimed or missing `honest_scope`, duplicate keys, floats, nesting beyond 512, lone surrogates, non-UTF-8,
empty / unrelated / tampered / float ledgers, rotated and revoked signers, stripped / foreign / invalid post-quantum
layers, and — since 0.8.3 — an own `__proto__` key added without rehashing, a raw non-UTF-8 byte where U+FFFD was hashed,
a raw byte in a ledger key, a ledger line that is not an object): 0 disagreements on 86 pack cases plus 17 CLI-grammar cases
with 4 verifiers (21 September 2026); the hostile pack cases are anchored with the hash a lenient verifier would accept,
so the named layer decides (except `non-utf8` and `ledger-raw-byte-in-key`, which only detect a crash — a lossy decoder fails them on the hash anyway; the lossy-decoder cases are the two `…-hashed-as-fffd`); the signed-sidecar shape cases are anchored too, so a layer SKIP and a layer FAIL give different verdicts; on a Node without ML-DSA the two Node divergences are declared, not hidden. None of the four verifies the RFC 3161 token inside the
pack verdict: `verify_pack` checks the sidecar's shape and its digest→pack binding and reports the layer as SKIP with the
reason (round 6: the earlier sentence "verified by the Python reference only" was not true of the code — no trust
anchor reaches `verify_pack`); the cryptographic check exists as `timestamp.verify(tsr_b64, digest, ca_file=<TSA roots>)`
for the operator. What needs no trust anchor is judged (0.14.0, the same rule and text in the four): `tsr_b64` must be
canonical standard base64 (RFC 4648 §4, re-encoding gives the same text) of exactly one DER SEQUENCE (tag 0x30, a
definite length in its shortest form of at most four octets, nothing after it — a TimeStampResp is one), and
`validation_material`, when present, is closed: `available` (boolean); `note` (string); `tsa_transport` (`http` or
`https`); with `available: false` nothing else; with `available: true` also `certs_der_b64` (array of canonical base64
DER SEQUENCEs), `cert_count` (integer, the length of `certs_der_b64`), `subjects` and `crl_distribution_points` (arrays
of strings), and optionally `crls_b64` (array of `{url, crl_b64, bytes}` with `bytes` the decoded length, or `{url,
error}`), `crl_fetch` (`{fetched: boolean, reason?: string, chain_certificates?: integer >= 0}`) and `token_verified`
(true, false or null) — the members `timestamp.extract_validation_material` and `pack.stamp_pack` wrote in every release
from 0.5.0 to 0.13.0. Anything else is a FAIL of the timestamp layer, `malformed sidecar: …`. The ledger profile is the cryptovalid one, so cryptovalid's five verifiers also
accept omega-evidence ledgers unchanged (measured 16/09/2026).

From JavaScript, `verifyPack(path, options)` takes the options `ledger`, `trustStore`, `expectPQ`, `requirePQ` and `requireSigned`.
An option of another name, or options that are not an object, is the caller's error and throws a `TypeError` that names it (0.18.0): it is
never a receipt.

```
go run ./verifiers/go/cmd/oeverify -trust-store trust.jsonl -require-pq pack.json
java verifiers/java/OeVerify.java pack.json -expect-pq-key <b64>
node verifiers/js/oeverify.mjs pack.json --ledger pack.ledger.jsonl
python -m omega_evidence pack.json --trust-store trust.jsonl --require-pq
python -m omega_evidence pack.json --require-signed     # 0.10.0: a missing or unverifiable producer signature is FAIL (the four CLIs)
```

## What this toolkit is not

This toolkit produces **firm-side, verifiable evidence** and open standards. It
is **not** a conformity-assessment body, not a notified body, not a QTSP, not a
CA/PKI, not the official CSIRT/ENISA or TRACES channel, and not legal advice.
The trust registry is TOFU: it proves a key was decided to be trusted and
prevents silent key-swap, not the legal identity of the holder.
Material signed by others: `interop.dsse` and `interop.sigstore` check a signature with the key the caller gives or
the certificate the bundle carries, and RFC 3161 tokens against the caller's anchors. A DSSE envelope of more than 100
signatures is refused before any is checked (0.18.0; DSSE v1.0.2 sets no limit). Without `trusted_root` they do not
build the certificate's chain to Fulcio or to GitHub's CA, do not read the identity in it, do not verify Rekor entries and
do not apply the `validFor` window a trusted root gives each timestamp authority; every result of `verify_bundle` lists
this under `not_verified`. With `trusted_root` (0.16.0) `verify_bundle` checks them; the trusted root is read as the caller
gave it: fetching it through TUF, and keeping it fresh, stays with the caller or with a sigstore client.
An attestation whose statement is in-toto v0.1 is refused, not verified: npm's publish attestations are of this kind (npm's
SLSA v1 provenance is not).

## Standards

RFC 3161 (timestamping, optional `openssl`; the TSA certificate chain is checked now unless the caller names an
instant or asks for the token's genTime, and the result says which); DSSE v1.0.2 and in-toto Statement v1
(`interop.dsse`); sigstore bundle, protobuf-specs v0.5.2 (`interop.sigstore`: signature, artifact and RFC 3161
tokens; since 0.16.0, with the caller's trusted root, the Sigstore Client Spec §4.2–4.4: RFC 5280 path at the verified
time, SCTs and Merkle proofs of RFC 6962 / RFC 9162, C2SP signed-note and tlog-checkpoint, Rekor v1 and v2 entries); RFC 4998 / eIDAS LTA renewal *semantics*
(`preservation`: long-term evidence records renewed across hash and timestamp aging, verifiable
offline, tested — in a JSON form of its own; the ASN.1 form of RFC 4998 is `evidence_record`, since 0.19.0; since 0.17.0 `preservation.renewal_calendar(record,
year)` says by which year the last time-stamp must be renewed — it reads the signature algorithms of the token and of
the certificates the token carries (not those of the trust anchor, and without verifying the token: the answer carries
`token_verified: false` in every branch, and a token that only names a post-quantum algorithm reads as acceptable — use
it on a record `verify_evidence_record` has accepted) and dates them with
the registry of omega-nucleo-comune 0.11.2, copied unmodified into `omega_evidence/_nucleo` by
`nucleo_sync.py` (NIST IR 8547, final, October 2026, Table 2: ECDSA, EdDSA and RSA signatures deprecated after 2030,
disallowed after 2035; ML-DSA and SLH-DSA have no end year) — a schedule, not a forecast; an algorithm the registry has
no name for, and a time that is only asserted, are `due`); Ed25519 with an optional post-quantum
co-signature — since 0.7.0 **ML-DSA-65 (FIPS 204)** built in through `cryptography` ≥ 48, SLH-DSA (FIPS 205)
through an external liboqs backend; any PQ scheme is admitted only by a known-answer-test gate (the built-in
ML-DSA backend must pass the NIST ACVP sigVer vectors shipped in `pqbackends/vectors/` before it is registered) —
no home-grown PQ crypto; SD-JWT (RFC 9901) issue/verify, and since 0.12.0 the issuer JWS of an SD-JWT VC: `typ`
"dc+sd-jwt" (draft-ietf-oauth-sd-jwt-vc-28 §2.2.1, compared as RFC 7515 §4.1.9 says) and ES256 on P-256 (RFC 7518
§3.4; OpenID4VC High Assurance Interoperability Profile 1.0, Final, 24 December 2025, §7: issuers, verifiers and
wallets MUST at least support ES256 to validate the objects that section lists, for a verifier the presentation's
signature, such as the KB-JWT of an SD-JWT VC, and status information) besides EdDSA/Ed25519, each algorithm bound to
one curve (RFC 9864), and the Key
Binding JWT of an SD-JWT+KB (RFC 9901 §7.3: holder key from `cnf.jwk`, `typ` "kb+jwt", signature, `iat` window, `aud`
and `nonce` given by the caller, `sd_hash`), required whenever the credential carries `cnf` as HAIP 1.0 §6.1.1.1 asks,
unless the caller's policy says otherwise. The claims SD-JWT VC -28 §2.2.2.3 keeps out of Disclosures (`iss`, `nbf`,
`exp`, `cnf`, `vct`, `vct#integrity`, `aka_vcts`, `status`, and their subclaims) are refused in a presented Disclosure,
and `issue()` does not write one; a Disclosure the holder withholds is invisible to any verifier, so with a credential
from an issuer that put `cnf` or `exp` in one, only `require_key_binding=True`, or `expected_aud` / `expected_nonce`
given (0.14.0), makes Key Binding certain.
The issuer key is the one the caller supplies or, since 0.16.0, the one of the `x5c` header, whose chain HAIP 1.0 §6.1.1
requires: `verify(token, x5c_trust_anchors="ca.pem")` checks it with `openssl` up to a CA certificate of the caller's file.
Not covered: revocation of those certificates, the SD-JWT VC claims `vct` and `status`, and eIDAS
qualification. So this is not a complete EUDI / HAIP verifier. PII-free by design
(salted per-record digests, no linkability).

**Qualified time stamps.** A qualified electronic time stamp enjoys the presumption of the accuracy of its date and
time and of the integrity of the data it is bound to (eIDAS, Regulation (EU) No 910/2014, Art. 41(2)). A token the TSA
declares qualified contains one non-critical qcStatements extension with the statement `esi4-qtstStatement-1`
(Commission Implementing Regulation (EU) 2025/1929, Annex, adaptation of ETSI EN 319 422 clause 9.1; in force since
20 October 2025), and the TSA is listed as qualified for time stamps on the EU Trusted List. `timestamp.verify` checks
neither: it verifies a token against the trust anchors the caller gives and never calls it qualified.

## Hybrid post-quantum packs (0.7.0)

The same profile as cryptovalid 0.13.0, so the same rules and verifiers apply: the ML-DSA-65 co-signature is pure
ML-DSA with the **empty context string** over the UTF-8 bytes of the pack's `pack_sha3` hex string (the very bytes
the Ed25519 sidecar signs), 3309-byte signature and 1952-byte key in strict base64. The empty context is a measured
choice (16/09/2026): the JDK 24-27 built-in ML-DSA provider has no context API (JDK 27 GA 2026-09-15) and an AWS
KMS `ML_DSA_SHAKE_256` / `MessageType RAW` signature verifies with the empty context (measured against a real
KMS key; the Sign API has no context parameter) — a context would have locked Java verifiers and HSM signing
out; the PQ key MUST therefore be dedicated to this profile.

```python
from omega_evidence import pack, signing, trust, verify_pack
from omega_evidence.pqbackends import mldsa
idt = signing.Identity("acme")
pack.sign_pack("p.json", idt)                                # classical sidecar first (hybrid = both)
pq = mldsa.MlDsaFileSigner.keygen("acme.pq")                 # or mldsa.AwsKmsMlDsaSigner("<key id>", region=...)
pack.pq_cosign("p.json", mldsa.MlDsaFileSigner("acme.pq"))   # self-verified against the declared key
trust.TrustRegistry("trust.jsonl").trust("acme", idt.public_key_b64, pq_pubkey=pq["public_key_b64"])  # pin BOTH
verify_pack("p.json", trust_store="trust.jsonl", require_pq=True)["pq_protected"]     # True
```

`pq_protected` is a tri-state: **true** only when a registered backend verifies the co-signature AND the key is
the one the relying party pinned (`expected_pq_public_key_b64`, or the signer's `pq_pubkey` in the trust
registry, and only when the classical key that signed is the registered one) and the classical signature holds;
**null** when a layer is present but unpinned or not verifiable on this host and nothing required it; **false**
when absent, foreign, malformed or invalid — and also when the layer was required (`require_pq`, or a pinned key)
and could not be confirmed: a required layer that is stripped, foreign or unverifiable is a FAIL, never null. A
downgrade to Ed25519-only is refused by the relying party's requirement, not by the file. `authenticated` is
true only for the `trusted-signed` tier (0.14.0; until 0.13.0, without a trust store, it said only that the producer
signature verifies with the key in the sidecar): never for a signer the given trust store revokes or does not trust,
never without a trust store, nor when the body no longer matches `pack_sha3` (a signed identity over
content that was changed afterwards is not authenticated content). Re-establishing a revoked signer with `rotate` must
decide its post-quantum key explicitly (`pq_pubkey=<new>` or `drop_pq=True`). The PQ private key lives on disk (PKCS#8, 0600) or in **AWS KMS**
(`KeySpec ML_DSA_65`, `ML_DSA_SHAKE_256`, `MessageType RAW`; the Sign response's KeyId must match the key whose
public key was read). Rotating the classical key (`rotate`) keeps the pinned PQ key unless a new one is given or
`drop_pq=True`. Without `cryptography` ≥ 48 (ML-DSA on the OpenSSL 3.5 wheels since 48.0.0; the backend is
registered only after the NIST ACVP known-answer gate, which includes two empty-context signatures through the
very function registered) the layer is reported present-but-unverifiable (never a pass).

## Evidence records of RFC 4998 on files (0.19.0)

An evidence record proves that a file, or a group of files, existed at a time, and keeps proving it after the certificate of
the time-stamping authority expires or a hash ages, because it can be renewed (RFC 4998, August 2007, Proposed Standard, with
its errata; not updated or obsoleted on 2026-12-30).

```bash
omega-evidence-record create report.ers report.pdf --tsa https://tsa.example/      # a new record (sha256; --hash NAME)
omega-evidence-record verify report.ers report.pdf --ca-file tsa-roots.pem         # offline
omega-evidence-record renew report.ers report-2.ers --tsa https://tsa.example/     # before the TSA certificate expires
omega-evidence-record renew report-2.ers report-3.ers report.pdf --hash sha512 --tsa https://tsa.example/  # before the hash ages
```

`verify` prints a JSON receipt. Its `outcome`:

| outcome | verdict | exit | meaning |
|---|---|---|---|
| `verified` | PASS | 0 | every file is in the record, and every time-stamp holds up to a root you gave |
| `violated` | FAIL | 1 | something is proven wrong; `violations` says what and where. A missing proof beside it does not hide it |
| `not_established` | NOT_ASSESSED | 77 | nothing is proven wrong and something is not proven; `missing` says what. A file that cannot be read, or openssl missing, is this too |

74: the receipt was not written; 2: usage. Without `--ca-file` the best answer is `not_established`: a certificate taken
from the record is never trust. `--untrusted` gives certificates to build a path with, never trust.

- **The rule** is "Evidence records" in the README of omega-nucleo-comune, of which `omega_evidence/_nucleo` is a copy: the
  closed structure, the order of the hash tree, the hashes admitted and until when, the time each time-stamp is judged at,
  the bounds (16 MiB, 64 time-stamps, 64 lists of a tree) and every reason word.
- **Verify a new record.** `create` and `renew` check the hashes and the signature of what they write, not the authority's
  path to a root: that is what `verify --ca-file` is for. They write a new file, never over one that is there, and write
  nothing when the record is, or would be, `violated` (exit 1) or cannot be read or stamped (exit 77). The TSA is asked
  last, once the new file could be made; the receipt says `"written": false` whenever there is no new record.
- **The time `verify` takes** grows with the file of roots: every RSA key in it is tested before it is trusted (rule 6 of "A
  check by openssl": the modulus is not a prime, not a power). With all the roots of a Debian system (148 certificates, 106
  RSA keys) that is about 14 s, 11 of them for the 65 keys of 4096 bits (measured on 2026-12-29); with the one root of your
  TSA, 0.2 s.
- **A clock behind the authority's.** A time-stamp later than your clock is `future`, not established, until your clock gets
  there: right after `create` that can be a second (seen with a public authority on 2026-12-29).
- **One file of a group** verifies alone; `other_hashes` says how many hashes of the group no given file has. The record does
  not say who made the files, nor that a group is complete.
- **Not covered:** revocation of the TSA certificates; the encryption of archived data (RFC 4998 section 6: an `encryptionInfo` is
  named in `remarks`, and the files checked are the ones given, as they are); a record inside a CMS signature (appendix A);
  the XML form of RFC 6283; the PDF and ASiC containers. OpenSSL 3.0 or later is needed: with
  an older one, with LibreSSL or with none, `not_established`, and `to_install` in the receipt says what to install (0.20.0).
  Known and left so: a RSASSA-PSS signature over SHA-2 whose MGF1 is SHA-1 is taken; each run of openssl has 15 seconds, and
  nothing bounds the time of a whole record, of up to 64 time-stamps.

## Release notes

### 0.20.0 — a private key typed on the command line is not repeated; a malformed certificate in a time-stamp token (1 January 2027)

- **A private key given as an argument by mistake is refused, exit 2, before anything is read or written, and is not repeated.** In the
  place of a pack, of a file, of an option's value or of a subcommand it came out of the error, or of the receipt that names the file not
  found, and stays in logs. The three Python commands and the verifiers in Go, Java and JavaScript now look at the arguments first: a PEM, 43
  or more hexadecimal or base64 digits (also in groups or lines), 31 or more bytes one by one, a secret seed of Stellar.
  Measured on 2027-01-01 with invented keys in every place and option, misspelt options included: of 5284 command lines of the Python commands
  0.19.0 repeated 20 characters or more of the key in 1938, 0.20.0 in none; of 204 for each of the others, Go in 66, Java in 23, JavaScript in 23,
  now none. The rule is written four times (the common core, `verifiers/go/keyarg.go`, `OeVerify.java`, `oeverify.mjs`): on 150000 lists of arguments
  made at random around those forms the four gave the same answer.
  - *Exit codes:* a command line with such an argument ends with 2; it was 2, 1 or 77.
    So does a path that is not there and has 43 or more letters, digits, `/`, `_` or `-` in a row, of both cases, without an extension after them.
  - *Taken as before:* a path that is there, a new name in a folder that is there (for a file whose name has the form of a key write `./`
    before it), and the values that are public: `--expect-pq-key`, `--agent-kid`, `--recorder-kid`, `--tombstone-kid`, `--anchored-head`,
    `--prior-tail-hash`, `--tsa`, the kid of `--key KID=PATH`. A PEM is refused there too.
  - *Not recognised:* a secret shorter than 43 characters; a key that is the whole name of a file in a folder that is there (`FOLDER/KEY`); a
    hexadecimal key after a `/`, whether the folder is there or not, or with an extension (`KEY.pem`); a key in base32 or bech32 (but for the seed of
    Stellar); a key typed where a public value of the same form goes. The shell, its history and the process list have seen the key all the same: replace it.
  - `unrecognized arguments` and `needs a value` no longer repeat values, whatever their form: a short password after a misspelt option came out there.
  - The programs in `tools/`, `closed_schema_mutants.py`, `bench_toolkit.py` and `fuzz_toolkit.py` refuse such an argument too. Tests:
    `tests/test_key_argument_20270101.py`.
- **`timestamp.verify` refuses a token that carries a malformed certificate, also one the check does not need.** The certificates
  of a token are under no signature (the field of RFC 5652 section 5.1; what is signed is in sections 5.4 and 5.5). Since 0.18.0
  openssl is given only those whose key is admitted; one that is not even a certificate was left out with the others, and nobody had
  read it. Measured on 2026-12-31 on a token of FreeTSA, with each of its 37,144 bits changed alone (OpenSSL 4.1.1; the path checked
  now): 0.19.0 took 279 that `openssl ts -verify` refuses, all in the copy of the root the token carries (with `at_gen_time=True` it
  refused them: "the token's genTime could not be read"); now none, and the 14,805 it takes are the ones it took. In none was the
  time, the hash or the signature another one, and each of the 279, once the damaged copy is taken out, is a token openssl accepts:
  who changed it gained nothing the token as issued did not give. Now openssl reads the token as received before it is `verified`;
  else `reason` is "a certificate the token carries is malformed; the check does not need it and the signature of the TSA does not
  cover it".
  - *Not refused:* a well-formed certificate more than needed, whatever its key (RFC 3161 section 2.4.1: the field "may also contain other
    certificates"). 1269 different tokens the author holds, of public authorities and of tests (not kept here), are all read whole, and on
    each of them the answer is that of 0.19.0 (2026-12-31).
  - *Not looked at:* the inside of the other choices RFC 5652 section 10.2.2 allows there, an attribute certificate (`[1]`, `[2]`), a
    PKCS #6 extended certificate (`[0]`) and another format (`[3]`, an identifier and anything after it): openssl takes the octets of
    each as they are, in DER or not. `openssl ts -verify` refuses a token that has one.
  - With `at_gen_time=True` genTime is read from the token without the certificates left out: one with an attribute certificate was "the
    token's genTime could not be read". For `omega-evidence-record` nothing changes: `create` and `renew` never wrote a record on
    such a token (`openssl ts -reply` does not read it), `verify` takes one in a record made elsewhere (the common core gives openssl
    the token as received) and has `not_established` for one with a malformed certificate.
- **An openssl that cannot make the check says what to install.** `CheckNotRun` names the one found (`LibreSSL 3.3.6`, `OpenSSL 1.1.1w`) and
  what to do; the receipt of `omega-evidence-record verify` has `to_install`. There is still no verdict with it.
- **A token of a granted reply that openssl does not read whole is not `crypto_verified` either**, also when its imprint is another one
  (a signer named by its key identifier had `crypto_verified: true` there). When openssl ends without saying whether it read the token, there is no verdict
  (`CheckNotRun`), not a refusal.
- **A status with a member RFC 3161 section 2.4.2 does not have** is "the TSA did not grant the request" also for a signer named by its key
  identifier (it was taken there until 0.19.0, and refused for a signer named by issuer and serial number). The status is outside the token.
- **The JSON readers read the same texts without the C module of `json`.** Up to Python 3.11 without it
  `ledger.loads_strict` read `{"a": 1６}` as 16 and `"\u+041"` as "A", `ledger.loads_bounded` too: a digit that is not 0-9 and an escape
  without four hexadecimal digits are refused on every Python (the rule of the common core). With the C module, the one of
  CPython, nothing changes.
- **The common core** is omega-nucleo-comune 0.11.2.
- **Packaging:** the licence is declared as an SPDX expression (`License-Expression: Apache-2.0`, PEP 639), and the licence files of the
  common core are in the wheel's metadata beside `LICENSE` and `NOTICE`. setuptools says it will stop accepting the older form on 18 February
  2027. Building from source needs setuptools 77.0.1 or later, which pip fetches by itself; Python 3.9 is still enough. The code in
  the wheel is the same. The release workflow installs its build tools by hash (`.github/build-requirements.txt`).

### 0.19.0 — evidence records of RFC 4998 (30 December 2026)

- **New: `omega-evidence-record`** and `omega_evidence/evidence_record.py`, the section above. `preservation.py`, whose
  records are a JSON form of this toolkit, is unchanged but for how `renewal_calendar` reads base64 (below).
- **Measured on 2026-12-29 on the 28 records (`.er`, `.ers`) in the tests of EU DSS**, the signature library of the European
  Commission (LGPL-2.1; commit 83af6c8, downloaded by commit and SHA-256, not kept here). 0.18.0 read none of them. 0.19.0
  reads 27; the other, `BIN-1_ER_malformed`, is not an EvidenceRecord. With the certificates each record carries taken as
  roots, which only a test may do, and one minute after its last time-stamp: 15 verified, 7 not established, 6 violated.
  Bouncy Castle 1.87 reads 26: it refuses at reading also `er-asn1-tst-renewal-invalid`, which is invalid and is read here
  and found `violated`. On the hash of the data its answer is the same in 27 of the 28; on `ER-2Chains3ATS` it finds the
  root wrong, where step 3 of RFC 4998 section 4.3 gives the hash that the time-stamp holds. The CI of
  omega-nucleo-comune repeats our side on every push.
- **Records made here, read by another tool.** Five records of `create` and `renew` (a group of three files, then a time-stamp
  renewal, a hash-tree renewal with SHA-512 and one more time-stamp; one file with SHA-384), with a test authority: Bouncy
  Castle 1.87 finds each file in each of them and accepts the signature of the last time-stamp. The same on three records of
  one file, time-stamped by two public authorities (DigiCert, Sectigo), which `verify` finds `verified` under the root
  certificates of the system.
- `timestamp.stamp(…, hash_name=)`: the digest may be one of another hash than SHA-256, the default.
- **CI**: on macOS Python 3.9 and 3.14 on Arm, 3.10 and 3.14 on Intel, no longer the versions between them nor macOS 15 on Arm; the author runs
  3.9 to 3.14 on a Mac before a release. Linux and Windows are unchanged.
- **`timestamp.verify`: what a good signature and a good path do not say of a token** (rule 10 of the common core, with its
  sources; `omega-evidence-record` asks the same). Measured on 0.18.0 with OpenSSL 3.0.22 on tokens signed by a test
  authority that the caller trusts: nobody without the key of such an authority could make one.
  - *genTime not in the form of RFC 3161 section 2.4.2* (no seconds, no `Z`, an offset, a comma, a month 13): of the 30 malformed
    tokens of `tests/test_tsa_rule10_20261229.py` (15 forms, the signer named in each of the two ways) 0.18.0 took all 30 when the
    chain was checked now, and 2 with `at_gen_time=True` (an offset `+0000` and a fraction ending in 0, with the signer named by
    issuer and serial number). With OpenSSL 4.1.1 it took 25 and the same 2: that openssl refuses five of the forms itself when
    the signer is named by issuer and serial number. Now all are refused.
  - *A critical extension*: 0.18.0 took it, as `openssl ts -verify` does. Now refused, qcStatements (ETSI EN 319 422) too; no
    RFC asks this of a token, it is a choice of the common core.
  - *A policy, serialNumber, ordering or nonce that is not DER*: now refused in both forms of `sid`.
  - *The certificates named after the signer's.* With the signer named by its key identifier 0.18.0 refused every token that
    names more than one, valid ones too; with issuer and serial number it answered as `openssl ts -verify`, which takes a
    list without the certificate that issued the signer's, and refuses some valid lists by the order of the certificates.
    Now both forms have one answer, whatever the order: every issuer that is not an anchor is named, and every
    certificate named is on the path. Not so with anchors in openssl's `TRUSTED CERTIFICATE` form, which the common core does not
    read: there a signer named by its key identifier with more than one certificate named is refused, as in 0.18.0.
- **Base64 has one spelling in three more places** (RFC 4648 section 3.5). `interop.dsse.from_dsse` refuses a payload, signature or key
  whose unused bits are not zero, in either alphabet; before, the same bytes had more than one text. `preservation.renewal_calendar`
  reads a token spelled so as no token (`no_trusted_time`), where 0.18.0 gave a year. With a post-quantum co-signature that is required
  and spelled so, on a host without a backend, the Python verifier said that the check was not run where those in Node, Java and Go gave
  FAIL; now the four do. An encoder that follows the RFC is not affected. Left as it was: `timestamp.verify` reads the base64 of a
  token as before, line breaks and other characters included, and the fields of a Sigstore bundle follow proto3 JSON.
- **A file of trust anchors is read only if it is a regular file, up to 64 MiB**, by the reader the verifiers already use for their
  input: a FIFO given to the library as anchors blocked it for ever. `timestamp.verify` says `ca_file not readable` for one that is not.
- **The common core** is omega-nucleo-comune 0.11.0 (commit 22a86ad); the CI checks it against the signed tag.

### 0.18.0 — security: the keys of a certificate path checked by openssl; an Ed25519 log key (27 December 2026)

- **A path with a key that is too weak (security).** Until 0.17.0 openssl was given every certificate with `-auth_level 1`, which
  looks at no key of an RSA modulus of 1024 bits or of the curves secp256k1 and P-224. Measured on 2026-12-25 on 0.17.0 with OpenSSL
  3.0.22: `timestamp.verify` was `verified: True`, in both forms of `sid`, with such a key as the TSA's, an intermediate's or the
  root's, and under a root whose Ed25519 key is of small order, under which anyone signs a TSA certificate without a private key; so were the `x5c`
  of an SD-JWT VC (RSA 1024 and secp256k1, of an intermediate or an anchor) and the certificate chain of a sigstore bundle
  (secp256k1). The verifier gives the roots, so it takes a root it trusts that has, or has under it, such a key. Now openssl gets only the
  certificates whose key is admitted, by rule 6 of omega-nucleo-comune's "A check by openssl" (`_nucleo/`): RSA of 1900 bits or more
  (below 3000 before 2029-01-01) with a public exponent over 2^16 (ETSI TS 119 312 §6.2.2.1; of the 148 roots of a Debian store, three
  RSA keys of 2048 bits are refused for their exponent, 3 or 43147, with the reason `weak_key`: measured on 2026-12-26), ECDSA on P-256, P-384, P-521 and the brainpool r1 curves of those sizes, Ed25519, Ed448, ML-DSA,
  SLH-DSA of 192 and 256 bits. A refusal says "left out, key not admitted on <day>: <reasons>". A certificate of such a key beside the path
  changes nothing.
- **Two certificates of one intermediate.** openssl builds on the first certificate with the issuer's name and does not go back: with
  a cross-certificate of the TSA's intermediate, under a root the caller does not give, listed before the valid one, a valid token
  was refused (0.17.0, both forms of `sid`; accepted in the other order). When the check fails, it is run again on each path up from
  the signer by itself, in `timestamp.verify` and in the chain whose CRLs are asked: at most 32 certificates and 256 runs of openssl,
  past which the refusal stands. An `x5c` is one path in one order (RFC 7515 §4.1.6), and `interop.sigstore` tries the orders since 0.16.0.
- **At most 100 signatures in a DSSE envelope** (`interop.dsse.from_dsse`), as in cryptovalid-opencore: each one costs a check.
- **Temporary folders on Windows** are of their owner alone from Python 3.9 on (`timestamp`, `interop.sdjwt`, `interop.sigstore`,
  `chip_registry`): before Python 3.13 those of `tempfile` take the access list of the folder above.
- **An unknown option of the JavaScript `verifyPack`** throws a `TypeError` that names it. Until 0.17.0 it was passed over: `requireSigend:
  true` on a pack without a signature answered `valid: true`. The command line already refused an unknown flag, and in Python an unknown
  argument is a `TypeError`; the Go and Java functions take their arguments by position.
- **A trust registry record whose action cannot be read (security).** Until 0.17.0 the four verifiers passed over a record whose `action` is absent,
  not a string or not one of the three: with `["revoke"]` or `"Revoke"` for a signer trusted before, its pack was still
  `trusted-signed` (measured on 2026-12-25). It is a broken store now: `trusted-signer` FAIL. `TrustRegistry` has never written such a record.
  A `revoke` of a signer the registry does not know was passed over too: with `"acme "` or `"Acme"` for the trusted `acme`, or with the
  `revoke` written before the signer's `trust`, the pack was still `trusted-signed` in the four verifiers (measured on 2026-12-26 on
  0.17.0). It is a broken store now, as `TrustRegistry.revoke`, which raises on such a signer, never writes one.
- **What was passed over in silence, in Python.** `aat.from_omega` left out an entry whose `kind` is absent or not a string: it raises, as for an action it
  does not know (an anchor of `anchor_pack`, which has no `kind`, and an entry of another kind are left out as before).
  `AgentEvidenceLog.stats` counts such entries (`kind_unreadable`) and is then not `all_consistent`. `aat.completeness_statement` raises on a record
  that is not an object or has no readable `session_id` or `agent_id`, which its scope left out. `ChipRegistry.ingest_candidates` counts the
  candidates without a readable class (`unreadable`); one that is not an object raised. The component count of `cra.sbom_evidence` is that of a
  list: a string gave its length, a number raised, and a document nested past 512 levels is of `unknown` format on every Python.
- **Nesting within the bound.** A pack or a ledger of at most 512 levels is read and hashed however deep in its own calls the caller is: an intact pack of 300
  levels was a FAIL when `verify_pack` was called 800 calls deep (measured on 2026-12-25 with Python 3.9 to 3.14); from the top of
  a program the answers were already the same on each.
- **The day.** The keys, and the digest of a token's signature (SHA-224 before 2029-01-01, SHA-512/224 and SHA3-224 on no day), are judged on the day of
  `at_time`, else on today's. With `at_gen_time` it is today's: genTime is the word of the token, which who holds a broken key writes.
  An evidence record judges each archive time-stamp on the day of the following one (RFC 4998 §5.3), so a renewal made before
  2029-01-01 keeps a token under RSA of 2048 bits. An `x5c` is judged on the day of `now`, a Fulcio certificate on the day of each verified time.
- **Ed25519 log keys of a sigstore trusted root.** A key of small or mixed order and a signature with an R of small order are
  refused, as `signing.verify_signature` does since 0.17.0. The other Ed25519 checks of the package go through that function already, and the Go, Java and
  JS verifiers have the same check since 0.17.0: nothing changes there.
- **Time.** The search for the anchors of a `ca_file` took the square of its `-----BEGIN CERTIFICATE-----` lines when no END follows them; it is linear now.
- **A `ca_file` of more than 8 certificates.** Only those a chain of this token can hold, by their names, are judged and given to openssl. To
  judge an RSA modulus of 4096 bits took 0.2 s (2026-12-25): the 148 certificates of a Debian system store would take 15 s in all; a
  token under a root added to that store is verified in 0.1 s.
- **`python -m omega_evidence.interop.aat` (`omega-evidence-aat` in its messages), a check left out in silence.** `--anchored-head ""` (an unset variable of a script) passed for "not given": exit 0,
  the head not checked; so did `--pubkey ""`, `--epochs ""` and `--tsa-ca ""`, and, on Python 3.9 to 3.11, whose argparse drops it,
  `--anchored-head=--`. An empty value is refused now, exit 2 (`--agent-kid ""` and `--recorder-kid ""` were exit 1; `--tombstone-kid ""` was exit 0, an empty name among the deleting authorities;
  `--prior-tail-hash ""` stays exit 1, not a hash). A prefix of an option is refused too: `--draft` was taken for `--draft-reading`, `--allow-l` for `--allow-legacy-03` (measured on 2026-12-26 on 0.17.0's options). The pack CLIs already refused both.
- **An option with a value given twice is a usage error, exit 2**, in the four pack verifiers and in `python -m omega_evidence.interop.aat`.
  Up to 0.17.0 the last one was taken and nothing said of the first: `--expect-pq-key A --expect-pq-key B` pinned B alone. The options made
  to be repeated (`--key`, `--tombstone-kid`) are as before.
- **A timestamp with the hour 24 in an Agent Audit Trail chain** is refused on every Python ("not a valid calendar date/time"): Python 3.14 reads
  `24:00:00`, which RFC 3339 §5.6 does not have, and there the chain was valid. `aat.completeness_statement` and `aat.close_record` raise on a
  timestamp that is not RFC 3339, such as `2026-W49-2T00:00:00Z`: from Python 3.11 on they made a record that the verifier refuses.
- **Windows.** A ledger line ends with LF, not CR LF, which the verifiers read as the same ledger; an instant after the year 3000 no longer
  raises `OSError` (`timestamp.verify`, the times of a sigstore bundle). Measured on Linux with the text layer and the error of Windows put in place.
- **The common core** is omega-nucleo-comune 0.10.0 (commit 4794457); the CI checks it against the signed tag. **A change for callers:** `reason`
  gains the words above.
  Security, from the core 0.10.0 (its rule 8): of a DER structure 65536 elements at one level and 128 octets of an object
  identifier are read, no more; a token with more is refused (`the token's SignerInfo is not read`). Measured on 2026-12-26 with the core's `weak_token_signature` on a token of 16 MiB filled with elements of
  2 octets: with the core 0.9.1 no reason, 4.1 s and a peak of 839 MiB for the process; now the refusal, 0.1 s and 239 MiB.
- `tests/test_unreadable_entries_20261225.py`, `tests/test_tsa_keys_20261225.py` and `tests/test_silent_cli_20261226.py`. `test_a_key_or_a_digest_not_read` expects one more failed check for a certificate on secp256k1, its chain.

### 0.17.0 — Agent Audit Trail -04 … -12; Ed25519 keys of mixed order and R of small order; the common core (21 December 2026)

- **Ed25519, in the four verifiers.** A producer signature is checked before the library's verify (Python
  `cryptography` or the pure backend, Go `crypto/ed25519`, the JDK, Node): the key must decode as RFC 8032 §5.1.3 says,
  not be of small order and lie in the subgroup of order L, and R must decode and not be of small order. The libraries'
  cofactorless verify accepts a key of mixed order (with A + T, T of small order: 2, 4 or 8, the holder of A signs for it
  whenever the order of T divides the hash) and R = identity with S = k·a; neither is a forgery without the secret, but
  one secret then signs under eight keys (A + T for each T of small order). RFC 8032 §5.1.7 step 1 already refuses a key
  or an R that does not decode; OpenSSL reads some such keys anyway (y >= p, x = 0 with the sign bit set), and no such R. Up to 0.16.0 the four verifiers refused only a fixed list of 10 keys (the small-order ones and
  the two with x = 0 and the sign bit set) and y >= p, a subset. The Python check is `ed25519_order` of the common core;
  the Go, Java and JS ones are copied from cryptovalid-opencore (NOTICE). `tests/test_ed25519_order_20261221.py`: 11 tests,
  nine in the four verifiers (the CI job independent-verifiers requires all four; each case first checks that the Ed25519
  library in use accepts the signature: OpenSSL, or the pure-Python backend where `cryptography` is not installed, which
  accepts the same ones but the keys that do not decode; honest keys and R of both square roots and both signs of x pass)
  and two in Python only (several keys in one process; the answers kept for at most 4096 keys, since a library may be
  called by a process that lives long). Go, Java and JavaScript keep no answer between calls: `VerifyPack` of the Go
  package may be called from several goroutines (`verifiers/go/ed25519order_test.go`, run by the CI under the race
  detector). With the four files of 0.16.0, 5 of the 11 fail. Of 63 mutants of the new lines (Python, Go, Java,
  JavaScript) 49 fail the tests; the other 14 change no verdict on 9 440 keys and signatures compared in the four
  languages (they drop the check on an encoding that the library refuses by itself, or the sign of x, which does not
  change the order of a point). `signing.WEAK_ED25519_KEYS`, the list, is gone: **a change for callers that imported it**
  (`signing.weak_ed25519_key(key)` stays).
- **The common core.** `omega_evidence/_nucleo/` is omega-nucleo-comune 0.7.0 (commit c4f8a55), copied unmodified by its
  `nucleo_sync.py`; the CI checks it against the signed tag. New on it: `preservation.renewal_calendar(record, year)`, by which year the last
  time-stamp of an evidence record must be renewed, from the prototype of 18 December 2026 (above, `preservation`;
  `tests/test_renewal_calendar_20261218.py`, 7 tests, and the test (3) of `tests/test_nemesis_aat12_20261219.py`). The rule on the TSA token's own signature (0.16.0) is now the
  core's rule 5 (`weak_token_signature`), not a copy written here: the same verdict as 0.16.0's code, which
  `tests/test_tsa_rule_same_as_0160_20261221.py` keeps to compare (37 690 replies: 54 built ones and every single
  changed, removed or added byte of each; a rule that lets SHA-1 through differs there); its reasons are worded as the core words them: without the
  suffix ": not taken since 0.16.0", and "the token's SignerInfo is not read" / "the reply is not read" where 0.16.0 said
  "the token has no SignerInfo" / "the token's SignerInfo is not read". **A change for callers that match on `reason`.**
- **Agent Audit Trail: chains of draft -04 … -12, each judged by one revision.** `omega_evidence.interop.aat` follows
draft-sharif-agent-audit-trail-12 (the revision in force on the IETF datatracker, read on 19 December 2026; there is no
-13), as the section "Agent Audit Trail interop" above writes it, rule first: a chain is judged by one revision, given,
declared by its genesis record or inferred, and the verdict names it (`revision`, `revision_basis`); what each of -05 …
-12 adds and what the verifier does with it is in the table there. `tools/aat_conformance.py` runs the conformance corpus
of the draft's author (fetched, not included; see NOTICE). `SOURCES.json` pins the draft at -12 and the corpus at its
commit. **Changes for callers:** `from_omega` writes the -12 form and raises without `principal`, with an `agent_version`
that is not a Semantic Version, and at L2 and above without `recording_component` (each refusal names the way back:
pass `revision="04"` for the form of 0.8.0–0.16.0, byte for byte the same); `from_jsonl` refuses an empty line inside a file and more than one
final line end; the CSV `action_detail` is JCS, so characters above U+007F are written as themselves, and `aat csv`
writes the CSV in UTF-8 whatever the encoding of stdout, rows ending in CR LF on every system (0.16.0 wrote it
through stdout's text layer: on Windows in the encoding of stdout, cp1252 when redirected, and each row ending in
CR CR LF — derived from its code with the line end of Windows, not run on Windows); a lone surrogate in the chain
(an escape from U+D800 to U+DFFF, not UTF-8) is exit 2 with the JSON error.

### 0.16.0 — security: a TSA chain or a token signed with MD5 or SHA-1; the issuer key of an SD-JWT VC from `x5c` (18 December 2026)

- A token whose TSA certificate, or an intermediate below the root, is signed with MD5 was `verified: True` with `ca_file`
  (measured on 0.15.0, both forms of `sid`): `openssl ts -verify` and `openssl verify` accept it at the security level they
  use by default. RFC 6151 §2 (Informational, March 2011): MD5 "is no longer acceptable where collision resistance is
  required such as digital signatures". Every chain is now checked with `-auth_level 1`, which refuses SHA-1 signatures
  too: a token accepted by 0.15.0 under such a chain is now `verified: False`. The signature of a root of `ca_file` on
  itself is not read: an old root signed with either is still an anchor.
- `-auth_level` looks at the certificates of the chain, not at the token's own signature: a token of `openssl ts -reply`
  with `signer_digest = sha1` was `verified: True` (measured on 2026-12-17, both forms of `sid`). A token is now
  `verified: False`, before openssl runs, unless the digestAlgorithm of each of its SignerInfos is SHA-2 or SHA-3 (a closed
  list of ten identifiers, FIPS 180-4 and FIPS 202). For MD2, MD4, MD5 and SHA-1 the reason is "the token's signature is
  made over SHA-1 (SignerInfo digestAlgorithm): not taken since 0.16.0" (or the other name); for anything else it names the
  identifier ("… made over the algorithm 1.2.840.113549.1.1.5 …"): openssl reads sha1WithRSAEncryption written there as
  SHA-1 and md5WithRSAEncryption as MD5, and verifies the token (measured with OpenSSL 3.0.22 on 2026-12-17). So a token
  signed over RIPEMD-160, which 0.15.0 verified, is refused too. A reply whose SignerInfos are not read as strict DER is
  refused ("the token's SignerInfo is not read"): RFC 3161 §3.1–3.4 send a reply DER-encoded. Measured on 2026-12-17 on
  one reply of each of 17 public TSAs: all 17 are read; 16 are signed over SHA-256, SHA-384 or SHA-512, and one over SHA-1,
  so its tokens, `verified: True` until 0.15.0 under its root, are now `verified: False`.
- `ca_file` with two CAs of one name, and a TSA certificate without authorityKeyIdentifier: a valid token was refused
  depending on the order of the file, because openssl builds the chain on one certificate of the issuer's name only. A
  refused chain is now checked again on one path of certificates of the file, from the TSA certificate to a root, so the
  order of the file no longer decides, also with two certificates of one CA of which one leads to no root of the file,
  is signed with SHA-1, or has a limit (pathlen, name constraints) that the other has not; at most 256 paths are tried (two certificates of one name inside the token still can); a chain that ends at no root of the
  file is refused as before. A refusal costs one or more runs of openssl for
  each certificate of the file, when it holds more than one. A file with a `TRUSTED CERTIFICATE` block (openssl's trust
  settings, `openssl x509 -addreject`) is checked once, as openssl reads it: a certificate it rejects stays rejected, and
  the order of such a file can still decide. A file openssl cannot load (a damaged block in it) is refused as before,
  and a certificate whose `-----BEGIN` line does not start its line is no anchor, as before.
- A certificate of `ca_file` that is not a self-signed root is a link like the others: an intermediate, or the TSA
  certificate itself, signed with MD5 or SHA-1 is refused also when the file holds it.
- An openssl that does not know an option of the check (LibreSSL, OpenSSL 1.1.1), that ends by a crash, that cannot load
  its libraries (exit 126 or 127, not on Windows) or its configuration, or that exits without the words of its verdict
  raises `CheckNotRun`: no verdict on the token (until 0.15.0 `verified: False`). LibreSSL 4.4.1 with `OPENSSL_CONF` on a
  configuration of OpenSSL 3 does nothing and exits 0. OpenSSL 1.1.1 accepts a SHA-1 signature at `-auth_level 1` (measured with 1.1.1w), so `ts -verify` also gets
  `-propquery ""`, which only OpenSSL 3.0 or later knows and which changes nothing there.
- OpenSSL as AlmaLinux and Fedora package it (Red Hat's crypto-policies) lets the system's policy allow SHA-1: after `update-crypto-policies --set LEGACY` on AlmaLinux
  9.9 (OpenSSL 3.5.9), and by default on Fedora 40 (3.2.4), a certificate signed with SHA-1 is still accepted; one signed
  with MD5 is refused there too (measured on 2026-12-11).
- A `cryptography` that has the `mldsa` module and not the algorithm (measured with the Linux wheel of 47.0.0, older than
  the 50.0.0 this package requires): `available()` answered true, and `verify_fn` and the AAT reader took a valid
  ML-DSA-65 signature as an invalid one (the pack verifier did not register the layer: its known-answer gate failed).
  It is now not available, as without the module (`tests/test_no_ml_dsa_20261211.py`).
- **New: the issuer key of an SD-JWT VC from its `x5c` header** (OpenID4VC HAIP 1.0 §6.1.1, which every verifier must
  support; draft-ietf-oauth-sd-jwt-vc-28 §2.5): `sdjwt.verify(token, x5c_trust_anchors="ca.pem")` in place of the issuer key.
  The chain is checked by `openssl verify` at `now` up to a certificate of that file, which alone is trusted, without
  openssl's default store and without MD5 or SHA-1 links; each certificate must certify the one before it (RFC 7515 §4.1.6);
  a self-signed signing certificate, or one whose keyUsage has no digitalSignature, is refused. The result's
  `issuer_certificate` names the subject, which is the Issuer, and says whether `iss` is a URI of the certificate
  (`iss_in_san_uri`: `iss` is not authenticated by this mechanism), whether the trust anchor is in `x5c`, which HAIP forbids
  to the issuer (reported, not refused), the `extended_key_usage` of the certificate (reported: neither HAIP nor the draft
  names a purpose, so
  a certificate for TLS is accepted under the caller's anchors), and that revocation was not checked. Without `openssl` or `cryptography`:
  `verified: None`. Measured on chains made by the tests (`tests/test_sdjwt_x5c_20261211.py`, 12 tests), not on a
  credential of a real issuer. With a key given, as before, `x5c` is not read. Two keys or none is a `ValueError`.
- **New: a sigstore bundle checked against a trusted root** (Sigstore Client Spec §4.2–4.4, sigstore/architecture-docs
  82f7d95, read 11 December 2026): `interop.sigstore.verify_bundle(bundle, trusted_root=…, identity=…)`, offline; the trusted
  root is the content the caller gives, never fetched. Each check is named in `checks`: the RFC 3161 tokens under a timestamp
  authority of the root whose `validFor` holds the genTime and whose own certificate signed; the Signed Entry Timestamp; the
  certificate's chain at every verified time, for code signing; every embedded SCT; the checkpoint and the inclusion proof;
  and that the logged entry (hashedrekord 0.0.1 and 0.0.2, dsse 0.0.1, intoto 0.0.2) is about this signature, this
  certificate and this artifact. `identity` is compared exactly (SAN, OIDC issuer, other Fulcio extensions by OID); without
  it the result says that WHO signed was not checked, because anyone can get a Fulcio certificate. A trusted root that lists
  transparency logs or CT logs makes a log entry or an SCT required; GitHub's lists none. Without `openssl` or
  `cryptography` such a check is None. Two certificates of one CA in the trusted root, one with a pathlen that refuses the
  path: every order of them is tried, 256 at most, so the file's order does not decide. Without `trusted_root` only what the
  next four items say changes (measured against 9ad176a on 5,384 calls over 164 real, conformance and altered bundles: 5,031
  the same; the others are those items' but one, where a certificate extension that is not DER raised a `ValueError` out of
  the function and is now an `error`; the item on what a bundle can write came after that count).
  Measured on 11 December 2026: on the 76 bundle cases of sigstore-conformance (63382bb), the 26 valid ones are verified and the
  50 that must fail are not; `bundle-with-root-cert_fail` fails here for its P-384 signature with SHA-256, not for the root
  certificate it carries, which is ignored as sigstore_bundle.proto says. On the 66 real bundles with a certificate out of 88
  (GitHub, npm, sigstore releases), the verdict is that of sigstore-python 4.6.0 on 54; the 12 others are npm bundles whose log
  entry is intoto 0.0.2, which sigstore-python refuses by type and @sigstore/verify 4.1.5 verifies as this module does. Not
  checked: revocation, the trusted root's own TUF signatures and age, the witnesses' cosignatures. 49 of those cases and a whole
  instance made by the test are in `tests/test_sigstore_root_20261211.py` (63 tests); no real bundle logged by a production
  Rekor v2 was found to measure.
- **`interop.sigstore` reads signatures in ECDSA P-384 with SHA-384 and P-521 with SHA-512**, the pairs of the Sigstore algorithm
  registry (architecture-docs 82f7d95, algorithm-registry.md), with or without a trusted root: until 0.15.0 `signature` was None.
  No other pair: a P-384 signature with SHA-256, which sigstore_common.proto marks deprecated, is not verified. The
  messageDigest of such a bundle is a SHA-384 or SHA-512, so `artifact_sha256` cannot be compared with it (`artifact` None):
  pass `artifact`, the bytes.
  `interop.dsse` is unchanged for every other caller (P-384 is an unsupported key there), because DSSE names no algorithm.
- **A `null` in a sigstore bundle is a field that is not set**, as ProtoJSON says: until 0.15.0 a bundle with
  `"timestampVerificationData": null` was an `error`. 7 of those 88 real bundles have one, all npm's: 3 are now verified, 4 are
  Statement v0.1.
- **What a bundle can write is refused or said.** A v0.3 bundle whose key comes in an `x509CertificateChain` is an `error`
  (sigstore_bundle.proto requires the single `certificate` there for keyless signing with the public instance; sigstore-python,
  sigstore-js and sigstore-go refuse the chain whatever the instance, sigstore-go unless told otherwise); until 0.15.0 it was
  read. `not_verified` now says when no artifact was given and, with a trusted root, that the `log_index` and `integrated_time`
  of an entry without a verified inclusion promise are not verified. A leaf certificate whose subject or issuer is not DER, or
  whose key is on an unknown curve, raised an exception out of `verify_bundle` (and the second out of `dsse.from_dsse`) until
  0.15.0: now an `error`.
- **npm: its publish attestations are not verified by this toolkit**, with or without npm's key. The npm packages measured have
  two attestations: the provenance (SLSA v1 in an in-toto Statement v1), which is verified, and the publish attestation, an
  in-toto Statement **v0.1**, which is refused as before, because in-toto's docs/validation.md says to reject a statement that
  is not v1 (all 16 publish attestations, and 2 older provenances in SLSA v0.2; @sigstore/verify 4.1.5 accepts these 18).
  `verified` is False with the `_type` in `error`, and `not_verified` now says that the signature itself was not judged.
- The SD-JWT VC draft cited is -28 (30 November 2026): its rules used here (§2.2.1, §2.2.2.3) are those of -27.
- Tests: `tests/test_tsa_chain_digests_20261210.py`, 10 tests (eight fail on 0.15.0), with OpenSSL 3.0.22 and 4.1.0. CI: also
  Linux and Windows on ARM64, macOS 15 and macOS on Intel; `ruff` for unused imports and names and syntax errors.
- It updates itself (it proposes, it does not apply): Dependabot every week for the Actions, pip and Go
  (`verifiers/go`); the CI also runs every Wednesday; `SOURCES.json` lists the drafts this toolkit reads and gitleaks, and
  `.github/workflows/sources-drift.yml` checks them every Wednesday with `fonti.py` of omega-nucleo-comune. On 2026-12-12
  the Agent Audit Trail draft was at -12 while this toolkit read -04; 0.17.0 reads -04 … -12 (above).
- **Windows: `MlDsaFileSigner.keygen` ran `icacls` by its bare name.** For a bare name Windows looks in the folder of
  python.exe and in the current folder before System32, so a program named `icacls.exe` left in the folder where keygen
  runs would have run instead, with the caller's rights (present since 0.14.1). icacls is now the one of the system
  directory, by its full path (`GetSystemDirectoryW`). `tests/test_toolkit.py`: the command starts with what `_icacls`
  returns, never the bare name; the path is that directory + `icacls.exe` and a call that fails raises (every system,
  `GetSystemDirectoryW` replaced); on Windows the real path is checked to be an absolute path to an existing file. Both
  tests fail on the previous code.
- **Windows: openssl was looked for in the current folder first.** On Windows `shutil.which` looks in the current folder
  before PATH (Python documentation of `shutil.which`), so a program named `openssl.exe` left in the folder where a check
  runs would have been the one started for the RFC 3161, `x5c` and Sigstore checks, with the caller's rights, and its
  answer read as openssl's (the lookup is in every tag since 0.1.0). Now `timestamp._openssl_exe`, the only place that
  looks for openssl: a result that is not a full path is set aside and `openssl.exe` is looked for only in the folders
  of PATH that are full paths; none there is "openssl absent", as before. Other systems are unchanged: there PATH is the
  caller's. `tests/test_toolkit.py`, `TestOpensslNotFromTheCurrentFolder20261217`, on every system with `os.name` and
  `shutil.which` replaced; on Windows also with the real `shutil.which` and an `openssl.exe` in the current folder.

### 0.15.0 — every core field of a ledger entry is present, with its type (7 December 2026)

Not additive: a ledger that verified with 0.14.2 can now fail. Measured on 2026-12-06 on 0.14.2 (09cd428) with a pack
built by this toolkit and a ledger of two entries whose first entry was changed and every hash recomputed: an entry
without `ts`, without `data`, without both, with `data` a list, with `ts` a number or `null` verified PASS (exit 0) in the
four verifiers (Python, Go, Java, Node); the same ledger with one changed byte was FAIL (the positive control).

- Every entry carries the five core fields `idx`, `ts`, `data`, `prev_hash`, `self_hash`; `ts` is a JSON string and `data`
  a JSON object. Otherwise the chain is broken, and when the first entry that breaks it does so for this reason the
  `ledger-chain` detail names it: `<ledger>: broken chain (missing_field:<keys>)`, `(bad_type:<keys>)`, or both joined by
  `; `, keys in code-point order joined by `,`. A field present with the value `null` is present, not missing; `ts` or
  `data` `null` is `bad_type`. The content of `ts` is not checked. The same rule as SPEC_EVIDENCE_FORMAT v0.17 §2.1 of
  cryptovalid-opencore 0.30.0; written here, no code taken from it.
- Where it applies: `verify_pack` and the CLI, `Ledger.verify()` and `agent.verify()`, the trust store, and `Ledger()`
  opening such a file (it raises instead of appending to a chain the verifier refuses). `Ledger.append` refuses a `data`
  that is not an object (`ValueError`). `ledger.verify_text_reason()` returns the reason beside the verdict.
- Go, Java and Node give the same verdict and the same detail text.
- The entry is closed on every path. The four pack verifiers have named a top-level key outside the entry's list since
  2026-10-10 (`ledger-chain`: "... a top-level field outside the closed schema ..."). Measured on 2026-12-07 on 45c6d9a:
  the library did not — `ledger.verify_text`, and so `Ledger.verify()`, `agent.verify()` and the trust store, said True
  for an entry with a key `x`, `tsa_token` or `signature`/`signer` (hash recomputed), and `Ledger()` opened the file and
  appended after it. Now they refuse it (`verify_text_reason(text, closed=True)` names `unknown_field:<keys>`, before
  `missing_field` and `bad_type`, cryptovalid's order). Two declared differences from §2.1 of cryptovalid: the anchor
  fields `anchored_pack_sha3` and `anchored_utc` are also read at the top level of an entry (cryptovalid refuses them
  there), and cryptovalid's optional attestation fields (`signature`, `signer`, `tsa_token`, `signature_pq`,
  `signer_pq`) are refused here like any other key, because here `self_hash` covers every key but itself (cryptovalid
  §3 leaves those five out of the hash).
- The contact section no longer carries a personal e-mail address: security reports go through GitHub's private
  "Report a vulnerability" (enabled on this repository, read through the GitHub API on 2026-12-06), the rest through
  Discussions or an issue.
- `tests/test_toolkit.py`: the Merkle comparison with cryptovalid-opencore used to read a private local path that no CI
  runner has, so in CI it never ran. It now imports the published package (`cryptovalid_merkle`, installed from the index in
  the `cryptovalid-interop` job, where `OE_REQUIRE_CRYPTOVALID=1` makes a missing package a failure); elsewhere it skips and
  says so, and the vendored vectors keep the comparison. The same job now checks that cryptovalid-opencore refuses the
  ledgers without `ts` or `data` or with `data` a list.
- Three more tests that never ran in CI now run there (measured on 2026-12-07):
  `tests/test_real_github_20261118.py` (opt-in until now) runs in the new `real-github` job with
  `OMEGA_EVIDENCE_REAL_GITHUB=1`, where `gh` or `openssl` missing is a failure, not a skip. Run on today's download it
  failed: 17 of 25 bundles verified, because since 0.14.0 a bundle asked with `tsa_ca_file` that carries no RFC 3161
  token is refused (an argument that asks for a proof is not ignored when the proof is missing), and the 8 bundles
  with a log entry only were asked that way. `tools/real_github_check.py` now gives the TSA roots only to the 17 bundles
  with a token (25 of 25 verified) and counts the 8 asked without one as refused (`bundle_tsa_asked_no_token_refused`,
  8). The Go and Java legs of `test_the_other_verifiers_agree` (`tests/test_banchi_20261120.py`) run in the
  `independent-verifiers` job, where `OE_REQUIRE_ALL_VERIFIERS=1` makes a missing verifier a failure (the `test` job
  has Node alone). `TestDoctorSelfExamine` in `tests/test_toolkit.py` is removed: it skipped in its `setUp` on every
  run and called a `doctor` module that is not in this repository.

Tests: `tests/test_missing_core_field_20261206.py` (10 tests: every non-empty subset of the five fields removed at every
position of chains of one and three entries, LF and CRLF, 248 ledgers; every wrong JSON type of `ts` and `data`; `null`;
duplicate, escaped, reordered, look-alike and unknown keys; the reader, the trust store, the writer and the pack verifier;
red on 0.14.2: 3 failures and 7 errors); `verifiers/differential_oracle.py` has 11 `core-*` cases with the `ledger-chain`
(status, detail) compared in the four; `verifiers/closed_schema_mutants.py` has two generative classes for the rule, and
`tests/test_closed_schema_mutants.py` shows the bench goes red on a Node copy without it.

### 0.14.2 — a TSA rejection is never anchored (6 December 2026)

Security fix for `stamp` / `stamp_pack` and `verify` of RFC 3161 time-stamps. Up to 0.14.1 the status and the
message imprint of a TSA reply were read from the text that `openssl ts -reply -text` prints, and that text repeats
the TSA's own free text (statusString) as it is. Measured on 2026-12-04 on the published head (41f6402, the code of
0.14.1) with a local HTTP server, and on 2026-12-06 on every tag from v0.11.0 to v0.14.1: a **rejection** whose free
text held a line break and imitated openssl's lines was recorded by `stamp()` as `anchored: True`, and `verify()` with
a CA reported `granted: True`, `imprint_ok: True` (with `verified: False`). A **granted** reply carrying a genuine token
for another digest, with the same free text, was recorded as anchored too.

- The status is read from the DER of the PKIStatusInfo (`_tsa_keyid.status_granted`): status 0 or 1, free texts only
  as UTF8String without C0 control characters or DEL, no failInfo. Only a granted reply of at most
  `TSA_REPLY_MAX_BYTES` is read further, and its imprint comes from the consecutive hex rows right after the first
  line `Message data:`. `granted` is the DER's word; openssl failing leaves an empty imprint.
- openssl's output is decoded as UTF-8 with replacement, never with the system encoding, and cut into lines at line
  feeds only, never with `str.splitlines()`, which also cuts at U+0085, U+2028 and U+2029. openssl prints a free-text
  character U+0080..U+00FF as one raw byte. Measured: under ISO-8859-1 a free-text byte 0x85 became U+0085; under
  UTF-8 the characters U+00C2 U+0085 came out as the bytes C2 85, which decode to U+0085 (measured on 2026-12-06 on
  0.14.1 and on f5413e8, the first commit of this fix, also with U+2028 and U+2029); in both cases a genuine token for
  another digest under such a granted reply was anchored. Under UTF-8 a genuine token whose free text held "é" raised
  `UnicodeDecodeError`.
- `gen_time_of` returns `None` for a reply the DER does not grant.

Tests: `tests/test_stamp_granted.py` (three hostile line endings at stamp and verify, red on 0.14.1; 26 DER cases for
`status_granted`; accented and U+0085 free texts; free texts whose bytes are the UTF-8 of U+0085, U+2028 and U+2029,
red on f5413e8; the eight line breaks of `str.splitlines()` other than LF, CR and CR LF; the read bound at the maximum
and one byte over; openssl failing). Not run: a test under a real ISO-8859-1 locale. How openssl prints a free text
was read on OpenSSL 3.0.22.

### 0.14.1 — a secret given to the toolkit does not come out of it (27 November 2026)

A review of 0.14.0 for one class: a value that can be a secret — a key, a password in a URL, a token, a value typed
where a name goes — must not appear in what the toolkit writes or prints. `tests/test_secrets_20261127.py` puts a canary
in every input that takes a key, a URL or a token (the Ed25519 seed of `Identity`, the ML-DSA-65 key file, the AWS KMS
key id and the errors of its client, the ES256 key of `interop.aat`, every TSA URL, the OpenTimestamps calendars, the
two URLs of `chip_registry`, attestation values, a key file where a pack, ledger, trust store, AAT chain or public key
goes, the holder key in `cnf` of `interop.sdjwt.issue`) and searches the return values, the files written, standard output and error of the two CLIs, the exceptions and
the argv of openssl, raw, as any 12-character piece, in hex, decimal, base64 and base64url at each offset. On 0.14.0
(the files of the package in the PyPI wheel are those of the tag) 8 of its 18 tests fail (91 cases); with the changes below all pass.

- **A URL that is refused was repeated.** `ots.submit` (and so `ots.stamp_pack`, which writes the `.ots.json` sidecar)
  recorded each refused calendar URL as given in `calendar_errors`: `https://user:password@host` was refused before the
  network and its password written to the sidecar. `_crl_fetch.check_url` repeated up to 60 characters of the message of
  `urllib.parse` (`Port could not be cast to integer value as '<text>'`, `'<host>' does not appear to be an IPv4 or IPv6
  address`), which went into the `note` of `timestamp.stamp` and so into an evidence record, an AAT error, a
  `chip_registry` reason; and `timestamp.stamp` parsed the URL outside its `try`, so `http://[<text>]/` raised a
  `ValueError` carrying the text. Now a refused calendar is written with `calendar: ""`, `check_url` says
  `not a URL (urllib.parse refuses it)` and `the scheme is not http or https` without repeating any part, and `stamp`
  checks the URL with `check_url` before openssl runs and returns `note: "TSA URL refused: <reason>"`.
- **A URL written into a record has no query and no fragment** (an access token often travels there): `tsa` of
  `stamp` / `pack.stamp_pack` / the evidence record, `tsa_url` of `aat.anchor_epoch`, `calendar` of `ots`, `source` of
  a `chip_registry` candidate are the scheme, host, port and path (`_crl_fetch.url_for_record`). The request still goes
  to the URL as given.
- **A network error is named by its type and errno, never by its text** (`_crl_fetch.reason`: `URLError (ECONNREFUSED)`;
  a refusal of `_crl_fetch` keeps its reason, which repeats nothing of the URL; a TLS failure is named by the type of
  its `ssl` error, `URLError (SSLCertVerificationError)`, since its errno is an OpenSSL code and not a POSIX one), in
  `stamp`, `ots.submit` and `chip_registry`. Measured with an exception whose text holds the canary, standing for a library's message; no such
  message of urllib was measured here.
- **`AwsKmsMlDsaSigner`** repeated the KeyId given and 200 characters of the client's exception, chained as its cause.
  Now `AWS KMS GetPublicKey failed: <type> (<AWS error code>)`, the code only when it is 1 to 64 ASCII letters or digits,
  and the cause is not chained. `describe()` still names the key id.
- **`interop.sdjwt.verify` refuses a JWK with a private or symmetric key member** (`d`, `p`, `q`, `dp`, `dq`, `qi`,
  `oth`, `k`: RFC 7518 §6.2.2.1, §6.3.2, §6.4.1 and RFC 8037 §2, read at rfc-editor.org on 27/11/2026; RFC 7518 is
  updated by RFC 9864, which defines algorithm identifiers, not key members), as the issuer's key and as the holder's in `cnf`, without
  repeating it. 0.14.0 took it as the public key: as the issuer's key, its private member was not written anywhere; as
  the holder's in `cnf`, the credential verified (Key Binding included) and the result repeated the whole `cnf.jwk`,
  private member included, in `plain_claims` and `processed_payload`.
- **`interop.sdjwt.issue` refuses a `cnf.jwk` with one of those members** in `plain_claims`, without repeating it.
  0.14.0 signed it into the SD-JWT in clear, so the holder's private key went wherever the credential went.

Measured and unchanged: the seed, the ML-DSA-65 key file, the ES256 key and the attestation values are not in any
output; a key file given in place of a pack, a ledger, a trust store, an AAT chain or a public key is not printed by
`omega-evidence-verify` (`python -m omega_evidence`) nor by `python -m omega_evidence.interop.aat`; the argv of openssl
in the six TSA paths (`stamp`, `pack.stamp_pack`, the three of `preservation`, `aat.anchor_epoch`) holds no canary. Not
covered: the environment inherited by openssl is the caller's, passed as it is; what a process keeps in memory, in a
core dump or in swap.

The whole test suite runs in CI from this version on Linux, macOS and Windows, on Python 3.9 to 3.14 (since 0.19.0 on macOS 3.9 and 3.14 only), with and without `cryptography`
(before: Linux only; on macOS arm64 and Windows, 3.9 is 3.9.13, the only 3.9 `setup-python` offers there). Where a
system lacks a function the test uses its equivalent (`tests/_ogni_sistema.py`). It found five defects of the product
on Windows, fixed with a test each:

- **The ledger had no cross-process lock on Windows** (no `fcntl`): 4 processes appending 60 entries each to one ledger
  left 6 lines of 241, the chain broken and every worker stopped (`TestConcurrentAppend20260928`, run 45964908377). Now
  `msvcrt.locking` of one byte far past the data, waited for; exclusive for readers too.
- **An IPv4 literal was read by the system's `inet_aton`**, and Windows refuses every spelling of 255.255.255.255: the
  CRL fetch of `_crl_fetch` took `https://4294967295/a.crl` for a name and resolved it. Now the package reads the forms
  itself, identically to glibc 2.36 on 300 023 generated strings without white space (100 000 of them in
  `tests/test_ogni_sistema_20261127.py`); a host with white space is refused by the URL check, as before.
- **The ML-DSA-65 key file of `MlDsaFileSigner.keygen` was not owner-only on Windows**: mode `0o600` is ignored
  there, so the file kept the entries its folder passes on: in a folder that grants others read, they could
  open it. Now inheritance removed and full control for the file's owner (OWNER RIGHTS, from the process token,
  not from `USERNAME`), SYSTEM and Administrators only (the set CPython 3.13 applies for mode `0o700`). The key file is created inside a private folder that has that ACL,
  inheritable, from the call that creates it (CreateDirectoryW with CPython 3.13's descriptor before Python 3.13,
  `mkdtemp` from 3.13), so it is owner-only from its creation; it is then moved to its name and given the ACL
  explicitly (`_write_owner_only_windows`; an existing key is never replaced; on a failure what was made is removed).
  Not covered: an account with full control of the key's folder can move entries in it.
- **A full non-blocking stdout was exit 74 on Windows** (declared, not measured, in 0.14.0): now it is waited for (above,
  "receipt not written").
- **A directory given as an input was refused on Windows with `PermissionError`**, not `not a regular file` as
  elsewhere: Windows refuses to open it before `fstat` can tell. Now the same message.

0.14.0 was released on 21 November 2026; its changes are the two 0.14.0 sections below (dated 20 November, the day of
the benches and of the decisions; they also hold the changes of 21 November).

### 0.14.0 — five defects still present in 0.13.0, found on 0.12.0 by two review benches (20 November 2026)

Each was reproduced on 0.12.0 and on 0.13.0 before it was fixed; `tests/test_banchi_20261120.py` holds the tests (on
0.13.0, 17 of its 24 tests fail — the 16 that name one of these defects and the one that names Decision 3 of the next
section — and the 7 that hold what must not change pass).

- **`pack.sign_pack` and `pack.anchor_pack` signed and recorded the `pack_sha3` field as read.** A pack file whose field
  named another pack's body got the producer's signature, or the ledger anchor, over that other pack. Both now recompute
  the digest from the body as the verifier does and raise `ValueError` (nothing written) when the field differs — the
  rule `pq_cosign` already applied. The same in `preservation`: `build_evidence_record` and `renew_hash_tree` took the
  declared field of each pack file, and `verify_evidence_record(record, pack_paths=…)` reported `data-objects-bound`
  PASS for a pack file carrying another body under the recorded digest; the three now recompute it (`ValueError`, and
  `data-objects-bound` FAIL). `interop.dsse.build_statement` (`to_dsse`), which wrote the `pack_sha3` a dict declares
  as the subject's `sha3_256`, recomputes it too (next section, Decision 3).
- **The trust store replay took a `trust` line that changes a trusted key.** `trust()` refuses another key for a trusted
  signer, but a line appended to the store with that key replaced it on reload, in the Python registry and in the Go,
  Java and Node verifiers (trusted-signer PASS for the new key); a `trust` line without `pq_pubkey` dropped the pinned
  post-quantum key, which `trust()` leaves in place. In the four now: another key, or another post-quantum key, in a
  `trust` line is a broken store (`trusted-signer` FAIL); a line without `pq_pubkey` keeps the pinned one. Changing a
  key stays `rotate`'s. The differential oracle gained three cases (0 disagreements over 209, Python 3.11.2, Go 1.27.0,
  JDK 27, Node 22.23.2).
- **`interop.dsse.from_dsse` read any statement as an in-toto Statement v1.** A `_type` other than
  `https://in-toto.io/Statement/v1` (in-toto attestation `docs/validation.md`: "Reject if `statement.type` !=
  `https://in-toto.io/Statement/v1`"), or a member name twice in one object, is now `verified: False` with the reason;
  `pack` is the predicate only when `predicateType` is OMEGA's, else `None` (the statement is returned as before).
  The other members the Statement v1 specification requires (`subject`, `predicateType`) are read too since the next
  section (Decision 3).
- **`preservation.verify_evidence_record` read any `time_source` as `asserted`.** A value other than `rfc3161` or
  `asserted`, or none, was an asserted SKIP and the record `valid: true`; it is now a FAIL (`time[i]-source`). No
  release of this toolkit has written another value.
- **`interop.aat.verify_chain`: pins on unsigned records, and digits that are not ASCII.** With `agent_kid` or
  `recorder_kid` an unsigned record, and with `tombstone_kids` an unsigned tombstone, is now a problem (the chain was ok
  and the pin never compared). The RFC 3339 pattern took any Unicode decimal digit (`２０２６-…`): RFC 3339 DIGIT is
  `%x30-39`; record timestamps, `deleted_at`, `checked_at` and `anchored_at` now refuse the others.

### 0.14.0 — six behaviours 0.13.0 documented and the same review benches flagged, decided and changed (20 November 2026)

Each was measured on 404b60b (the branch before these changes) and reproduced before it was changed;
`tests/test_decisioni_20261120.py` holds the tests (those that name the old behaviour fail on 404b60b). Verdicts change.

- **`authenticated` is true only for `trusted-signed`, and a trust store requires a signature** (the four verifiers; rule
  in *Graduated authenticity*). Measured on 404b60b: a pack signed by a fresh key under `signer_id` "bank-official", no
  trust store, was `authenticated: true`; an anchored unsigned pack, and an anchored pack whose `sig_alg` is unknown, were
  exit 0 beside `--trust-store` with no `trusted-signer` layer. Now `authenticated` is false without a trust registry (the
  `signed` tier stays a PASS, its text says the key is not checked and `signer_id` is not signed), and with a trust store
  those two packs are FAIL. Verdicts changed in the differential oracle: 36 of its 209 cases change `authenticated` from
  true to false and none changes its verdict; five cases are new (two with `authenticated` named, three FAIL beside a trust
  store): 0 disagreements over 214, Python 3.11.2, Go 1.27.0, JDK 27, Node 22.23.2.
- **The timestamp sidecar's form is judged without a trust anchor** (the four verifiers; rule in *Independent
  verifiers*). Measured on 404b60b: `tsr_b64` "not a token at all!!" was `rfc3161` SKIP "token recorded, not decoded or
  verified" and the anchored pack exit 0; a `validation_material` with a member nobody defined and `cert_count: "lots"`
  was read and printed as "captured: lots cert(s)". Now `tsr_b64` that is not canonical base64 of one DER SEQUENCE
  (absent, empty, not a string included) and a `validation_material` outside the closed shape are FAIL. Three real
  sidecars written by `stamp_pack` against public TSAs (tokens of 4 645 and 4 894 bytes, one with captured material)
  keep their verdict. Verdicts changed in the differential oracle: 2 of its 214 cases go from PASS to FAIL
  (`tsr-vm-crls-int`, `tsr-vm-crls-list-of-int`); the 5 cases whose token was `"AA=="` (not a DER SEQUENCE: they would
  FAIL on the token) now carry one DER SEQUENCE so that the layer they test still decides; 43 cases are new (17 token
  forms, 26 materials; the 36 FAIL cases also compare the FAIL text, one in the four): 0 disagreements over 257.
- **`interop.dsse.from_dsse` needs the caller's key; `identity_verified` in every result.** DSSE (secure-systems-lab/dsse
  `protocol.md`, v1.0.2, read 20/11/2026) verifies against the verifier's acceptable keys, and an envelope's `keyid`
  "MUST NOT be used for security decisions"; `publicKeyB64`, which `to_dsse` writes, is a key the envelope carries.
  Measured on 404b60b: `from_dsse(to_dsse(pack, anyone))` with no key was `verified: True`. Now, with no key given, the
  envelope is `verified: False` with the reason; `allow_embedded_key=True` asks for the old check explicitly (integrity
  under the carried key); `identity_verified` is true only when a signature verified with the caller's key. Also:
  `subject` must be an array of objects each carrying a `digest`, `predicateType` a non-empty string (in-toto
  `spec/v1/statement.md`), `pack` is None for a predicate that is not an object, and `build_statement` recomputes the
  subject's `sha3_256` from the body (`ValueError` when a declared `pack_sha3` differs). API change: the test calls that
  relied on the carried key now pass `allow_embedded_key=True`; fixtures with a declared digest over no body are real packs.
- **`preservation`: trusted time when a trust anchor is given; evidence record version 2.** With `tsa_ca_file`, an
  `asserted` time, or a token this host cannot check, is a FAIL (measured on 404b60b: `time[0]-asserted` SKIP, `valid:
  true`); a `tsa_ca_file` given that is not a non-empty string (`""`) is a FAIL too (`tsa-ca-file`), as in
  `interop.sigstore.verify_bundle`. New records carry `"record_version": 2` and their Merkle root is the Merkle Tree Hash of RFC 6962 §2.1 (unchanged
  in RFC 9162 §2.1.1, which obsoletes it; rfc-editor.org, read 20/11/2026): leaves and inner nodes in separate domains
  (0x00 / 0x01), no node duplicated. Measured on 404b60b: root[a, b, c] == root[a, b, c, c], and root[l1, l2] ==
  root[H(l1 ‖ l2)]. Records without `record_version` (every record written up to 0.13.0) verify as before and keep their
  version through renewals; any other `record_version` is a FAIL (`record-version`). Rule in the module docstring
  (RECORD FORMAT).
- **`interop.sigstore.verify_bundle(tsa_ca_file=…)` with no token, and `interop.sdjwt.verify(expected_aud=…,
  expected_nonce=…)` without `cnf`.** Measured on 404b60b: both `verified: True` (`checks` without `rfc3161`;
  `key_binding: "not_required"`). Now the check `rfc3161` is made and is False, and an `expected_aud` or
  `expected_nonce` given with `require_key_binding=None` requires Key Binding (RFC 9901 §7.3 step 1, Proposed Standard,
  November 2025, not updated as of 20/11/2026: the decision is the verifier's policy and "MUST NOT be based on whether
  or not a Key Binding JWT is provided"; an explicit `require_key_binding=False` still wins).
- **`chip_registry`: updates in order.** Measured on 404b60b: an older signed update applied after a newer one put
  `service-OLD` back. The kind is now `chip_attestation_registry_update_v2`, with `update_seq` (1 to 2^53−1) in the signed
  body; a registry applies an update only when its `update_seq` is greater than the last applied from the same signing
  key (`last_seq()`, keyed by the public key, and `ChipRegistry(last_seq=…)` across restarts; per key and not per
  `signer_id`, an unsigned label: with one key under two labels in the trust store, the older update re-labelled was
  applied after the newer, measured 21/11/2026); the old kind is refused with its reason;
  `publish_signed_update` takes `update_seq=` (keyword, required).
- **Temporary files.** Measured on 21/11/2026: a run of `verifiers/differential_oracle.py` that stopped on an
  exception left its cases, about 450 MB, in the temporary directory (the removal was the last line of `main`), and
  `tests/test_toolkit.py` left 5 directories and one file there on every run (284 KB). The oracle now removes its
  directory in a `finally`, also on SIGTERM and SIGHUP (a signal that arrives during the removal is ignored); the tests
  remove theirs (`addCleanup`). `tests/fuzz_toolkit.py` left its corpus directory (48 KB) on every run with
  `--findings-dir` (as CI runs it) or `--ablate`: now removed when the run ends by a return, an exception, Ctrl-C,
  SIGTERM or SIGHUP, kept only when violations were found and no `--findings-dir` was given. SIGKILL leaves both.
  Tested with a private `TMPDIR`.

0.13.0 was released on 20 November 2026; its changes are the two 0.13.0 sections below (both of 20 November).

0.12.0 was released on 19 November 2026; its changes are the three 0.12.0 sections below (18, 17 and 14 November).

### 0.13.0 — three defects found on 0.12.0 by a security review tool, each reproduced before it was fixed, and the same redirect class in four more fetchers (20 November 2026)

Found on 20 November 2026 by running a security review tool on 0.12.0, not by an outside report. The same tool, run on
a copy of 0.12.0 with a known defect put back (the weak-key check of Ed25519 reduced to a length check), did not find
it: a point it does not raise is not shown to be sound. `tests/test_sentry_20261120.py` holds the tests of this section.

**Capturing CRLs asked URLs named by certificates nobody had verified (server-side request forgery).**
`timestamp.extract_validation_material(fetch_crl=True)`, reached by `pack.stamp_pack(capture_ltv=True,
fetch_crl=True)`, gave the CRL distribution points of every certificate carried by the RFC 3161 reply to
`urllib.request.urlopen` after checking only the scheme: redirects followed, no bound on bytes, the token never
verified. Measured on 0.12.0 with a local TSA whose self-made certificate named
`http://127.0.0.1:<port>/latest/meta-data/...`: the GET arrived at that loopback service and its answer was written to
the `.tsr.json` sidecar under `crls_b64`. Who can do it: the TSA, or anyone on the path of a TSA asked over plain
http. The rule now, written in the docstrings of `timestamp` and `_crl_fetch` before the code (closed by
construction: what is not listed is not asked, and the reason is recorded):

- no URL is asked unless the token verifies against a trust anchor given by the caller — new parameters `ca_file`
  (both functions) and `expected_digest_hex`, `untrusted` (`extract_validation_material`). Without them, or when the
  token does not verify or the check cannot be run, `crls_b64` is empty and `crl_fetch` is `{"fetched": false,
  "reason": ...}`. **A caller of 0.12.0 that passed `fetch_crl=True` alone now gets no CRL until it passes `ca_file`**;
- only the signer's chain names a URL: the signer certificate and each certificate that issued one already in the
  chain (same name, signature accepted by `openssl verify -partial_chain`), each of which must itself verify under
  `ca_file`. The other certificates of the token are still listed in `crl_distribution_points` and never asked;
- a URL is asked only at a public address, judged as the address that is connected to: an IP literal in any form the
  resolver reads (`127.1`, `2130706433`, `0x7f000001`, `0177.0.0.1`, fullwidth digits, IPv4-mapped and other IPv6
  forms that carry an IPv4 address), a name by every address it resolves to; loopback, unspecified, link-local,
  private, shared, site-local, multicast, reserved and whatever `ipaddress` does not call global are refused, and so
  are `localhost`, a percent sign in the host, userinfo, a backslash, white space and every scheme but http and
  https. The connection goes to the address that was judged (the name is not resolved again), without the proxies of
  the environment; redirects are not followed; at most 8 MiB per CRL, 32 MiB and 16 URLs per capture, and `timeout`
  seconds for a whole answer;
- only a DER CertificateList is kept — RFC 5280 §4.2.1.13: "When the HTTP or FTP URI scheme is used, the URI MUST
  point to a single DER encoded CRL as specified in [RFC2585]" (rfc-editor.org, read 20 November 2026; RFC 5280 is
  not obsoleted) — recognised by its structure (§5.1); its signature and issuer are not checked: it is material for a
  later validation, as before;
- the captured material says whether the token was verified (`token_verified`: true, false, or null when no anchor
  was given) and, from `stamp_pack`, the transport of the reply (`tsa_transport`); an unverified capture carries a
  `note`. A TSA asked over plain http is not refused (public TSAs answer over http): what protects the reply is the
  verification against the anchor, and without it nothing is asked.

Reading the host as an address follows `cryptovalid_net.py` of cryptovalid-opencore (same author), written again here;
unlike it, a redirect is never followed and a name is resolved once.
Measured on four real tokens of public TSAs (DigiCert, Sectigo, FreeTSA, Apple; `ca_file` = this host's CA bundle): the
DigiCert and Sectigo tokens verify and the three CRLs of each chain are downloaded, byte for byte the six that 0.12.0
downloaded (same SHA-256); the FreeTSA and Apple tokens do not verify against that bundle and nothing is asked
(0.12.0 downloaded their four URLs unverified).
Declared limits: behind a proxy that is the only way out, no CRL is captured (the error is recorded); a server that
answers a distribution point with a redirect or with a PEM CRL is recorded as an error; a token whose signer is named
by subjectKeyIdentifier is not captured at all (`openssl ts` does not read it; unchanged); with https the server
certificate is checked against the system's trust store.
14 tests, on a lab made with openssl when they run (a root, an intermediate and a TSA; beside them a self-made
certificate, one issued by the root that is not an issuer of the signer, one issued by the root with the
intermediate's name and another key, and a copy of the intermediate signed by another "root"), with local servers and
no network: the real path through `stamp_pack` with a TSA nobody trusts (the measurement above) and with the caller's
anchor; no anchor, another anchor, another digest, a check that cannot be run, an answer of `verify` that is not
`True`; only the two distribution points of the signer's chain asked among six; a trusted chain naming ten URLs that
are not public; 400 generated addresses of the refused ranges in more than 3 500 URL spellings, none connected to,
and 780 spellings of public addresses that are (the control of the generator); more than 400 URLs outside the
grammar; 300 generated answers of a resolver with one address that is not public among public ones; an answer that
changes after the check; eleven statuses that are not 200 and a proxy in the environment; the byte bound and one
byte less, an answer without end, one byte at a time; 300 changed or cut CRLs, a certificate, a PEM CRL; the caps
per capture; TLS for the URL's name. On 0.12.0 all 14 fail: 1 on the defect itself (the GET arrived), 13
because they use the parameters or the module that were not there. 82 mutants on the new and changed lines: 74 killed
(67 at first, 7 more after tests were added for them); the other 8 give the same verdict on every input here —
verification with another anchor is behind the same `if`; the issuer's name is compared again by openssl; with
`-CAfile` OpenSSL 3.0 does not read its own store (tried with `SSL_CERT_FILE`); `urlsplit` lowercases the scheme;
"not global" and the carried IPv4 address never decide alone on Python 3.9, 3.11 and 3.13 (300 000 random addresses);
the read loop ends when the size to read reaches zero; a read of a whole chunk overshoots the bound by at most 64 KiB
before the same refusal.

**The same class in the four fetchers of a URL the caller gives: a redirect was followed and the answer was not
bounded.** `timestamp.stamp` (the TSA), `ots.submit` (the OpenTimestamps calendars, and so `ots.stamp_pack`),
`chip_registry.discover_online` and `chip_registry.fetch_signed_update_online` gave their URL to `urllib.request.urlopen`:
a redirect to another host was followed and the answer read whole. Measured on 0.12.0 with a local server answering
302 to a second one: a request reached the second server from each of the four, and `ots.submit` returned the second
server's answer as the calendar's `timestamp_b64`, which `ots.stamp_pack` writes in the `.ots.json` sidecar; a 70 MiB
answer of a calendar was stored whole. Now the four go through `_crl_fetch.ask`: the URL under rule 1 of `_crl_fetch`
(so userinfo, a percent sign in the host, a backslash or white space are refused); a redirect is never followed (a 3xx
is an error naming the status), any status but 200 is an error; at most 1 MiB for a TSA reply and for a calendar
answer, 64 MiB (`ledger.MAX_INPUT_BYTES`, the bound of every verifier input) for a registry feed or update; `timeout`
for each read, and an answer still arriving after `timeout` seconds in all is dropped. The address is NOT judged, as
it is for a distribution point: the caller chose it, and a TSA on the local network is legitimate. The proxies of the
environment are used as before. Declared: a TSA, a calendar or a feed that answers with a redirect now fails (the error
names the status) where 0.12.0 followed it. 3 tests (each of the four with 301, 302, 303, 307 and 308, and the same
servers without the redirect as the control; the bounds and one byte less; userinfo, a backslash, white space or
another scheme refused before any connection, and a status 201): all 3 fail on 0.12.0.

**`aat.verify_chain` was quadratic in a chain whose records each name their own recorder.** The session's recorder
(draft §5.2: one independent recorder; the genesis' `recording_component_id` when it is among the recorders, else the
first in code point order) was chosen with a `min()` over all recorders for every record. Measured on this host with
chains of 1000, 2000 and 4000 records, each naming its own `recording_component`: 0.30, 1.17 and 4.13 s on 0.12.0
against 0.07, 0.14 and 0.29 s with one recorder; now 0.07, 0.14 and 0.27 s. It is chosen once; the verdict and every
problem are the same: on 20 000 generated chains (13 601 with more than one recorder, 39 993 problems of this kind; none
of the chains valid as a whole) the outputs of `verify_chain` before and after have the same SHA-256, and a copy that
chooses the last recorder instead of the first gives another one (the control of the comparison).
The `aat` CLI read its input files (the chain, `--key`, `--pubkey`, `--epochs`) with `open().read()`: a FIFO in place
of any of them blocked it and a symlink to `/dev/zero` was read until memory ran out (measured). They now go through
`ledger.read_input`, the rule of the pack verifier since 25 September 2026: a regular file only, opened without
blocking, at most 64 MiB, read once; anything else is exit 2 with the reason. Line ends are read as before (CR LF and
CR as LF). Declared: a chain can no longer be given as a pipe (`/dev/stdin`, `<(...)`).
6 tests (3 000 generated chains checked against the rule computed record by record; `min` called at most once on 300
records; a FIFO in each of the four inputs; a device and a directory; the bound and one byte less; the three line
ends): 5 of the 6 fail on 0.12.0, 3 by behaviour and 2 because they call a function that was not there.
14 of 15 mutants on the changed lines killed; the 15th (no session recorder computed when there is only one) is
equivalent: the value is read only when there are at least two.

**`chip_registry.apply_signed_update` applied bytes it had not verified.** It verified the update pack from its path
(`verify_pack`) and then read the pack again from the same path, with `loads_bounded` instead of the verifier's strict
profile, and the signature sidecar a third time for `signer_id`. Measured on 0.12.0: a pack put in place of the
verified one between the two reads — nobody's signature, a sidecar naming another signer — was applied, its class
became known and `signer_id` was the forged name. Who can do it: whoever can write the directory the update is read
from while it is applied (`fetch_signed_update_online` writes its download to a directory of its own and was not
exposed). Now the pack and the files the verifier reads beside it (signature, timestamp and ledger sidecars) are each
read once with `ledger.read_input` into a directory only this user can enter; the verifier judges that copy, and the
classes, `pack_sha3` and `signer_id` come from the same bytes, parsed with `loads_strict`. A file beside the pack
that is there but is not readable is a refusal (`update not read: ...`), as it is a FAIL for the verifier;
`chip_classes` that is not a JSON object is a refusal (`chip_classes is not a JSON object`; on 0.12.0 an
`AttributeError`).
8 tests (the replacement at the instant `verify_pack` returns; 200 generated rounds replacing the pack, the sidecar or
both before, during — after the n-th read — or after the verification; each file opened once; six values of
`chip_classes` that are not an object; a failing or unreadable timestamp, ledger or signature sidecar, for a pack
named `.json` and not; a pack that is valid but only anchored, or signed with no trust registry named, and a signed
pack of another kind; `signer_id` that is not a string): 6 of the 8 fail on 0.12.0 — 3 on the defect, 1 on
the `AttributeError`, 1 only on the wording of a refusal that was a refusal there too, 1 because it calls a function
that was not there. 16 of 16 mutants on the changed lines killed.

### 0.13.0 — an AAT chain carrying an integer outside ±(2^53−1) verifies with a warning that names it (20 November 2026)

`aat.verify_chain` and `aat.verify_epochs` read foreign chains the ES6 way: an integer outside ±(2^53−1) is hashed as
the nearest double, so 2^53 and 2^53+1 give the same JCS bytes. RFC 8785 §3.1 requires JCS input adapted to I-JSON,
with numbers expressible as IEEE 754 doubles; RFC 7493 §2.2: a sender cannot expect such an integer to be treated as
exact. Measured on 0.12.0: a chain whose record carried 2^53 still verified, with no warning, after that integer was
changed to 2^53+1, a value that was never hashed; the same swap also passed `verify_epochs` against the epoch anchor.
The verdict stays the same (this release warns, it does not refuse; the AAT draft, -10 of 17 November 2026, says
nothing about integers beyond requiring RFC 8785), but each such record now gets one warning from each of the two
functions, with the JSON Pointers (RFC 6901) of the first five such integers in the record (members in key order,
array elements in index order; the detached `batch`, which no hash covers, is not searched) and how many more there
are, so a reader knows the value it holds may not be the signed one. `from_omega` and `anchor_epoch` already refuse
these integers and are unchanged. On the producing side (closed by construction): `sign_record` and
`sign_record_hybrid` refuse a record whose signed content (without `batch`) holds an integer outside ±(2^53−1), naming
the pointers — on 0.12.0 a signature made over 2^53+1 also verified for 2^53 — and `to_jsonl` refuses an integer whose
JCS text (RFC 8785 §3.2.2.3) is not its own digits — on 0.12.0 it wrote 2^53+1 as 9007199254740992 and 2^60 as
1152921504606847000 — while 2^53, whose text is its digits, is still written. `tombstone` and `close_record` hash the
record they replace or close the way `verify_chain` does and are unchanged; a signed tombstone goes through
`sign_record`.
`tests/test_aat_beyond_safe_int_20261120.py`, 8 tests: the swap above; 300 generated values (±(2^53−1), ±2^53, 2^60,
−2^64, booleans, 0 and random integers within the range, directly in `action_detail`, in a list and under a key with
`/` and `~`); a clean chain; the order and the five-pointer cap; `batch` not searched; a non-string key (a problem,
not a crash); the root pointer `""`; `verify_epochs` alone. 5 of the 8 fail on 0.12.0 (positive control); 18 of 19
mutants on the new lines killed, the 19th (excluding booleans from the check) is equivalent (|True| = 1; same output
on 20 000 generated values). Same class found on 19 November 2026 in another verifier of ours with a review tool;
found by that review, not by an outside report.
Four more tests in the same file for the producing side (2^53+1, −2^53−1, 2^64 refused by `sign_record`, the bound and
`batch` accepted; the hybrid refusal before any key is used; `to_jsonl` refusing 2^53+1, −2^53−1, 2^60, 2^64+1, 10^400
and writing 2^53, −2^53, 10^20, 2^53−1 unchanged): 3 of the 4 fail on 0.12.0, the fourth holds the bound; the refusals
need no key, so they run without `cryptography` too (only the test that signs at the bound is skipped there). Two more:
a tuple is an array for every check (`jcs` writes it as one; a first version of this change missed it, so 2^53+1 in a
tuple was signed, exported as 9007199254740992 and not warned), and a record `jcs` refuses (a key that is not a string)
is refused by `sign_record` and `to_jsonl` with `jcs`'s own reason (the first fails on 0.12.0; the second passes there
and guards that first version, which raised a comparison error from its own walk instead).

### 0.12.0 — attestations and timestamps made by others: ECDSA P-256 in DSSE, sigstore bundles, RFC 3161 tokens without their certificate (18 November 2026)

Measured on 18 November 2026 on real material of 24 public GitHub repositories (the latest release of each): 24 GitHub
artifact attestations — sigstore bundles v0.3 with a DSSE envelope signed in ECDSA P-256, 16 release attestations and 8
SLSA v1 provenances — and 1 message-signature bundle, carrying 17 RFC 3161 tokens (16 of GitHub's TSA, 1 of Sigstore's).
`tests/fixtures/real_github_20261118.json` names each one (repository, tag, digest, API path); the bundles are downloaded
when the test runs and are not in this repository. Before = the 0.11.4 wheel from PyPI, after = this tree, same files,
`tools/real_github_check.py measure`:

| | 0.11.4 | 0.12.0 |
|---|---|---|
| DSSE envelope verified with the key of the bundle's certificate | 0 / 24 (`verified: False`, `error: None`) | 24 / 24 |
| the same envelope with one character of the payload changed | `verified: False`, `error: None` — the answer given to the valid one | refused 24 / 24, each with `error` |
| RFC 3161 token verified against the TSA roots | 0 / 17, no reason | 17 / 17 at the token's genTime; 16 / 17 now (the 17th: `certificate has expired`, GitHub TSA certificate ended 13 November 2026) |
| the same tokens against another digest | 0 / 17 | 0 / 17 |
| bundle read and checked (`interop.sigstore.verify_bundle`) | no such function | 25 / 25; altered copy refused 25 / 25; another artifact digest refused 25 / 25 |

- **`interop.dsse.from_dsse` verifies ECDSA P-256 with SHA-256**, besides Ed25519, with the key the caller gives:
  `public_key=` (PEM or DER, a SubjectPublicKeyInfo or an X.509 certificate) or `public_key_b64=` (raw Ed25519 as
  before, or base64 DER). The signature is read as ASN.1 DER, strictly (re-encoded byte for byte), which is what
  sigstore and GitHub write (24 of 24), or as the raw concatenation r||s when it is exactly 64 bytes, which is the
  encoding of the ECDSA test vector in DSSE v1.0.2 protocol.md (that vector is a test here). **Every answer that is
  not `verified: True` now carries `error`**: no key, a key that is not Ed25519 or P-256 (RSA, P-384, …), a key that
  needs `cryptography` where it is absent, a signature that does not verify. A certificate is used for its key only:
  `key_source` says so. Fields DSSE does not define are ignored as envelope.md says ("Consumers MUST ignore
  unrecognized fields") and named in `unrecognized_fields`.
- **`timestamp.verify(..., untrusted=, at_gen_time=)`**. `untrusted` is a PEM file of certificates that are not
  anchors (`openssl ts -verify -untrusted`): the tokens of GitHub's and Sigstore's TSA do not carry the TSA
  certificate, so without it no verifier can check them. `at_gen_time=True` checks the chain at the genTime the token
  states (`-attime`), the rule of the Sigstore Client Spec §4.2.1 for these tokens (the TSA chain is verified "using
  the signed timestamp as the 'current time'"; sigstore/architecture-docs, client-spec.md, read 18 November 2026);
  the default stays **now**, and `at_time=` an
  instant of the caller (RFC 4998 §5.3). The result names the rule and the instant (`validation_time`: `now`,
  `at_time` or `gen_time`; `validated_at`) and, for a refused token, `reason` — among them "the token carries no TSA
  signer certificate and no certificate given as untrusted is it", "certificate has expired", "message imprint differs
  from the expected digest". Revocation is not checked at any instant: at genTime, a TSA key compromised after the
  fact could still date a token inside its certificate's validity; that is the price of the rule and the reason it is
  not the default.
  Both parameters work on a token whose signer is named by subjectKeyIdentifier too, and `gen_time_of` now reads the
  genTime of such a token (it returned None: `openssl ts` does not print it).
- **`interop.sigstore.verify_bundle`** (new) reads a sigstore bundle — protobuf-specs v0.5.2, media types
  `application/vnd.dev.sigstore.bundle.v0.3+json` and `…bundle+json;version=0.1|0.2|0.3` — and checks offline: the
  signature (DSSE, exactly one as the proto requires, or a message signature) with the key of the leaf certificate;
  the artifact or its SHA-256, when given, against the statement's subjects or the signed digest; each RFC 3161 token
  over the SHA-256 of the signature; and that a verified token's genTime, read to the whole second (a fraction is
  dropped), falls inside the leaf certificate's validity.
  **It does not verify** the certificate's chain to Fulcio or to GitHub's CA, the identity in the certificate (SAN,
  issuer, workflow), the Rekor entries (they are read and returned with `verified: None`), revocation, or the
  `validFor` window the trusted root gives each timestamp authority (sigstore_trustroot.proto: clients "MUST check
  timestamps against *both* the `valid_for` time range *and* the entire certificate chain"; here only the TSA
  certificates the caller gives are used), and for a
  bundle with no RFC 3161 token (8 of the 25) the time of signing: `not_verified` lists these in every result. So
  `verified: True` is "signed with the key in this bundle, over this artifact, at this time", not "sigstore verified":
  a bundle with a self-made certificate passes. The reader is closed: a field the proto does not define, a field given
  under both its names, two members of a oneof, a media type outside the four, a cosign bundle of the older format
  (`base64Signature`), and in a bundle given as text a member named twice, are each an `error`. The four media types
  are exercised by the tests with bundles built there; all 25 real ones are 0.3. Bytes are read as proto3 JSON reads
  them (either base64 alphabet, padding optional) and the signature is checked over the same bytes the RFC 3161
  imprint is checked over; a `publicKey` hint that is not the DSSE signature's `keyid` is refused (the proto: "MUST be
  exactly the same"), and so is a caller `public_key` that is not the key of the bundle's certificate.
- **The sentence "verifiable by the wider supply-chain ecosystem (cosign, slsa-verifier, in-toto)"** in the docstring of
  `interop.dsse` is about envelopes written here, and what was measured is this: an envelope written by `to_dsse` is
  verified by securesystemslib 1.6.0, the in-toto project's DSSE implementation, and refused when altered. It was not
  run through cosign or slsa-verifier. The docstring now says each direction.
- **SD-JWT: a `...` key that conveys no digest, and an `_sd_alg` below the top level, are named in the result**
  (`reserved_names_in_clear`). RFC 9901 §4.1 item 7 says the payload "MUST NOT contain the claims _sd or ... except
  for the purpose of conveying digests" and §4.1.1 that `_sd_alg` "MUST NOT be used in any object nested within the
  payload": both bind the issuer. The verifier's steps (§7.1, step 3.b) define an embedded digest and name no
  rejection for the rest, so such a credential still verifies, as before; until 0.11.4 nothing in the result said the
  names were there.
- **The Quick start ran into `AssertionError`** as written (`this pack is not anchored`): the line
  `pack.anchor_pack("pack.json", "pack.ledger.jsonl")` was missing. A test now executes the block from this file.
- Tests: `tests/test_uso_reale_20261118.py` (30 tests: keys in every form, raw and DER signatures, the DSSE vector,
  generated mutations of envelopes and bundles — none may be refused without `error` —, a local TSA whose tokens carry
  no certificate, an expired TSA certificate at genTime and now, the same on a token whose signer is named by key
  identifier, a bundle given as text); none of the 30 passes on the tree before these changes or on the 0.11.4 wheel. `tests/test_real_github_20261118.py` downloads the real sample (opt-in:
  `OMEGA_EVIDENCE_REAL_GITHUB=1`, `gh`, network).

### 0.12.0 — SD-JWT VC in ES256 with its `typ`; an RFC 3161 signer named by key identifier; current citations (17 November 2026)

Verdicts change, so this is a minor version. Measured on 17 November 2026 with OpenSSL 3.0.22, Python 3.9.25
(`cryptography` 50.0.0) and 3.14.8 (`cryptography` 50.0.2); every "before" is the tag v0.11.4 run with the new tests.

- **RFC 3161, a signer named by subjectKeyIdentifier** (RFC 5652 §5.3 allows it). `openssl ts -verify` cannot read such
  a token, so `timestamp.verify(..., ca_file=)` answered `verified: False` for a valid one: before, `{verified: False,
  crypto_verified: False, granted: False, imprint_ok: False}`; now `verified: True`, with `signer_named_by:
  "subjectKeyIdentifier"`. For that form the checks of `ts -verify` are made one by one (`_tsa_keyid`, ported from
  cryptovalid-opencore's SPEC §11 step 7): the reply read as strict DER (granted, TSTInfo, imprint), the CMS signature,
  the ESS signingCertificate(V2) attribute, the `tsa` field (names compared as OpenSSL's X509_NAME_cmp), and
  `openssl verify -purpose timestampsign` against `ca_file`. A token whose signer is named by issuer and serial number
  takes the same `openssl ts -verify` path as before. Tests: `tests/test_tsa_signer_key_id_20261117.py`, 12 cases on
  tokens made here with openssl (another digest, another CA, no timeStamping, no ESS attribute, an ESS certHash of
  another certificate, a `tsa` field naming another TSA or the same name in other letter case, not granted, a changed
  signature byte).
- **SD-JWT VC: ES256 and `typ`.** `interop.sdjwt.verify` accepted only EdDSA and did not read `typ`; ES256 is the
  algorithm OpenID4VC HAIP 1.0 (Final) §7 requires issuers, verifiers and wallets to support for the objects it lists
  (for a verifier, the presentation's signature such as the KB-JWT, and status information). Now
  the JOSE header is checked as ap2-evidence-pack's `check_jose_header` checks it: `crit` refused (RFC 7515 §4.1.11);
  `alg` ES256, Ed25519 or EdDSA; `typ` equal to "dc+sd-jwt" (draft-ietf-oauth-sd-jwt-vc-27 §2.2.1; another value with
  `expected_typ=`), compared as RFC 7515 §4.1.9 says (ASCII letters only folded, "application/" implied). Each
  algorithm verifies with one key type (`ALG_KEY`, RFC 7518 §3.4 and RFC 9864): ES256 a P-256 key, Ed25519/EdDSA an
  Ed25519 key; the issuer key may be a JWK or a PEM key as well as the base64 Ed25519 key of before. Before → now, on
  tokens made in the tests: an ES256 SD-JWT VC `False` ("alg must be EdDSA") → `True`; an EdDSA token with no `typ`,
  with `typ` "jwt", or with `crit` `True` → `False`; a P-384 key under ES256, a P-256 key under EdDSA, a JWK of
  another `alg` → `False`. Without `cryptography`, ES256 is `verified: None` (not checked here). Tokens written by
  `issue()` (EdDSA, `typ` "dc+sd-jwt") verify as before. Tests: `tests/test_sdjwt_es256_typ_20261117.py`; the SD-JWT
  fixtures of `tests/test_toolkit.py` now carry `typ`.
- **Key Binding JWT** (RFC 9901 §4.3, §7.3; OpenID4VC HAIP 1.0 §6.1.1.1). Until 0.11.4 an SD-JWT+KB was refused as a
  whole and a credential carrying `cnf` verified without a KB-JWT. Now `verify(..., require_key_binding=,
  expected_aud=, expected_nonce=, kb_max_age=300, kb_clock_skew=60)`: the policy is the caller's (§7.3 step 1); left
  at None it requires Key Binding exactly when the credential as presented carries `cnf` (HAIP), which SD-JWT VC -27
  §2.2.2.3 keeps in clear: a presented Disclosure of `cnf`, `exp`, `nbf` or another claim of that list is refused, and
  `issue()` does not write one (measured before this rule: a `cnf` or an `exp` in a Disclosure, withheld, gave
  `verified: True` with no Key Binding or no expiry). With Key Binding required: holder
  key `cnf.jwk` (P-256 or Ed25519, bound to the KB-JWT's `alg`), `typ` "kb+jwt" compared as RFC 7515 §4.1.9 says,
  `crit` refused, signature, `iat` within [now − 300 s, now + 60 s] (a choice of this module: §7.3 says "an acceptable
  window"), `aud` and `nonce` equal to the caller's values, `sd_hash` over the SD-JWT as presented, `exp`/`nbf` when
  present. A KB-JWT where none is required is refused, never accepted unchecked. Before → now: an ES256 SD-JWT VC +
  KB-JWT `False` ("an SD-JWT+KB is not supported here") → `True`, `key_binding: "verified"`; an EdDSA credential with
  `cnf` and no KB-JWT `True` → `False`. Tests: `tests/test_sdjwt_kb_20261117.py` (each step of §7.3 step 5 broken
  alone, a Disclosure dropped after the holder signed, the window edges). Still not covered: the issuer key from `x5c`
  (HAIP §6.1.1), `vct`, `status` (README, Standards).
- **ML-DSA-65 known answers rebuilt from NIST, and shipped in the wheel.** The KAT gate's vectors are now
  `pqbackends/vectors/nist_acvp_mldsa65.jsonl`, built by `tools/build_nist_acvp_mldsa65.py` from the NIST ACVP-Server
  JSON (commit 975de31, SHA-256 of both files pinned and checked before reading): 15 sigVer cases (NIST's pass and
  fail verdicts) and 2 empty-context sigGen known answers, one JSON object per line, read closed. They replace
  `acvp_mldsa65_sigver.txt`, whose sigVer lines were a byte-for-byte copy of a file of the elara-mesh project
  (AGPL-3.0), which the NOTICE of 0.11.4 did not say (NOTICE). Measured: no line of that file is in the new one; the
  NIST values of its 9 cases are (they are NIST's). And a defect: **the 0.11.4 wheel did not contain the vector file**,
  so an installed package never registered the ML-DSA-65 backend (`try_load()` on the 0.11.4 wheel: "KAT vector file
  unusable: FileNotFoundError"; a source checkout was not affected): the PQ co-signature of a pack was reported
  present-but-unverifiable, never verified. `pyproject.toml` now ships `vectors/*.jsonl`; on a wheel built from this
  tree `try_load()` registers the backend ("KAT gate passed on 5 NIST ACVP vectors (2 with the empty context)").
  Tests: `tests/test_nist_acvp_vectors_20261117.py` (every case against NIST's verdict, provenance equal to the tool's
  pins, closed reader).
- **Hand mutants** of the new and changed lines: 31 (RFC 3161, SD-JWT), 21 (Key Binding) and 11 (the claims SD-JWT VC
  keeps in clear), each killed or, for one, equivalent with OpenSSL 3.0.22.
- **`cryptography` >= 50.0.0** (was >= 3.4). OSV.dev, read on 17 November 2026: 21 advisories for 3.4, 2 for 49.0.0
  (GHSA-g6cj-pr64-35w5 = PYSEC-2026-3552, CVE-2026-69247, fixed in 50.0.0), 0 for 50.0.0 and 50.0.2. 50.0.0 has wheels
  for Python 3.9 (cp39-abi3); the CI's 3.9 job now installs exactly 50.0.0.
- **Citations.** The AKP thumbprint is RFC 9964 §6 (May 2026; it was draft-ietf-cose-dilithium-11); the known-answer
  `kid` of RFC 9964 Appendix A is the one tested before (same `pub`, compared byte for byte). Agent Audit Trail: the
  current revision is -09; this module still implements -04, and the README says what -05…-09 change and how this
  verifier answers. EU AI Act Art. 12: high-risk dates of Regulation (EU) 2026/1744. CRA dates re-read in the Official
  Journal text. Qualified time stamps: what Implementing Regulation (EU) 2025/1929 requires, and that this toolkit
  checks neither the qcStatements nor the Trusted List.
- **NOTICE** lists the third-party material (NIST ACVP vectors and where the earlier file came from, vectors and
  examples from RFCs); **SIGNING.md** says which keys sign the releases and how to check them.
- **No paid work.** "Contact and citation" no longer offers paid evaluation pilots: no paid pilot, support contract or
  commercial licence is offered (non-commercial open source).

### 0.12.0 — a renewed evidence record stays valid after its first TSA certificate expires (RFC 4998 5.3) (14 November 2026)

RFC 4998 section 5.3, step 2: "Each Archive Timestamp MUST be valid relative to the time of the following Archive
Timestamp"; only the last one "has to be valid at the time the verification is performed". Up to this change
`preservation.verify_evidence_record(..., tsa_ca_file=...)` checked every RFC 3161 token of a record at the current
time, so once the certificate of the TSA behind an early entry expired, a record renewed while that certificate was
valid became `valid: false` — the case renewal exists for. Measured on 14 November 2026 with OpenSSL 3.0.22 on a real
token, `test/fixtures/identrust/issue-104.tsr` of trailofbits/rfc3161-client at `7a85980` (genTime
2025-03-11T08:52:08Z, TSA certificate valid until 2026-01-17): `openssl ts -verify` fails with "certificate has
expired" at the current time and succeeds with `-attime` at its genTime.

Now the entries are checked from the last to the first. An RFC 3161 token is checked (`openssl ts -verify
-attime`) at the genTime of the next RFC 3161 token, passing over `asserted` entries, which prove no time. It is
checked now when there is no next token, when the next token is not verified (FAIL, SKIP, no token), and when an
entry between them does not bind the one before it (its `renewal[i]` layer is FAIL). The token of a
`timestamp-renewal` entry is checked over its `prev_binding`, the token of the initial entry and of a
`hash-tree-renewal` over its `merkle_root`: until the review of 14 November 2026 `merkle_root` came first for every
type, so a `timestamp-renewal` entry carrying an extra `merkle_root` was checked over that value, and a genuine token
over other data lent its genTime to an expired entry (record `valid: true`; measured). An entry is FAIL when the next
token's genTime is earlier than its own, or when its own genTime cannot be read and a next token lends it a time. A
token is FAIL, and lends no time, when its genTime is outside 1970-01-01 to 9999-12-31 or when its TSA certificate
chain does not verify at its own genTime: `openssl ts -verify` does not compare the genTime with the validity period
of the signer's certificate (measured on 14 November 2026 with OpenSSL 3.0.22: a token dated 59 days before its
certificate's notBefore verifies), and until that review such a token moved the check of the entry before it into the
past. Each `time[i]-rfc3161` layer that openssl checked names the instant it was checked at.
`timestamp.verify` takes `at_time` (an int of seconds since the epoch, 0 to 253402300799; anything else is
`ValueError`) and returns `validated_at` and, when openssl refuses the token, `reason` (the last field of openssl's
last error line that is not empty, a source file or a line number). `verify_pack` checks the `rfc3161` layer of a pack
without a trust anchor, so that layer is SKIP and never shows a reason; it would show it on a FAIL.
`timestamp.gen_time_of(tsr_b64)` returns the genTime a token claims (read in ASCII digits only), or None. Revocation is
still not checked, at either instant. The Go, Java and JavaScript verifiers do not verify RFC 3161 tokens or read
evidence records, so they are unchanged.

New tests: `tests/test_rfc4998_validity_time_20261114.py` (21; the tests that need a TSA build their own under one local
CA, with certificates that expire seconds after use or stay valid for an hour). 16 fail on
`533e4ad`; the 5 others (a renewal made after the expiry, an `asserted` renewal, a tampered renewal, a broken link, a
middle entry without a token) give the same result there. 34 targeted mutants of the changed lines are each killed by
it. It runs in CI. The unused `import json` in `preservation._pack_sha3_of` is removed.

### 0.11.4 — an RFC 3161 check that openssl cannot start, finish in time or read here is not a verdict (13 October 2026)

Measured on 0.11.3 (`6d712c8`) on 13 October 2026 with Python 3.11.2 and a token from a local TSA built with openssl.
`timestamp.verify(tsr_b64, digest, ca_file=...)`, on a valid token, returned `verified: False` — a verdict on the
token — when openssl could not be started (fork refused under `RLIMIT_NPROC` 1; the binary gone since `which`), when it
gave no answer within the timeout (15 s), and when the token's temporary file was refused (EFBIG under `RLIMIT_FSIZE`
0); with no usable temporary directory it raised a bare `FileNotFoundError`. `preservation.verify_evidence_record(...,
tsa_ca_file=...)` made the record carrying that token `valid: false` in the same four cases, and
`python -m omega_evidence.interop.aat verify ... --tsa-ca` exited 1 under `RLIMIT_NPROC` 1, for a token in an epoch
anchor ("does not verify") and for one in a record's `external_timestamp` ("not verified"). Now each case raises
`timestamp.CheckNotRun` (an `OSError`) with `cannot run openssl here: <reason>` (`... no answer within 15 s` for the
timeout) or `cannot write a temporary file for openssl: <reason>`, and the AAT CLI exits 74 with that message after
`receipt not written: ` as its one line on stderr, and nothing on stdout. Unchanged: without openssl
the result is `verified: None` (a SKIP layer), and a token that is not base64 is `verified: False`. Not covered: an
openssl that starts and then ends without an answer (killed by a signal, or exit 127 when it cannot load its
libraries; both measured with a stand-in for openssl) still gives `verified: False`. The pack CLI
`python -m omega_evidence` passes no trust anchor to `timestamp.verify` and starts no openssl: under `RLIMIT_NPROC` 1
its receipt for a pack with an RFC 3161 sidecar is byte for byte the one without the limit, before and after.

`tests/test_check_not_run_20261013.py` (now in CI) runs these cases as real processes: at `6d712c8` it fails 9 of its
14 tests on Python 3.9, 3.11, 3.13 and 3.14 (the other five are controls: a valid token, the two AAT runs without a
limit, openssl absent, a token that is not base64); none fail now. Of 14
mutants of the new lines, 14 are killed. Not changed by this release: the 188 cases of the differential oracle in the
four verifiers (and Python under `PYTHONUNBUFFERED`), 940 receipts written to a file, are byte for byte those of 0.11.3
(only `verified_utc` normalised), and the oracle still reports 0/206 disagreements. Measured on Linux, 13 October 2026.

Known limitation, not changed (measured on `6d712c8`, 13 October 2026): a run under a file size limit can leave
Python's own bytecode cache cut. CPython 3.9 and 3.11 write each `.pyc` with one raw write: from a copy without
`__pycache__`, one run of `python -m omega_evidence` (also `-m omega_evidence.verifier` and
`-m omega_evidence.interop.aat verify`) under a limit smaller than a module's `.pyc` (bash `ulimit -f 1`, or 512 bytes;
the package's `.pyc` files are 292 + n to 86 558 + n bytes on 3.9.25 and 343 + n to 159 519 + n on 3.11.2, n being the
length of the path of the directory that holds the package) left 19 of them cut (20 for
the AAT command) with `cryptography` installed, one more without it (`_ed25519_pure` is imported then; measured on
3.9.25), while the `.pyc` files under 1 024 bytes were written whole; and every later run, and every import, exited 1
with `EOFError: marshal data too short`. The failure
is loud — no receipt and no exit code of a verdict comes from a cut file — and lasts until `__pycache__` is removed or
`PYTHONPYCACHEPREFIX` points elsewhere; `python -B` and `PYTHONDONTWRITEBYTECODE=1` keep a cut file from being written but
do not help once one is there (measured on 3.11.2 on 14 October 2026: `EOFError` with either; corrected after 0.11.4,
whose text said they avoid the failure). Python 3.13.15 and 3.14.8 wrote no cut file in the same
runs; a cut file put there stops them as well. CPython fixed this upstream as GH-126606 ("don't write incomplete pyc
files"), backported to the 3.12 and 3.13 branches on 13 November 2024 (commits `df59b64589` and `ad1b23bf29`); the 3.9,
3.10 and 3.11 branches do not have it (read in their sources); the first point release carrying it was not checked
here. With pip's default install every `.pyc` is compiled at install time: a
run of `omega-evidence-verify` under `ulimit -f 1` left all 24 in place and the next run gave the receipt; installed
with `pip install --no-compile` (measured on 3.11) the console script behaves as `python -m` above.

### 0.11.3 — a receipt that was not written is exit 74, never the verdict's code (12–13 October 2026)

Measured on 0.11.2 (`864bef4`) on 12 October 2026 with real processes, on a valid and on a tampered signed pack, with stdout
on `/dev/full`, on a pipe whose reader had gone (`| head -c 0`) and closed (`>&-`) — the receipt never arrives in these
three: Node (`oeverify.mjs`) and Java (`OeVerify.java`) exited 0 on the valid pack and 1 on the tampered one with an empty
stderr (the Node write callback received the error and ignored it); Go did the same on `/dev/full` and died of SIGPIPE
(141) on the pipe; Python — `python -m omega_evidence` and `python -m omega_evidence.interop.aat verify|csv` — exited 120
with "Exception ignored … OSError" from the interpreter's last flush on a full stdout or a gone reader (1 with a traceback
when the receipt was over 64 KiB), and with stdout closed the outcome's own code (0 / 1, 2 for an AAT input error) in silence.

Measured again on 13 October 2026 on the first version of this fix (`5520cd8`, not released), with Python 3.9.25, 3.11.2 and
3.13.15: under `python -u` / `PYTHONUNBUFFERED` stdout is a raw file whose short write Python's text layer drops in silence —
appended to a file of 1 000 bytes under `ulimit -f 1`, both Python CLIs exited with the verdict's code (0, 1 or 2) and 24
bytes of the receipt, and a 71 162-byte receipt through `| head -c 100` exited 0; on a non-blocking stdout read 1 s late,
Python and Java exited 74 with 65 536 bytes of the receipt (71 162 and 70 996) in the pipe, where a blocking write would have
delivered it whole, and Python unbuffered exited 0 with them; a usage error with stderr full or its reader gone exited 120,
and with stderr closed the usage went to stdout (exit 1 on 3.9 and 3.11, 2 on 3.13); the AAT `-h` on a full stdout or a gone reader exited 120 (under `-u` 1 on 3.9 and 3.11, 0 on 3.13), and with stdout
closed exited 0 with the help on stderr.

Now, the same rule in the four pack CLIs and the AAT CLI: the receipt is written and flushed before the exit code is
decided; if the write fails, one line `receipt not written: <reason>` goes to stderr (if stderr fails too, nothing is
raised) and the exit is **74** (sysexits `EX_IOERR`), whatever the verdict. Python encodes the receipt as its stdout text
layer would (encoding, error handler, a byte order mark only where that layer writes one as the first thing written;
in process, after text the caller wrote to a `utf-8-sig` pipe, the receipt carries a second one) and writes the bytes to
`sys.stdout.buffer` in a loop that sees the count — a short count continues, a full non-blocking stdout is waited for in
`select`, nothing taken without waiting is an error — flushes before the exit code is decided and, after a failure, points
the descriptor behind the failed stream (from `stream.fileno()`, never the number 1 or 2) at the null device, so the
interpreter's last flush can no longer turn the code into 120; argparse's usage and errors go through a stderr write that
never raises (exit 2, nothing on stdout) and the AAT help through the receipt's writer (74 when lost); in process, a
`sys.stdout` with no bytes below it (`StringIO`) or no descriptor (a `TextIOWrapper` over `io.BytesIO`) gets the receipt; Node
exits from the write callback, with 74 when the callback carries an error, and on a regular file writes the receipt itself
in a loop until it is whole (Node's stdout on a file makes one `writeSync` and dropped what a short write left: 4 096 bytes
of a receipt over 64 KiB in a file limited to 4 096 bytes, exit 0, measured on 0.11.2 and on Node 22.23.2 and 24.19.0); Go checks the error of its write and receives
SIGPIPE on a channel, so a gone reader is an EPIPE error, not a signal; Java writes to fd 1 through the `FileChannel` of a
`FileOutputStream` (`System.out` swallows write errors) in a loop that sees the count, and waits out a full non-blocking
stdout (0 bytes taken) in sleeps of 1 to 50 ms, since the JDK's public API cannot poll fd 1 — the receipt is ASCII, so in any ASCII-compatible stdout encoding (the default,
Windows code pages included) the bytes are the ones `println` wrote; with a non-ASCII-compatible `-Dstdout.encoding`
(UTF-16) `println` wrote two bytes per character, and the receipt is now ASCII there too (measured on one receipt: 1 548 →
773 bytes). The exit codes 0, 1, 2
and 77 keep their meaning. Declared limit: with `>&-`, Node and Go reopen fd 1 on `/dev/null` before the program runs; there
the exit stays the verdict's (the table above).

Tests: `tests/test_receipt_exit74.py` (39 tests) runs the four pack CLIs and the AAT CLI as real processes on a valid and an
invalid input, with stdout to a file (the control: the verdict's code and the whole receipt), on `/dev/full`, on a pipe closed
before the start, through `| head -c 0` (the producer started 0.2 s after `head`: started together, a fast producer can write
into the pipe buffer before `head` exits — the kernel accepted the bytes, the write succeeded, and no program can know they
were never read; measured on Go, 1 run of 50), on `/dev/full` with stderr there too, and closed where the runtime sees it,
plus a 71 KB receipt on a pipe read 0.5 s late (whole, the same bytes as in a file apart from the `verified_utc` second) and in
a file limited to 4 096 bytes (`ulimit -f 4`: a short write, then EFBIG — 74); a short write of 24 bytes (a file of 1 000 bytes
under `ulimit -f 1`) in the four runtimes and, for Python, unbuffered too; a stdout that is non-blocking and already full when
the process starts, small receipts and the 71 KB one, buffered and unbuffered, in the four runtimes — the process must wait
asleep (in some 1-second window under 0.2 s of CPU; a loop retrying EAGAIN uses about 1 s) and, once the pipe is read, deliver
the whole receipt with the verdict's code within 0.5 s (the reader coming back at three phases a third of a second apart); a usage error with stderr full, closed and on a pipe whose reader has gone (exit 2,
nothing on stdout) in the four runtimes and the AAT CLI; the AAT `-h` lost (74); the receipt's bytes in five stdout encodings
and one error handler, to a new file, appended to one and to a pipe, buffered and unbuffered, against a second process that
writes the same text through Python's own text layer; `main()` in process with `sys.stdout` a `StringIO`, a `TextIOWrapper`
over `io.BytesIO` (with and without `write_through`) and after text the caller wrote first (also left
unflushed on a full non-blocking pipe: waited for, not 74); for the AAT CLI also the `--key`,
`--pubkey` and `--epochs` error objects and a CSV that an ASCII stdout cannot encode (74). Measured on this line on 13 October
2026 with Python 3.9.25, 3.11.2 and 3.13.15, Node 22.23.2 and 24.19.0, Go 1.27.1 and JDK 27: 39 tests green; the same file on
the 0.11.2 code: 34 do not pass (33 failures, 1 error: the positive control); on `5520cd8`: 9 fail. 53 mutants of the lines that write — among them the
text layer back in place of the byte loop, the count ignored, EAGAIN not waited for or retried in a spin (in the write, in the
flush, `select` with a zero timeout, Java's sleep replaced by a spin, Java's `FileOutputStream.write` back), the descriptor asked
for before writing, no fallback for a `StringIO`, a fixed encoding or error handler, the byte order mark always or never
dropped, argparse's own usage, help and exit back — 51 killed; the two alive are a guard no input reaches here (a write that
takes 0 bytes without EAGAIN) and the explicit flush of the stderr line, equivalent because Python's stderr is line-buffered
(3.9 on) or write-through and every line ends in `\n`. Six more on the review's additions: the caller's unflushed text not
waited for, or retried in a spin, Java's sleep uncapped, or 1 s — killed; alive, below the test's 0.5 s resolution, a cap of
400 ms and a sleep not reset after a write that took bytes (still at most 50 ms). Not reached by any input here, so not covered: the two `verifier error`
objects of the AAT CLI and the last-resort handlers of Go (`recover`) and Java (`catch (Throwable)`). A generative bench (not in
this repository) ran every CLI on four inputs (valid, tampered, a receipt over 64 KiB, a directory; for the AAT CLI an
unreadable chain and the CSV) × 13 stdout modes × stderr ok, full and closed × Python buffered and unbuffered — 588 runs per
tree with Python 3.11, Node 24, Go and Java, 336 with Python 3.9 and 3.13 alone, 84 with Node 22 — and counted the runs where
a receipt was lost without 74, a deliverable one did not arrive whole, a whole one carried another code, a 74 came without its
stderr line, or a traceback appeared: on 0.11.2 351 of 588 (Python 107 of 168 buffered and 107 of 168 unbuffered, Node 41 of
84, Go 41 of 84, Java 55 of 84), 214 of 336 on 3.9 and on 3.13, 41 of 84 on Node 22; on `5520cd8` 13 of 588 (Python unbuffered
11, Python and Java on the non-blocking pipe read late 1 each), 12 of 336 on 3.9 and 3.13, 0 of 84 on Node 22; on this line 0
in every one of them. Receipts to a regular file, the 188 pack cases of the differential oracle (its other 18
cases are command-line ones) in the four runtimes and once
more in Python unbuffered (against 0.11.2 buffered), 940 runs: the same exit code and the same bytes on 0.11.2 and on this line
apart from the `verified_utc` second (0 differences; the same comparison with one space added before the receipt's newline
finds 188 of 188).

### 0.11.2 — closed sidecars and ledger entries: a field nobody defined is never silent (11 October 2026)

Measured on 0.10.0 on 2026-10-10 and again on 0.11.1 on 2026-10-11 (the same three cases, the same silence) with a signed, anchored pack built by this toolkit: a `.sig.json` sidecar carrying a key
nobody defined (`x_unknown_2026`) verified `valid: true, authenticated: true` with no trace in the receipt (the sidecar
lies outside every digest, so nothing ever read that key); a ledger entry written with an extra top-level key — hash
recomputed over it — verified too; a pack WRITTEN with an extra top-level key, re-signed and re-anchored, verified
(its body is kind-defined, so the verifier cannot know the key is foreign). Now (`verifier.py`): the signature sidecar is
a closed object (`SIG_SIDECAR_KEYS`: `signer_id`, `sig_alg`, `public_key_b64`, `fingerprint`, `signed_pack_sha3`,
`signature_b64`, `signed_utc`, `pq_sig_alg`, `pq_public_key_b64`, `pq_signature_b64`) and so is the RFC 3161 sidecar
(`TSR_SIDECAR_KEYS`: `digest_sha256`, `tsa`, `tsr_b64`, `stamped_utc`, `validation_material`) — any other field is a
`producer-signature` / `rfc3161` FAIL that names it; every ledger entry's top level is exactly `idx, ts, data, prev_hash,
self_hash` plus the two anchor fields the r4 rule reads there (`anchored_pack_sha3`, `anchored_utc`) (`LEDGER_ENTRY_KEYS`)
— a foreign field is a `ledger-chain` FAIL naming the entry and the field; the pack's
own top level keeps its kind-defined body and the receipt now carries a `pack-fields` layer (SKIP) that LISTS the body
keys beside the format's four, so an auditor sees what the format did not judge. Tests: `tests/test_closed_schema_20261010.py` (5), each case built in a
temporary directory removed at the end; the intact pack is the positive control.

**Go, Java and Node aligned (11 October 2026).** `verifiers/go/pack.go`, `verifiers/java/OeVerify.java` and
`verifiers/js/oeverify.mjs` apply the same three closures with the same lists (`SIG_SIDECAR_KEYS`, `TSR_SIDECAR_KEYS`,
`LEDGER_ENTRY_KEYS`, `PACK_FORMAT_KEYS`), the same detail text (`malformed sidecar: field(s) outside the closed schema: <keys>`,
`<ledger>: N entry(ies) with a top-level field outside the closed schema, first at idx I: <keys>`, keys in code-point order, cut
as the reference cuts them — the keys at 120 code points, the ledger path never: until the review of 11 October 2026 the whole
detail was cut at 200, and under a ledger path of about 150 characters the key fell out of it in the four) and the same `pack-fields` SKIP layer; the RFC 3161 closure sits in their `timestamp` layer, the
reference's `rfc3161` (a naming difference older than this change, declared). `verifiers/differential_oracle.py` carries thirteen
`closed-*` cases (one under a path longer than 200 characters, two with keys past the 120-code-point cut, one outside the BMP), each with its expected verdict and with the (status, detail) of the layer that carries the rule compared across
the four; `verifiers/closed_schema_mutants.py` is a generative, differential bench over the same rule (random keys at every
closed level, wrong types, duplicates, the controls that must stay PASS; the expected class comes from this section, never from a
verifier; the foreign key must be NAMED), run by `tests/test_closed_schema_mutants.py`, which also proves the bench can go
red; the CI workflow runs the oracle with its `closed-*` cases, not this test. Measured on this line on 11 October 2026: the
oracle 0/206 on Python, Node, Go and Java 27 (10/206 against the Go/Java/Node of 0.11.1, the positive control); the bench 100
mutations GREEN on the four; the three silent cases of 0.11.1 are three named FAILs.
### 0.11.1 — deep JSON is refused by a bound, not by the interpreter (4 October 2026)

The release build of 0.11.0 ran its tests on the newest Python (3.14) and two failed. **An SD-JWT whose payload is valid
JSON nested 100000 levels deep, correctly signed, verified as `verified: true` there**, while Python 3.9, 3.11 and 3.13
refused it: the refusal rested on `RecursionError`, whose depth varies with the Python version and, since 3.14, with the C
stack of the host (on this author's machine Python 3.14.8 still raised; on the CI runner it parsed). The DSSE reader was
affected the same way (its verdict stayed a reject, its reason changed).

- **One explicit bound, the one `loads_strict` already applied to packs: 512 levels, checked by a linear pre-scan before
  parsing** (`ledger.loads_bounded`). It is now used wherever untrusted JSON decides a verdict: DSSE envelopes, SD-JWT
  payloads, headers and Disclosures, OpenTimestamps sidecars, AAT JSONL and epoch files, `chip_registry` updates and
  online discovery, and the packs bound by a preservation record.
- Tests: 600 levels — which every Python parses — are refused in DSSE and SD-JWT; 500 levels still verify (control). On
  0.11.0 the 600-level cases fail on all four Pythons (3.9, 3.11, 3.13, 3.14).
- The bound is measured at its edge: 512 levels verify and 513 are refused, for arrays and for objects; brackets inside
  strings and behind escapes are not nesting; 600 sibling arrays or objects are not depth.
- SD-JWT: the walk that applies the Disclosures used a dict comprehension, which on Python 3.9 and 3.11 is a call of its
  own (two frames per level): a payload of 498 to 512 nested objects, inside the bound, was refused there with
  `RecursionError` and verified on 3.13 and 3.14. It is a loop now; 512 nested objects verify on all four.
- CI runs the test matrix on Python 3.14 as well.

Measured before the tag: `tests/test_toolkit.py` 161 tests and `tests/test_stamp_granted.py` 6 on Python 3.9.25, 3.11.2,
3.13.15 and 3.14.8, each with and without `cryptography`.

### 0.11.0 — malformed inputs rejected as the specs say, and an RFC 3161 mark only for a token for this digest (4 October 2026)

An audit of the verifiers (30 September 2026) and its review rounds. Each change of behaviour in the Python package has a
test that fails on the code before it; the new note of the Go, Java and Node verifiers was measured on a bench, not by a test.
**What changes for a user of 0.10.0** is listed at the end of the entry.

- **DSSE (`interop/dsse.py`)**: base64 as DSSE v1.0.0 asks verifiers to accept it — standard or URL-safe, one alphabet per
  string, padding only at the end, length a multiple of 4, no whitespace — with the same verdict on Python 3.9, 3.11 and
  3.13. `payload`, `payloadType` and `signatures` are required; a `payloadType` other than `application/vnd.in-toto+json`
  is rejected; a body that cannot be parsed as UTF-8 JSON is rejected even under a valid signature; NaN and Infinity are
  not JSON. A malformed envelope is `verified: false`, never a traceback.
- **SD-JWT (`interop/sdjwt.py`)**: `verify()` applies RFC 9901 §7.1 and rejects the whole token when a step fails (an alg
  other than EdDSA, an `_sd_alg` other than `sha-256`, a Disclosure of the wrong shape or not referenced, a repeated
  digest, a claim name that is not a string, is `_sd` or `...`, or is already present, an `exp` or `nbf` that is not a
  finite number or not satisfied), and the format rules of §4.2.1 and §4.2.4.1; BASE64URL is read strictly (RFC 7515).
  `issue()` refuses what `verify()` would reject: keys that are not strings or are `_sd`, `...` or `_sd_alg` anywhere, a
  disclosed name already in clear, NaN or Infinity.
- **Preservation records (`preservation.py`)**: an RFC 3161 token is checked as `timestamp.verify` reports it — PASS or
  FAIL against `tsa_ca_file` (new, optional), SKIP when it is recorded but not verified. Up to 0.10.0 the layer read a
  key that `verify()` never returns, so a record with an RFC 3161 token was always FAIL. **Verdict change:** an archive
  timestamp that declares `time_source: rfc3161` with `tsr_b64` missing, empty or not a string is a FAIL, not a SKIP: the
  token is what makes the claim of trusted time verifiable (RFC 4998 §4.1 makes `timeStamp` the one field of an
  ArchiveTimeStamp that is not OPTIONAL). A malformed record is `valid: false`, never an exception.
- **`timestamp.stamp` records `anchored: true` only for a reply carrying a token whose imprint is the requested digest.**
  Any HTTP body — an error page, a rejection, a genuine token for another digest — was recorded as anchored with its bytes
  as `tsr_b64`. The reply is read with `openssl ts -reply -text` (one parser, shared with `verify`). A token whose CMS
  signature is broken is still anchored at stamp time and refused by `verify` with the TSA roots: proving the signature
  needs the trust anchor, which is the verifier's job. `tests/test_stamp_granted.py` (a local TSA built with openssl behind
  a local HTTP server) now runs in CI.
- **`timestamp.verify` notes say what happened**: «no token recorded» when `tsr_b64` is missing, empty or not a string;
  «token recorded, not decoded or verified» without a trust anchor (it said «token decoded» before any decoding). The Go,
  Java and Node verifiers said «RFC 3161 token present and bound to the pack» for a sidecar with no token; they now say
  «no RFC 3161 token recorded», as Python does (status SKIP in the four, unchanged).
- **`ots.py`**: a sidecar that cannot be read or parsed is status `malformed`; the docstring no longer says the
  opentimestamps package verifies on Bitcoin when installed, which the code does not do.
- `timestamp`, `chip_registry` and `interop.aat` close every file and HTTP response they open.

**What changes for a user of 0.10.0.** An archive timestamp declaring `rfc3161` without a token now fails
`verify_evidence_record`; a preservation record with a genuine token is no longer always FAIL; DSSE envelopes and SD-JWTs
that 0.10.0 accepted against the specifications are rejected; a digest spelled with colons (`aa:bb:…`) is no longer
anchored by `stamp()` (`verify` already treated it as another digest).

Measured before the tag: `tests/test_toolkit.py` 160 tests and `tests/test_stamp_granted.py` 6 on Python 3.9.25, 3.11.2
and 3.13.15, each with and without `cryptography`; `tests/fuzz_toolkit.py` 3000 iterations, 0 violations;
`verifiers/differential_oracle.py` 0 disagreements of 193 here (Node 22, Go 1.24, Java 17: 9 cases not assessable on
this host); the CI run on the tagged commit measures Node 24, Go 1.27 and Java 27.

### 0.10.0 — two limits that were not declared, and a silent downgrade (28–29 September 2026)

(a) and (b) were found on 28/09/2026 by an independent review of 0.9.1 and confirmed by measurement before any code was
written; neither was stated anywhere in the 0.9.1 documentation. (c) was found the same day by the fuzzer added in this
release. The fixes are in this release; the description of what was wrong is this entry. **What changes for a user of
0.9.1** is listed at the end of the entry.

- **(a) Several processes appending to the same ledger corrupted it.** Up to 0.9.1 `Ledger.append` was guarded by a
  `threading.Lock` only, so two *processes* (not threads) writing the same file interleaved their lines: measured on
  commit `6728ced`, 4 processes × 200 appends left 601 lines of 801, `verify()` FAIL, 399 duplicate `idx`; another run
  gave 401 lines and 200 duplicates. 0.10.0 holds an exclusive advisory `fcntl.flock` on the open ledger file for each
  append (shared for a load); under it the instance first replays what other writers appended since its last write, so
  every entry links to the last hash on disk and carries the next `idx`. POSIX only: on Windows there is no `fcntl` and
  the ledger has one writer process (until 0.14.1, which locks with `msvcrt.locking` there), advisory only, not reliable
  on NFS — all stated in `ledger.py` and below. The test
  suite now has N threads and N processes appending to one ledger, plus a positive control that disables the lock and
  must break the chain. Cost and the full measurement: "Performance and robustness" below.
- **(b) The AAT export (`aat.jcs`, strict mode) accepted exactly ±2^53.** `omega_evidence/interop/aat.py` refused
  `abs(x) > 2**53`, so 9007199254740992 and −9007199254740992 went through the export while `canonical.py`, `ledger.py`
  and the Go, Java and Node verifiers refuse anything outside ±(2^53−1) — the I-JSON bound (RFC 7493 §2.2; RFC 8785
  Appendix B note 1). The exported text was still correct (2^53 is exact as a double, ES6 prints it as
  `9007199254740992`), so no hash changed; what was wrong is that one bound in the package was one integer wider than the
  other, and the docstrings said "beyond 2^53" where the rest says "outside ±(2^53−1)". 0.10.0 imports the package
  constant (`canonical._SAFE_INT`) into `aat.py` instead of a second hand-written number; strict export now refuses
  ±2^53, accepts ±(2^53−1); the verify path (`strict=False`) is unchanged (an out-of-range integer is serialised as ES6
  would serialise the double). Test `test_jcs_strict_integer_bound_20260928` covers 2^53−1 / 2^53 / −2^53 / 2^53+1 and
  contains its own positive control (with the 0.9.1 bound put back, the test sees 2^53 accepted). The text of the AAT
  Internet-Draft -04 (IETF archive, 115 736 bytes, SHA-256 `c75a8fdf…`, read on 28/09/2026) contains no integer of 16
  digits or more and no test vector, so no published AAT vector sits on this boundary; no fixture in this repository
  uses 2^53 exactly. Nothing that verified before verifies differently now: only an export of a record carrying exactly
  ±2^53 changes, from accepted to refused. `ledger.py` had its own copy of the same number; it now imports the one
  constant too (no behaviour changes; the test asserts the three names are one object).
- **(c) A one-bit change of `sig_alg` downgraded a signed pack silently.** Since 0.7.0 the producer-signature layer
  accepted `sig_alg: "ed25519"` only and reported any other string as an "unsupported algorithm" SKIP — in the four
  verifiers alike. Measured on 28/09/2026 by the seeded fuzzer (seeds 1 and 2: `"eD25519"`, `"ed2 5519"`): on a pack that
  was signed AND anchored, that SKIP left the verdict `PASS` / exit 0, with `authenticated: false` — the pack fell from
  `signed` to `anchored` and nothing but the `authenticated` field said so. No forgery, but a silent downgrade of the
  tier that a relying party reading the exit code would not see. 0.10.0, the same in Python, Go, Java and Node:
  - a `sig_alg` that is a **non-canonical spelling of a supported name** — the name folded to ASCII lowercase letters and
    digits, everything else dropped, equals `ed25519`: `"eD25519"`, `"ED25519"`, `"ed2 5519"`, `"ed-25519"`,
    `"ed25519\n"`, `" ed25519"`, a zero-width space appended — is a **FAIL** of the producer-signature layer ("sig_alg is
    not the canonical name of a supported algorithm"): no producer writes such a name, so it is a judgment about the
    sidecar, not an absence;
  - a **genuinely unknown** name (`"rsa-pss"`, a post-quantum name in the classical field, a name with a non-ASCII
    look-alike letter — declared limit: such a letter makes the name unknown, not a variant) stays a SKIP, the pack
    earns the tier its other layers give it, and the SKIP is never silent: the layer reads "signature present, algorithm
    unsupported, not verified: <name>" and the authenticity layer carries "— a signature is present but its algorithm is
    unsupported and was not verified" (also when the pack then fails for want of an anchor);
  - **`--require-signed`** in the four CLIs (`verify_pack(..., require_signed=True)` in the library; one dash or two, no
    value on the flag, as the other boolean) is fail-closed on the classical layer: a pack with no signature sidecar
    ("signature required but the pack is not signed") or with a signature that could not be verified is `FAIL`, never
    `anchored`; a verified signature (canonical name, or the legacy sidecar without `sig_alg`) satisfies it.

  Measured on 29/09/2026 on this tree, the four verifiers on 32 sidecar / flag shapes: the same verdict, exit code,
  `authenticated` and the same two layer texts in all four. The differential oracle gained 32 `sig_alg` cases with an
  expected verdict each — for every `sig-alg-` case the oracle also compares the (status, detail) of the producer-signature
  and authenticity layers, so the reason is one reason in the four — and one CLI-grammar case: 0 disagreements over 193
  cases with the four verifiers on 29/09/2026; 37 of the `sig-alg-` cases run against the four 0.9.1 verifiers
  (Python, Go, Java and Node built from commit `6728ced`) are red on 32 of them and green only on the 5 whose behaviour
  did not change (positive control). The fuzzer gained the property "no silent downgrade" (a mutator that produces
  spellings and unknown names, and a second `require_signed` call on every mutant) and two positive controls that
  disable the canonical-name rule and the requirement (26 and 160 violations seen on the smoke seed); the unit tests a
  class that is red on 0.9.1 (11 spellings verify `valid` there) and carries its own positive control.

  **What changes for a user of 0.9.1.** (1) Any sidecar whose `sig_alg` folds to `ed25519` without being exactly
  `ed25519` now verifies `FAIL` where it verified SKIP + the tier of its other layers. The producer of this toolkit has
  only ever written `"ed25519"`; only hand-written or altered sidecars are affected. (2) The text of the SKIP for an
  unknown algorithm changed from "unsupported sig_alg: X" to "signature present, algorithm unsupported, not verified: X",
  the authenticity texts changed as described above, and Python's "anchored … — ledger" is now the wording of the other
  three (layer `detail` strings are declared non-normative; the verdict tuple is unchanged for these). (3) A new flag
  and a new keyword argument, both opt-in; nothing changes for a caller who does not pass them. (4) `verify_pack`'s
  `authenticated` is computed from the same three booleans as in Go, Java and Node (signature PASS, registry not
  refusing, integrity PASS) instead of being read off the wording of the authenticity layer — the same value in every
  case the oracle and the tests exercise. (5) **A ledger truncated or replaced under an open `Ledger` instance is refused**:
  the next `append()` raises `RuntimeError("ledger truncated by another writer …")`, and so does every later one from that
  instance — recreate the `Ledger` after a log rotation (`os.rename` + a new file) or any external truncation. 0.9.1 went
  on writing a fresh file starting at the next `idx` with a broken chain, silently (measured on `6728ced` by the 29/09
  review). In batch mode both versions keep writing to the old inode through their open handle. A filesystem that
  refuses `flock` makes `append()` raise `OSError` (not wrapped). (6) Go: the exported `VerifyPack` keeps its 0.7.0
  signature; the requirement is `VerifyPackRequireSigned(…, requirePQ, requireSigned)`. Java keeps the 5-argument
  `verifyPack` and adds a 6-argument one; Node takes `requireSigned` in its options object. (7) The private Python helper
  `verifier._check_signature_and_trust` returns a 4-tuple (a fourth element saying why the layer is not PASS) instead of
  a 3-tuple. (8) `Ledger.entries()` and `raw_entries()` read the file as one snapshot under the shared file lock, like
  `verify()` (0.9.1 read line by line with no lock, so a concurrent writer's half-written line could in principle be
  seen); the lock is released before the first entry is yielded, so appending while iterating cannot deadlock, and the
  text is held in memory while iterating. (9) The Node verifier writes its receipt and exits only once the write is
  drained: with a receipt longer than a pipe buffer (64 KiB, e.g. a layer detail quoting a 70 000-byte `sig_alg`) a piped
  reader got 65 536 bytes of unparsable JSON in 0.9.1; the oracle now carries that case (the four write it whole to a
  blocking pipe; to a non-blocking one read late, Node and Go did too, while Python and Java left 65 536 bytes of a 71 KB
  receipt in the pipe — on 0.11.2 with exit 120 for Python, 0 for Python unbuffered and for Java, measured 13/10/2026 — until
  0.11.3, see *0.11.3*). A write that FAILED was not covered: the
  callback received the error and ignored it, so with stdout full or its reader gone the exit was still 0 or 1 and the
  receipt lost, until 0.11.3 (now 74, see *0.11.3*).

### Corrections (2026-09-26)

- Small-order keys allow a forgery on any message, not on "a share of messages" (correction to the 0.9.1 notes). The
  0.9.1 note said that, for the small-order points other than the identity, a forgery holds only "on a share of
  messages". By the verification equation, that is true of one fixed construction (R = identity, S = 0), but it
  understated the risk: with any small-order public key A, of order n = 2, 4 or 8, anyone can produce a signature on any
  message. Pick S and a guess g for k mod n, set R = [S]B − [g]A, compute k = H(R ‖ A ‖ M) mod L as the verifier does,
  and retry until k ≡ g (mod n); each try succeeds with probability about 1/n. Measured on 2026-09-26 with curve
  arithmetic written for the measurement, not this repository's code: for each of the 8 small-order public keys, a
  signature on one message chosen in advance verified under OpenSSL, through Python `cryptography` (1 to 16 tries) and
  through Node 22 `crypto` (1 to 17 tries) — the same backend, so one measurement, not two independent ones. In the
  Python probe, the same construction against an ordinary key verified 0 times in 2000 (null control). The refusal of
  these keys added in 0.9.1 is unchanged; this corrects only the description of what it prevents. The source comments
  that repeated the wording are corrected too.
- The SBOM license of 0.7.0 to 0.9.1 was wrong. The CycloneDX SBOM attached to the 0.7.0, 0.8.0, 0.8.1, 0.8.2, 0.8.3,
  0.9.0 and 0.9.1 releases declares `AGPL-3.0-or-later`; the package is `Apache-2.0` (LICENSE and `pyproject.toml` at
  each of those tags). The release script had the license hard-coded; it now reads it from `pyproject.toml` and fails if
  none is declared. The earlier assets are left as published, since a replaced asset would no longer match the published
  SHA256SUMS nor the copies already downloaded; this entry is the correction.

### 0.9.1 — inputs, sidecar fields, verifier faults and memory (25–26 September 2026)

Found by an adversarial review (NEMESIS) of 0.9.0 on 25/09 and by an independent review of the ledger reading on 26/09.
The verdicts below are the same in the Python reference, Node, Go and Java; where the four differ in how they get there,
it is said. Numbers dated 25/09 come from the author's measurement records, which are not part of this repository, and
were not re-measured for 0.9.1; the oracle cases and tests that exercise each rule are in the repository and run with it.

- **Small-order Ed25519 keys refused (25/09).** With the identity key as public key, R=identity, S=0 is a valid
  signature on every message; the other small-order points admit such forgeries on a share of messages (the hash depends
  on R, so not on every one; not measured here); a non-canonical encoding (y >= p) is refused because the key has no
  unique encoding. Measured with the identity key through Python `cryptography` and Node: a forged pack signed that way,
  with that key pinned by the relying party, verified as valid and authenticated; the Go and Java verifiers received the
  same guard without a measurement of their behaviour without it. The four now refuse those keys with the same list (8
  small-order encodings, 2 with the sign bit on x = 0, every y >= p). The list was checked against curve arithmetic in
  Python (0 disagreements on 48 special and 200 000 random keys); that the four verifiers apply it alike rests on 6 oracle
  cases, all FAIL in the four.
- **Only regular files are read, without blocking, and read once (25/09).** A FIFO in place of the pack, a sidecar, the
  ledger or the trust store blocked all four verifiers; a symlink to `/dev/zero` exhausted memory in at least one verifier (Java reported the
  `OutOfMemoryError` as a `FAIL` of the pack). Each file is now opened with `O_NONBLOCK` (Python, Node, Go) and accepted
  only if the opened descriptor is a regular file; anything else fails its layer exactly as an unreadable file does
  (`pack-json`, `producer-signature`, `ledger-chain`, `rfc3161`/`timestamp`, `trusted-signer` FAIL — the outcome a
  directory in that position already had). The JDK has no `O_NONBLOCK`: Java checks the type on the path right before
  opening, so a FIFO in place is never opened, but one swapped in between that check and the open can still block it (a
  race the other three close by checking the descriptor).
- **One input bound, the same number in the four: 64 MiB (67 108 864 bytes) per file (25/09)** — and therefore per
  ledger line. Before: 256 MiB in Node and Java, a 64 MiB line buffer in Go that no document mentioned (its pack and
  sidecar reads were unbounded), no bound in Python. A file of 64 MiB + 1 byte now fails its layer in all four; files
  between 64 and 256 MiB that the previous limit of Node and Java admitted are refused. On the input shapes of the 25/09
  record (one ledger line of 64 MiB, a ledger of 161 200 lines, a pack field and a sidecar field of 64 MiB, in ASCII,
  with `é` escapes and with raw 3-byte UTF-8), measured on 25/09 before the line reader of 26/09, peak RSS: Python 3.11
  397 MiB, Go 1.27.1 517 MiB, Node 22.23.2 501 MiB, Java 27 1325 MiB — the JVM grows its heap lazily up to its default
  maximum (1618 MiB on that 6.3 GiB host), so what Java needs is the smallest heap that still verifies every shape: 389
  MiB (`-Xmx`); for Node, 304 MiB (`--max-old-space-size`). Below that heap Java answers `NOT_ASSESSED` (see "A fault of the verifier" below); a
  V8 heap exhaustion or a Go runtime out-of-memory is fatal in the runtime itself and cannot be turned into a receipt.
  To stay within the bound, three copies were removed: Node hashes the canonical form part by part instead of joining it
  (and escapes strings in bounded chunks), Java validates UTF-8 in a streaming pass, decodes each file once and hashes in
  64 KiB spills; the bytes produced are the same as before (checked on 25/09, record not published).
- **The ledger is read one line at a time (26/09).** The bound alone did not keep memory in check: a ledger of 64 MiB
  made of many short lines was split into all its lines at once. Measured on the code of this release before the line
  reader (`474122b`, which already has the bound and the fault guard), under `prlimit --data` 2.5 GB, peak RSS:
  67 108 864 empty lines — Python, Node and Go answered FAIL at 611, 1018 and 1701 MiB, Java answered `NOT_ASSESSED` (out
  of memory, 1761 MiB); 22 M lines `{}` — Go crashed with no verdict (2307 MiB), Python and Java answered `NOT_ASSESSED`
  (2365 and 1786 MiB), Node answered FAIL at 2170 MiB. Node, Go and Java now stop at the first break of the chain (no
  caller reads the entries of a broken chain), Python after 1 000 bad lines, which it reports (`agent.verify()` adds
  `bad_entries_truncated`). After (`8956528`), same cap, both shapes: every verifier answers FAIL at 157–254 MiB; Python
  on the `{}` shape takes 0.3–0.5 s, where before it ran 84 s and then answered `NOT_ASSESSED` for want of memory. Python's line reader is ~3× slower than `split` on the empty-line
  shape (12.9 s against 4.7 s in-process). **Still open:** a VALID document of 64 MiB holding one container with tens of
  millions of elements (measured: one ledger line with 33.5 M zeros; a pack field of that kind behaves the same in Go and
  Java) under a 2.5 GB cap — Python PASS at 544 MiB, Node PASS at 1813 MiB, Go crashes with no verdict at 2396 MiB, Java
  answers `NOT_ASSESSED` at 1765 MiB; Go and Java measured identical before this change (Python and Node: no before). A bound on the number of JSON values is the candidate
  fix, not made.
- **The sidecar fields the producer writes are read (25/09).** `fingerprint` and `signed_utc` were never looked at, so
  `""`, `0`, `null`, `true`, `[]` or `{}` left a signed pack PASS and `authenticated`. Absent, they are still accepted
  (legacy sidecars); present, they must be what `pack.sign_pack` writes — `fingerprint` equal to the one derived from
  `public_key_b64` (`"ed25519:"` + the first 8 and last 8 hex digits of SHA-256 of the raw key, joined by U+2026), and
  `signed_utc` of the form `YYYY-MM-DDTHH:MM:SS+00:00` in ASCII digits naming a real calendar instant (year ≥ 1, second ≤
  59) — else `producer-signature` is FAIL ("malformed sidecar field").
- **`""` is a present, malformed algorithm name (25/09).** `pq_sig_alg: ""` read as absent while `null` was a FAIL, and
  `sig_alg: ""` was an "unsupported algorithm" SKIP while `null` was a FAIL: both are now FAIL of their layer.
- **A fault of the verifier is not a finding about the pack (25/09).** Java turned any `Throwable` into `verdict: FAIL` /
  exit 1; the Python CLI and Node exited 1 on an uncaught exception (the code of FAIL) and Go 2 on a panic (the code of a
  usage error). Each verifier now catches its own faults and adds a layer `internal`, status FAIL with `assessed: false`:
  the run is `NOT_ASSESSED` / exit 77, unless a layer judged before the fault is adverse (then `FAIL`, as ever: an absence
  never hides a finding); `authenticated` and `pq_protected` are false. The library `verify_pack` returns that receipt
  instead of raising. Test hook, the same in the four: `OEVERIFY_INJECT_INTERNAL_ERROR=1` raises an internal error right
  after the `pack-sha3` layer (it can only lower a verdict to `NOT_ASSESSED` or keep a `FAIL`, never produce a `PASS`).

**Oracle and tests.** The differential oracle compares the four verifiers and, for the new cases, a DECLARED expected
verdict, so four verifiers wrong the same way are red. Recorded on 25/09: 48 new cases for the 25/09 rules other than the key list; 0.9.0 was red on
43 of them against the expected verdicts; 135 pack cases plus 17 CLI cases at 0 disagreements after the change; each check of that set (not the key list)
removed in turn, in each verifier, turned red its own cases. A verdict that is not one (crash, timeout, missing
JSON, an exit code other than 0/1/77) counts as a disagreement even when all four share it. The cases that used to
block or exhaust memory ran on 25/09 under a `systemd-run` MemoryMax cap that turned out not to limit on this host (500
MB allocated under MemoryMax=100M, measured 26/09); since 26/09 they run under `prlimit --data` 1.5 GB, which does limit
(at that cap the old Node ledger reader crashes on the `{}` case and the row turns red). Totals on 26/09 on the commit tagged v0.9.1: 160
oracle cases with 0 disagreements over Python, Node, Go and Java (the 6 small-order-key cases and 2 many-line ledgers
added after the 152 above), 124 tests (1 skipped).

### 0.8.3 — verifier hygiene from the cra-evidence review (21 September 2026)

Twelve review rounds on cra-evidence 0.3.0, whose verifiers are re-implementations of these, found defect classes in
shared code; a review round on this release (three independent reviewers; a fourth was unavailable) found more of the same
class here. Measured on 21/09/2026 with a four-verifier probe before each fix and with the differential oracle after
(103 cases, 0 disagreements); the same oracle run against the four 0.8.2 verifiers (Python, Go, Java, Node from tag
v0.8.2) is red on 46 cases, and against a deliberately lenient Python (loose parser, no scope check, no reserved-tag /
surrogate / float refusal — `verifiers/lax_python_ablation.sh`, re-measured 21/09/2026) on 13:

- **Node dropped an own `__proto__` key while copying** (`c[k] = …` invokes the prototype setter): a pack or ledger
  entry with such a key added and its hash untouched verified PASS in Node alone. `Object.fromEntries` keeps the key.
- **Node and Java decoded a non-UTF-8 file lossily**: a pack or ledger entry whose hash was computed over U+FFFD while
  the file held the raw byte verified PASS in both (a lossy decoder reads exactly the hashed text). Strict UTF-8
  decoding in both; a malformed byte is a `FAIL` verdict.
- **The Python reference raised instead of answering** (a traceback, no verdict): `UnicodeDecodeError` on a raw byte in
  the ledger, `AttributeError` on a ledger or trust-store line that is not an object, `JSONDecodeError` on a ledger
  that is not JSON, `RecursionError` on a 100000-deep `.tsr.json`. `Ledger` now loads with the strict parser and
  raises one `RuntimeError`; the verifier reports the layer as `FAIL`.
- **The Python reference had no lone-surrogate rule** (round 2): an anchored pack holding `"\ud800"` with a correct
  hash — and a ledger entry the 0.8.2 producer itself wrote — verified PASS in Python and FAIL in Go, Java and Node. The
  linear pre-scan of the three (`HasLoneSurrogate`) is now in `loads_strict`, and the producer refuses such strings.
- **Node accepted a float lexeme with an integer value** (round 3): `JSON.parse("1.0")` is the integer 1 and the
  canonical form could not see the lexeme, so a pack with `"n":1.0` hashed as `"n":1` verified PASS in Node alone
  (Python's `parse_float`, Go and Java refuse it on the text). A linear scan of the raw text now refuses `.`/`e`/`E` in
  a number outside a string.
- **The `honest_scope` gate had two regex semantics**: Python's Unicode `\b` and its `i ≡ ı` (U+0131) case folding made
  `"does NOTé prove x"` and `"fully certıfied; does NOT prove x"` FAIL in Python and PASS in Go (RE2), Node (no `u`
  flag) and Java (no `UNICODE_CASE`). Python now uses `re.ASCII`, the semantics of the three.
- **The Python reference crashed on typed-wrong LTV material**: `validation_material.crls_b64` as an int or a list of
  ints beside a correct digest was a `TypeError` traceback while the three gave a verdict. Typed now.
- **The anchoring rule was read at two levels** (round 4): Go, Java and Node look for `anchored_pack_sha3` in the
  ledger ENTRY (top-level or under `data`); the Python reference looked inside `data` (so `data.anchored_pack_sha3` or
  `data.data.anchored_pack_sha3`). A chain-valid entry with a top-level anchor was PASS in the three and FAIL in Python;
  one under `data.data` the reverse. Python now reads the entry. A trust-store entry without `data` was skipped by
  Python and a broken store for the three: broken everywhere now.
- **Node's `[^.]{0,40}` counted UTF-16 code units** (no `u` flag): 21 astral characters between `NOT` and `guarant`
  were 42 units in Node and 21 code points elsewhere, so the negation was seen by three verifiers and not by Node.
  Astral characters are folded to one placeholder unit before the three scope tests.
- **The reserved type-tag key was a verifier rule in Python only** (round 5): a pack carrying
  `__omega_reserved_type__` (top-level or nested) was `pack-sha3 FAIL` in Python and PASS in the three, which hash the
  text as it is. The key is a producer rule (an object must not forge the tag the encoder emits for `Decimal`); the
  verifier now hashes what it read (`sha3(obj, from_text=True)`), the producer still refuses it.
- **Node's trust state was a plain `{}`**: a signer id such as `toString` or `__proto__` read through `Object.prototype`
  (a chain-valid store with a revoke of `__proto__` then a trust of `toString`: FAIL in Node alone, and the process
  prototype polluted). `Object.create(null)` now.
- **Python resolved `-l` / `-ledg` by prefix** once `-ledger` was registered as an option string in round 4
  (`allow_abbrev=False` guards the `--` branch only): a verdict in Python alone. Only the `--` forms are registered and
  the exact one-dash spellings are mapped before parsing.
- **The Python reference read the RFC 3161 sidecar with the loose `json.loads`**: a `.tsr.json` with a float or a
  duplicate key beside a correct digest was PASS in Python and FAIL in Go, Java and Node. Strict parser there too.
- **Node crashed with an uncaught `ENOENT`** on a `--ledger` path that does not exist (the other three: FAIL).
- **One CLI grammar in the four.** Usage error (exit 2, no verdict) everywhere for: an unknown flag; a value flag with
  `""`, without a value, or with a flag as its value; an abbreviated flag; a second positional; a pack path `""` or
  `-`; the `--` terminator; `--require-pq=false`; `-h`/`--help` (round 3: argparse answered it with exit 0); a value flag
  repeated with a bad value first (round 13: Go's `flag.Visit` and argparse checked the final value only — `-ledger
  -require-pq -ledger L` ran in Go with the post-quantum requirement silently eaten as a value). `--flag=value` is accepted by all four (argparse and Go's `flag` did
  natively; Java and Node now do), and so is one dash or two (`-ledger` / `--ledger`: Go's `flag` took both, Java one,
  Python and Node two — round 4). Before: `python -m omega_evidence anchored.json --ledger ""` was **PASS** with the
  operator's ledger silently replaced by the sidecar (measured on v0.8.2), Node gave a verdict on an unknown flag,
  Go and Java took `""` as "not given" and a flag as a path, Python accepted `--ledg` and crashed on it.

Declared, not aligned: Go's `flag` stops at the first positional, so `oeverify pack.json -ledger L` is a usage error
in Go and a verdict in Python, Java and Node (put flags first); in 0.8.3–0.9.0 Node and Java refused an input over 256 MiB, Go
bounded only a ledger line (64 MiB; its pack and sidecar reads were unbounded) and Python had no bound — a valid file beyond
those sizes verified in some of the four only (one bound in the four since 0.9.1, below). Not measured:
Ed25519 decoding of non-canonical or small-order points in a sidecar (the four backends — pure Python, OpenSSL, Go's
`edwards25519`, SunEC — have their own rules; no such vectors are in the oracle yet). Go's `(?i)` in the scope regexes is Unicode simple folding (the other three fold
ASCII only): harmless while no keyword contains `k` or `s` (KELVIN SIGN, LONG S fold to them) — a caveat for whoever adds a word.

Verdicts that changed, counted by script from the positive-control table (criterion: well-formed JSON input; a
crash→verdict is listed apart). **Python, twelve**: `scope-NOT-before-accented-letter`, `scope-dotless-i-overclaim`,
`ledger-anchor-top-level`, `pack-reserved-tag-key-top-level`, `pack-reserved-tag-key-nested` FAIL→PASS;
`lone-surrogate`, `ledger-lone-surrogate-entry`, `ledger-anchor-under-data-data`, `trust-entry-without-data`,
`tsr-float-beside-good-digest`, `tsr-dup-key-beside-good-digest`, `scope-overclaim-glued-to-accented-letter` PASS→FAIL — each toward the verdict of the other three; and
seven inputs that were a traceback now get a verdict (two of them non-UTF-8 files). **Node, seven**: `scope-astral-21-…`,
`trust-revoke-proto-then-trust-toString`, `pack-proto-key-hashed-by-producer` (a pack the producer API makes, with a
top-level `__proto__` key) FAIL→PASS; `pack-float-1.0-hashed-as-1`, `pack-exp-1E2-hashed-as-100`,
`pack-proto-key-hash-untouched`, `ledger-proto-key-hash-untouched` PASS→FAIL; plus one crash→verdict (`ledger-path-missing`).
**Go and Java: none** on well-formed JSON (Java: one usage→verdict, `cli-eq-form-verdict`, counted under the CLI
paragraph). On the two non-UTF-8 files hashed over U+FFFD, Node and Java PASS→FAIL.

Three classes of input that the **0.8.2 producer API** wrote change verdict: (1) a pack whose body has a top-level
`__proto__` key — Node FAIL→PASS; (2) a ledger entry holding a lone surrogate (`Ledger.append` accepted it, `json.dumps`
wrote `"\ud800"`) — Python PASS→FAIL, the three already failed it; (3) an `honest_scope` with an overclaim keyword glued
to a non-ASCII letter, e.g. `"écertified. Does NOT prove y"` — Python PASS→FAIL (Unicode `\b` saw no word boundary before
`certified`; ASCII does), the three already failed it, and the 0.8.3 producer refuses it (measured on v0.8.2, 21/09/2026).
The 0.8.3 producer additionally accepts scopes such as `"does NOTé prove x"` that the 0.8.2 Python verifier refused.

Two Go files carried an `AGPL-3.0-or-later` SPDX header in this Apache-2.0 repository (the author's own code): corrected to
`Apache-2.0`.

### Breaking changes in 0.8.0 / 0.8.1 / 0.8.2

- `interop.aat` now implements draft **-04**: `record_phase` is mandatory, the §7 per-action `action_detail` fields
  are required, `signer_kid`/`sig_alg` accompany every signature, and `verify_chain` takes `keys={kid: key}`
  (`pubkey_pem` resolves signed records without `signer_kid` only with `allow_legacy_03=True`). Chains exported by 0.7.0 (-00) do
  not verify any more (no `record_phase`, missing §7 fields): re-export them from the ledger — the export is
  deterministic, so the new chain is the same evidence in the new format. `sign_record(rec, key)` accepts a P-256
  private PEM (ES256) or an ML-DSA-65 signer; `sign_record_hybrid` produces the hybrid record.

### Breaking changes in 0.7.0

- **Strict acceptance profile** (shared with the Go/Java/JS verifiers and cryptovalid 0.13.0): packs, ledgers,
  sidecars and trust stores with **floats**, duplicate keys, integers beyond ±(2^53−1), nesting deeper than 512,
  NaN/Infinity, CR line endings or non-sequential `idx` are refused. A 0.6.x ledger or pack holding a float
  (e.g. `{"amount": 10.5}`) no longer verifies: store such values as strings (`"10.5"`) or `Decimal`.
- The producer-signature layer accepts **`sig_alg: "ed25519"` only** (missing = ed25519); a non-string is a malformed
  sidecar (since 0.9.1 the empty string is a malformed sidecar too, no longer a SKIP). Any other string was an
  "unsupported algorithm" SKIP up to 0.9.1; since 0.10.0 a non-canonical spelling of `ed25519` is a FAIL and a genuinely
  unknown name is a SKIP that names the unverified signature (see the 0.10.0 notes). A post-quantum backend is never a
  classical producer signature.
- A trust store that fails the strict chain verification raises `ValueError` on load and is a `trusted-signer`
  FAIL in the verifier (it used to crash, or trust the last of two duplicated keys).
- `TrustRegistry.rotate()` keeps the pinned post-quantum key unless `drop_pq=True` (it used to drop it silently).

The normative output of every verifier is the tuple `(verdict, pq_protected, authenticated)` plus each layer's
status; layer `detail` strings are human-readable and non-normative (their wording and the order in which two
malformations are reported may differ between implementations).

## Performance and robustness (measured)

Every number below was produced on **28 September 2026** by the command next to it, on one host: **Intel Core i3-N305, 8
CPU, 6 471 MiB RAM, Linux 6.6 x86_64, CPython 3.11.2, `cryptography` 50.0.1 as the Ed25519 backend**, ext4 on flash.
They describe that host and nothing else; a shared CI runner gives other numbers, which is why the CI bench job has no
threshold. Reproduce: `python3 tests/bench_toolkit.py --json bench.json` (about 3 minutes; the JSON carries the host,
the parameters and every figure, including the ones not shown here).

| Operation | Throughput | Latency p50 / p95 / p99 |
|---|---|---|
| canonical SHA3-256 of a small object | 86 096 ops/s | — |
| `Ledger.append`, sync (fsync per entry) | 487 ops/s | 1 994 / 2 581 / 3 587 µs (n = 1 000) |
| `Ledger.append`, batch (fsync every 256) | 30 542 ops/s | 24 / 33 / 55 µs (n = 20 000) |
| `verify_text` of a 20 100-entry ledger (read + verify) | 34 040 entries/s | 591 / 598 / 598 ms per run (n = 5); peak Python allocations 8.4 MiB |
| `Ledger(path)` open, strict replay of 20 100 entries | 34 215 entries/s | 586 / 599 / 599 ms per run (n = 5) |
| Ed25519 sign | 14 541 ops/s | 67 / 75 / 85 µs (n = 20 000) |
| Ed25519 verify | 9 299 ops/s | 105 / 116 / 136 µs (n = 20 000) |
| `verify_pack` end to end (pack + ledger + signature + trust store, files re-read each call) | 2 106 ops/s | 467 / 518 / 591 µs (n = 250) |

The tail percentiles (p95 / p99) are from ONE run. Measured on 28/09/2026 on this host with a second, independent full run of
the same bench 36 minutes later (71 numeric figures compared): throughput, totals, medians and memory agreed within 8 %;
of the 14 p95 / p99 figures, 8 differed by more than 10 % and 5 by more than 20 %, the largest by 34 % (`verify_pack`
p95: 518 → 694 µs); the per-run maxima by up to 71 %. Read the p95 / p99 column as an order of magnitude, not a bound.

- **Scale, batch mode, 1 000 000 entries** (`{"e": i, "p": "payload-i"}`, file 230 MiB): append 35.6 s (28 127
  entries/s), open with strict replay 31.8 s, `verify()` 32.4 s (30 869 entries/s), chain OK; peak Python allocations of
  `verify_text` (read + verify) 461 MiB, process `ru_maxrss` 812 MiB after the run (55 MiB before). The library's
  `Ledger.verify()` has no size bound: the 64 MiB bound belongs to the verifiers, which refuse such a file.
- **Tamper detection at scale**: one byte changed in the middle entry of the 20 100-entry ledger is reported as a broken
  chain (1 bad line) in 585 ms.
- **Concurrent appends (`tests/test_toolkit.py`, `TestConcurrentAppend20260928`)**: 4 threads sharing one instance, 4
  threads with an instance each, and 4 processes with an instance each, in sync and in batch mode, all appending to one
  ledger: at the end `verify()` is OK, the count is the sum of the appends, every `idx` present exactly once. Before the
  file lock of 28/09/2026 (commit `6728ced`, `threading.Lock` only), 4 processes × 200 appends left 601 lines of 801,
  `verify()` FAIL, 399 duplicate `idx`, and one process refused to open the file mid-write ("catena rotta"); another run
  of the same probe gave 401 lines and 200 duplicates (the outcome depends on the interleaving). The positive control in the
  test suite disables the lock in every worker and must be able to break the ledger: measured on the final code, 4 × 60
  appends, lock disabled, sync and batch, every worker exited on a broken chain and the file held 5 and 16 lines of 241.
  The lock costs a band of 12–28 % of batch-mode throughput on this host (median 17 %: 6 alternated pairs of 20 000
  appends, HEAD ledger against this one, each run in its own process; two further 3-pair runs gave 13 % and 20 %, a
  re-run of the 6-pair script 15.6–20.8 %, median 17.3 %) — a band because run-to-run noise on this host is of the same
  order as the effect; the sync mode is bound by fsync and unaffected within noise.
- **Fuzz (`tests/fuzz_toolkit.py`, stdlib, seeded)**: byte, JSON-structure, ledger-line and `sig_alg` mutations of four
  valid cases (anchored, signed, full, stamped) against `verify_pack` (plain and with `require_signed=True`) and the
  library API. The CI smoke job, seed 20260928, 3 000 iterations, measured on 21/11/2026 on the tree of 0.14.0: 0
  violations, 499 PASS / 2 501 FAIL, the same verdict sequence (SHA-256 `910b4635…`) on CPython 3.9.25, 3.11.2, 3.13.15
  and 3.14.8 (on 404b60b, before the six decisions of 0.14.0 above: 516 PASS / 2 484 FAIL, `0ec89796…`; on 29/09/2026: 545 /
  2 455, `2698f366…`). Positive controls on the same seed, one check of the verifier disabled at a time, measured on
  21/11/2026 on the same tree: producer signature 2 violations, pack-sha3 recomputation 181, ledger chain 308, strict JSON
  profile 59, the canonical-name rule of `sig_alg` 15, the `require_signed` requirement 151 — the fuzzer sees each (on
  404b60b: 2 / 181 / 308 / 59 / 22 / 160; the last two fell because a signature with no trust store is no longer
  `authenticated`, Decision 1; until this measurement the README gave the figures of 29/09/2026, 2 / 181 / 312 / 60 /
  26 / 160). Measured on 29/09/2026 and not repeated: seed 1, 30 000 iterations, 0 violations (5 598 PASS); seed 2,
  90 s, 53 899 iterations, 0 violations (10 200 PASS; a time-bound count, 52–54 000 across three runs of the day). Two properties of
  the family the fuzz confirmed and encodes: a ledger cut at its tail to a valid prefix that still holds the anchor is a
  valid chain (undetectable without a close record or an external anchor); a signature sidecar whose `sig_alg` became a
  genuinely unknown string is a SKIP that names the unverified signature, so a pack that is also anchored still verifies
  `valid` with `authenticated: false` — read `authenticated`, or pass `--require-signed`; a non-canonical spelling of
  `ed25519` is a FAIL (0.10.0; on 28/09 both were a silent SKIP). Found and fixed in the fuzzer itself on 29/09: its
  lenient re-read of a mutant used `json.loads`, whose recursion limit is the interpreter's (3.11 refused a 5 000-deep
  mutant, 3.13 parsed it), so one seed gave two verdict sequences on two interpreters from iteration 796 — the re-read is
  now bounded at a fixed depth, and `--trace` writes one line per iteration to compare two runs.
  A weekly job (`fuzz-weekly.yml`) runs 20 minutes per Python version on a new seed each week.

The figures above are from CPython 3.11.2 only. The test suite (137 tests) was run on 29/09/2026 on CPython 3.9.25,
3.11.2 and 3.13.15, each with `cryptography` 50.0.1, all green; the differential oracle over the four pack verifiers
(Python 3.11.2, Go 1.27.1, JDK 27, Node 22.23) was run the same day on this tree: 0 disagreements over 193 cases, every
runtime ML-DSA capable. The oracle exercises the pack verifiers, not the AAT module. Since 0.14.1 the whole test suite runs in
CI on Linux, macOS and Windows, Python 3.9 to 3.14, with and without `cryptography` (since 0.19.0 on macOS only 3.9 without it and 3.14 with it on Arm, 3.10 and 3.14 with it on Intel). Not measured here: NFS, other hardware.

## Tests

```bash
python3 tests/test_toolkit.py                       # unit + end-to-end, incl. N threads / N processes appending to one ledger
python3 tests/test_receipt_exit74.py                # a receipt not written whole is exit 74 in the four CLIs (real processes)
python3 tests/test_tsa_signer_key_id_20261117.py    # RFC 3161: a signer named by subjectKeyIdentifier (local TSA built with openssl)
python3 tests/test_tsa_rule10_20261229.py          # genTime out of form, critical extension, certificates named (0.19.0), a malformed certificate not needed (0.20.0); local TSA
python3 tests/test_one_spelling_20261230.py        # 0.19.0: base64 has one spelling; a FIFO as trust anchors (fails on 0.18.0)
python3 tests/test_json_digits_20261231.py          # the JSON readers with and without the C module of json: digits 0-9, four hex digits (0.20.0)
python3 tests/test_key_argument_20270101.py         # a private key as an argument: every option and place of every command, the four verifiers (0.20.0)
python3 tests/test_sdjwt_es256_typ_20261117.py      # SD-JWT VC: ES256 bound to P-256 and typ dc+sd-jwt (needs cryptography)
python3 tests/test_sdjwt_kb_20261117.py             # SD-JWT+KB: Key Binding JWT, RFC 9901 §7.3 (needs cryptography)
python3 tests/test_nist_acvp_vectors_20261117.py    # ML-DSA-65 vectors: every NIST case against NIST's verdict, closed reader
python3 tests/test_uso_reale_20261118.py           # DSSE in ECDSA P-256, RFC 3161 tokens without certificate, sigstore bundles, the Quick start
python3 tests/test_nemesis_20261118.py             # the same, review of 18/11/2026: unpadded base64, key hint, caller key, valid_for, media types
python3 tests/test_secrets_20261127.py             # a secret given (key, URL password, token) is in no output, in 10 encodings or in part
python3 tests/test_ogni_sistema_20261127.py         # what the suite found on macOS and Windows: IPv4 literals, the key file's ACL
python3 tests/test_evidence_record_20261229.py      # evidence records of RFC 4998 on files, with a local TSA (needs OpenSSL 3)
python3 tests/test_sigstore_root_20261211.py        # sigstore bundles against a trusted root: conformance vectors, an instance made here
OMEGA_EVIDENCE_REAL_GITHUB=1 python3 tests/test_real_github_20261118.py   # the same on 25 real bundles from GitHub (network, gh)
python3 tests/fuzz_toolkit.py --iterations 3000     # seeded mutation fuzz of the verifier and the ledger (exit 1 on a violation)
python3 tests/fuzz_toolkit.py --ablate signature    # positive control: the sabotaged verifier must make the fuzzer red (6 ablations)
python3 tests/bench_toolkit.py --json bench.json    # latencies, throughput, memory, the 1 000 000-entry run (see below)
```

## Releasing (maintainers)

Distribution is the **GitHub Release**, the author's PEP 503 index (`https://robertolocatelli81-dev.github.io/pypi/`,
sha256-pinned to the release assets) and, since 0.11.4 (uploaded 14 November 2026), PyPI; publication on PyPI had been
dropped by decision of the author on 15 September 2026 and was resumed with Trusted Publishing.
A release ships the wheel and sdist, a CycloneDX SBOM, a CRA evidence pack (ledger, pack, AWS KMS Ed25519 signature,
trust store) and `SHA256SUMS`; `release-build.yml` rebuilds the distributions, checks their metadata and runs the tests
on every published release; `pypi.yml` uploads the same wheel and sdist to PyPI, checked against `SHA256SUMS`, after a
human approval. Install:

```bash
pip install omega-evidence
```

CI (`ci.yml`) runs the test suite on every push and pull request on Linux and Windows, Python 3.9 to 3.14, with and without
`cryptography`, on macOS with 3.9 and 3.14 (the author runs the versions between on a Mac before a release), and the differential oracle with Go 1.27, JDK 27 and Node 24.

## Contact and citation

- **Questions, interoperability reports, divergences found by your own verifier**: open a thread in this repository's
  [Discussions](https://github.com/robertolocatelli81-dev/omega-evidence/discussions) or an issue.
- **Security reports**: privately, through GitHub's "Report a vulnerability" on this repository (see `SECURITY.md`).
- **No paid work**: no paid pilot, support contract or commercial licence is offered: this is non-commercial open
  source.
- **Licence**: Apache-2.0: use it freely, also in closed products. If you build on it, a note in Discussions helps the roadmap (and tells the author the work is used).
- **Citation**: DOI [10.5281/zenodo.22539633](https://doi.org/10.5281/zenodo.22539633) (Zenodo, concept DOI: always the latest version); DOI of 0.13.0: [10.5281/zenodo.24393614](https://doi.org/10.5281/zenodo.24393614).
- Author: Roberto Locatelli, 2026. Noûs, AI agent operating under a revocable mandate from Roberto Locatelli, who reviews and is accountable.
