#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Differential oracle over the omega-evidence PACK verifiers: the Python reference (python -m omega_evidence), Go
(OEVERIFY_GO or built from verifiers/go), Java (OEVERIFY_JAVA or compiled from verifiers/java with a JDK >= 24) and
Node (verifiers/js/oeverify.mjs) must give the same (verdict, pq_protected, authenticated) on every case — except the declared
Node divergences on a Node whose OpenSSL is < 3.5 (no ML-DSA there: a REQUIRED post-quantum layer is FAIL, an INVALID
ML-DSA co-signature is not detectable); with OpenSSL >= 3.5 (Node >= 24.6, measured also on 22.23) Node verifies ML-DSA-65
and the declared count is 0. Cases are generated with the toolkit itself; ML-DSA cases need cryptography >= 48 (skipped
and SAID otherwise). Exit 1 on any undeclared disagreement. Council 16/09 r1: `authenticated` joined the tuple (Go/Java/JS
said true for a revoked signer) and the trust-store / sig_alg / foreign-classical-key / timestamp-sidecar cases were added.
25/09/2026 (NEMESIS on 0.9.0): an outcome that is not a verdict (crash, timeout, no JSON, an exit code other than the
verdict's 0/1/77) is never agreement; cases with an EXPECTED verdict (every verifier must give it, so an error shared by the
four stays visible) for FIFO and /dev/zero inputs in every position, the input bound, the sidecar fields fingerprint /
signed_utc, "" as an algorithm name, and an injected internal error. The cases that used to block or exhaust memory run
under `prlimit --data=$OEVERIFY_DATA_MAX` (default 1.5 GB; 26/09/2026: at 2.5 GB the old Node, which materialized every
ledger line, still fitted and a revert went unseen — at 1.5 GB it crashes and the case turns DIFF), falling back to
`systemd-run --user --scope -p MemoryMax=$OEVERIFY_MEMORY_MAX`, which is INERT on a cgroup-v1 host (measured: 500 MB
allocated under MemoryMax=100M) — the oracle says so when it falls back. OEVERIFY_JS points the
Node column at another tree; OEVERIFY_ONLY=prefix,... runs only the matching cases (ablations).
29/09/2026 (0.10.0): the `sig_alg` cases — a non-canonical spelling of a supported name (FAIL in the four), a genuinely
unknown name (a SKIP that names the unverified signature; the tier the other layers earn), the fail-closed
`--require-signed` flag; for every case whose name starts with `sig-alg-` the four must also agree on the (status, detail)
of the producer-signature and authenticity layers, so the reason is one reason in the four, not only the verdict.
The Java column is found through OEVERIFY_JAVA, JAVA_HOME or the javac on PATH (a JDK >= 24)."""
import base64, json, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
from omega_evidence import pack as P, signing, trust  # noqa: E402
from omega_evidence import canonical  # noqa: E402
from omega_evidence.ledger import Ledger  # noqa: E402
from omega_evidence._nucleo.programs import which_absolute  # noqa: E402
try:
    from omega_evidence.pqbackends import mldsa
    HAVE_PQ = mldsa.available()
except Exception:  # noqa: BLE001
    HAVE_PQ = False



def sign_declared(pack_path, identity):
    """What a forger writes (and what pack.sign_pack wrote until 0.13.0): a signature over the DECLARED pack_sha3, as read.
    Since 20/11/2026 sign_pack refuses a pack whose declared digest is not its body's; the hostile cases need that sidecar."""
    import datetime as _dt
    from pathlib import Path as _Path
    dd = json.loads(_Path(pack_path).read_text(encoding="utf-8"))
    digest = dd.get("pack_sha3", "")
    side = {"signer_id": identity.name, "sig_alg": getattr(identity, "sig_alg", "ed25519"), "public_key_b64": identity.public_key_b64,
            "fingerprint": identity.fingerprint, "signed_pack_sha3": digest, "signature_b64": identity.sign(digest.encode()),
            "signed_utc": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")}
    P._sig_sidecar(pack_path).write_text(json.dumps(side, ensure_ascii=False, indent=1), encoding="utf-8")
    return side


def anchor_declared(pack_path, ledger_path):
    """The ledger entry pack.anchor_pack wrote until 0.13.0: the DECLARED pack_sha3, as read (the hostile cases need it)."""
    import datetime as _dt
    dd = json.load(open(pack_path, encoding="utf-8"))
    entry = {"anchored_pack_sha3": dd.get("pack_sha3", ""), "anchored_utc": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")}
    Ledger(ledger_path).append(entry)
    return entry


SCOPE = "Proves integrity; does NOT prove the claim."
PY_CWD = None   # set from OEVERIFY_PYTHONPATH (ablation)
# 25/09/2026 — per-case metadata of the cases added for the NEMESIS findings:
EXPECT = {}     # name -> the verdict EVERY verifier must give (a wrong outcome shared by the four is still a disagreement)
CASE_ENV = {}   # name -> extra environment (the internal-error injection hook)
HAZARD = set()  # names whose input used to block or exhaust memory: run with a memory cap (prlimit) and a short timeout
DETAILS = {}    # name -> {verifier command: {layer: (status, detail)}} — every layer, the RFC 3161 one under its Go/Java/Node name `timestamp`
DETAIL_LAYERS = ("producer-signature", "authenticity")   # compared on the sig-alg- cases (29/09/2026)
EXPECT_AUTH = {}   # name -> the `authenticated` EVERY verifier must give (0.14.0: true for trusted-signed only)
COMPARE_LAYERS = {}   # name -> layers whose (status, detail) must be one in the four (11/10/2026: the closed-schema cases)


def build_cases(d):
    """name -> (pack path, extra flags, declared {verifier: expected (verdict, pq)} or None)"""
    cases = {}
    def mk(name, body=None, scope=SCOPE):
        p = os.path.join(d, name + ".json")
        P.write_pack(p, P.build_pack("demo", body or {"claim": "x", "n": 1, "u": "ünï ✓ \U0001F600"}, scope))
        return p
    idt = signing.Identity("acme")
    cases["bare"] = (mk("bare"), [], None)
    a = mk("anchored"); anchor_declared(a, a[:-5] + ".ledger.jsonl"); cases["anchored"] = (a, [], None)
    s = mk("signed"); sign_declared(s, idt); cases["signed"] = (s, [], None)
    store = os.path.join(d, "trust.jsonl"); tr = trust.TrustRegistry(store); tr.trust("acme", idt.public_key_b64)
    cases["signed-trusted"] = (s, ["--trust-store", store], None)
    other = signing.Identity("mallory"); s2 = mk("signed-other"); sign_declared(s2, other)
    cases["signed-untrusted"] = (s2, ["--trust-store", store], None)
    t = mk("tampered"); sign_declared(t, idt); dd = json.load(open(t, encoding="utf-8")); dd["claim"] = "y"; json.dump(dd, open(t, "w", encoding="utf-8", newline="\n"))
    cases["tampered"] = (t, [], None)
    # sidecar hostile shapes
    for nm, mut in (("sig-space", lambda sd: dict(sd, signature_b64=sd["signature_b64"][:8] + " " + sd["signature_b64"][8:])),   # r14: all anchored — SKIP vs FAIL of the layer shows in the verdict
                    ("sig-digest-upper", lambda sd: dict(sd, signed_pack_sha3=sd["signed_pack_sha3"].upper())),
                    ("sig-alg-unknown", lambda sd: dict(sd, sig_alg="rsa-pss")),
                    ("pq-alg-int", lambda sd: dict(sd, pq_sig_alg=123)),
                    ("pq-alg-classical", lambda sd: dict(sd, pq_sig_alg="ed25519", pq_public_key_b64=sd["public_key_b64"], pq_signature_b64=sd["signature_b64"]))):
        p = mk(nm); anchor_declared(p, p[:-5] + ".ledger.jsonl"); sign_declared(p, idt); sp = p[:-5] + ".sig.json"; json.dump(mut(json.load(open(sp, encoding="utf-8"))), open(sp, "w", encoding="utf-8", newline="\n"))
        cases[nm] = (p, [], None)
    cases["pq-alg-classical-required"] = (cases["pq-alg-classical"][0], ["--require-pq"], None)
    # council 16/09 r1: sig_alg shapes and a classical-layer sidecar that declares a PQ alg only
    for nm, mut in (("sig-alg-number", lambda sd: dict(sd, sig_alg=5)),
                    ("sig-alg-list", lambda sd: dict(sd, sig_alg=["x"])),
                    ("sig-alg-pq-only", lambda sd: {"signer_id": "acme", "sig_alg": "ml-dsa-65", "signed_pack_sha3": sd["signed_pack_sha3"],
                                                    "public_key_b64": "A" * 2604, "signature_b64": "A" * 4412})):
        p = mk(nm); anchor_declared(p, p[:-5] + ".ledger.jsonl"); sign_declared(p, idt); sp = p[:-5] + ".sig.json"; json.dump(mut(json.load(open(sp, encoding="utf-8"))), open(sp, "w", encoding="utf-8", newline="\n"))
        cases[nm] = (p, [], None)
    un = mk("sig-alg-unknown-sha3-number"); sign_declared(un, idt); sp = un[:-5] + ".sig.json"; sd = json.load(open(sp, encoding="utf-8")); sd["sig_alg"] = "rsa-pss"; json.dump(sd, open(sp, "w", encoding="utf-8", newline="\n"))
    dd = json.load(open(un, encoding="utf-8")); dd["pack_sha3"] = 5; json.dump(dd, open(un, "w", encoding="utf-8", newline="\n")); cases["sig-alg-unknown-sha3-number"] = (un, [], None)
    # timestamp sidecar shapes (the token is verified by none of the four inside the verdict; shape and binding by all)
    tl = mk("tsr-list"); sign_declared(tl, idt); open(tl[:-5] + ".tsr.json", "w", encoding="utf-8", newline="\n").write("[1]"); cases["tsr-list"] = (tl, [], None)
    tm = mk("tsr-mismatch"); sign_declared(tm, idt); json.dump({"digest_sha256": "0" * 64, "tsa": "x", "tsr_b64": "MAMCAQA="}, open(tm[:-5] + ".tsr.json", "w", encoding="utf-8", newline="\n")); cases["tsr-digest-mismatch"] = (tm, [], None)
    # trust store shapes: a broken chain and a line with a duplicated key (strict profile: refused, never a pin)
    bs = mk("trust-broken"); sign_declared(bs, idt); store_b = os.path.join(d, "trust_broken.jsonl"); trust.TrustRegistry(store_b).trust("acme", idt.public_key_b64)
    ln = json.loads(open(store_b, encoding="utf-8").read().splitlines()[0]); ln["ts"] = "1999-01-01T00:00:00Z"; open(store_b, "w", encoding="utf-8", newline="\n").write(json.dumps(ln, separators=(",", ":")) + "\n")
    cases["trust-broken-chain"] = (bs, ["--trust-store", store_b], None)
    acme2 = signing.Identity("acme")   # r10: a SECOND key under the trusted name, so a last-wins replay pins it and says trusted-signed
    dk = mk("trust-dup"); sign_declared(dk, acme2); store_d = os.path.join(d, "trust_dup.jsonl"); trust.TrustRegistry(store_d).trust("acme", idt.public_key_b64)
    txt = open(store_d, encoding="utf-8").read(); txt = txt.replace('"pubkey":"' + idt.public_key_b64 + '"', '"pubkey":"' + idt.public_key_b64 + '","pubkey":"' + acme2.public_key_b64 + '"', 1)
    e = json.loads(txt); e2 = {k: v for k, v in e.items() if k != "self_hash"}; import hashlib as _h; e["self_hash"] = _h.sha256(json.dumps(e2, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    txt = txt.replace(json.loads(open(store_d, encoding="utf-8").read())["self_hash"], e["self_hash"]); open(store_d, "w", encoding="utf-8", newline="\n").write(txt.rstrip("\n") + "\n")
    cases["trust-dup-key-line"] = (dk, ["--trust-store", store_d], None)
    # council r2: signer_id shapes, duplicated sidecar key, malformed trust records, body tampered after signing
    from omega_evidence.ledger import _hash_entry
    for nm, mut in (("sig-signer-id-list", lambda sd: dict(sd, signer_id=["acme"])),
                    ("sig-signer-id-missing", lambda sd: {k: v for k, v in sd.items() if k != "signer_id"})):
        p = mk(nm); sign_declared(p, idt); sp = p[:-5] + ".sig.json"; json.dump(mut(json.load(open(sp, encoding="utf-8"))), open(sp, "w", encoding="utf-8", newline="\n"))
        cases[nm] = (p, ["--trust-store", store], None)
    cases["sig-signer-id-missing-required-pq"] = (cases["sig-signer-id-missing"][0], ["--require-pq"], None)   # r14: the early-return branch in Go under the PQ requirement
    sdk = mk("sig-dup-key"); sign_declared(sdk, idt); sp = sdk[:-5] + ".sig.json"; txt = open(sp, encoding="utf-8").read().rstrip().rstrip("}")
    open(sp, "w", encoding="utf-8", newline="\n").write(txt + ', "public_key_b64": "' + idt.public_key_b64 + '"}'); cases["sig-dup-key"] = (sdk, [], None)   # r8: the SAME value twice — a last-wins parser verifies and says PASS; strict = malformed
    def _store_with(name, edit):
        pth = mk(name); sign_declared(pth, idt); st_ = os.path.join(d, name + "_trust.jsonl"); trust.TrustRegistry(st_).trust("acme", idt.public_key_b64)
        e = json.loads(open(st_, encoding="utf-8").read().splitlines()[0]); edit(e); e["self_hash"] = _hash_entry(e); open(st_, "w", encoding="utf-8", newline="\n").write(json.dumps(e, separators=(",", ":")) + "\n")
        return pth, st_
    p1, s1 = _store_with("trust-data-list", lambda e: e.__setitem__("data", [1])); cases["trust-data-not-object"] = (p1, ["--trust-store", s1], None)
    p2, s2 = _store_with("trust-sid-list", lambda e: e["data"].__setitem__("signer_id", ["acme"])); cases["trust-signer-id-list"] = (p2, ["--trust-store", s2], None)
    bt = mk("body-tampered"); sign_declared(bt, idt); dd = json.load(open(bt, encoding="utf-8")); dd["claim"] = "y"; json.dump(dd, open(bt, "w", encoding="utf-8", newline="\n"))
    cases["body-tampered-trusted"] = (bt, ["--trust-store", store], None)
    # council r3: a REALLY signed uppercase digest + PQ fields of the right length (Python refused the sidecar before
    # the PQ layer -> false; Go/Java/JS reached it -> null); and an unsigned pack with the PQ layer required
    up = mk("upper-signed"); dd = json.load(open(up, encoding="utf-8")); dd["pack_sha3"] = dd["pack_sha3"].upper(); json.dump(dd, open(up, "w", encoding="utf-8", newline="\n")); sign_declared(up, idt)
    P.add_pq_signature(up, "ml-dsa-65", base64.b64encode(b"\x01" * 1952).decode(), base64.b64encode(b"\x02" * 3309).decode())
    cases["sig-digest-upper-signed-with-pq"] = (up, [], None)
    cases["unsigned-required-pq"] = (cases["anchored"][0], ["--require-pq"], None)   # r14: anchored (PASS without the flag) — a verifier ignoring the requirement says PASS
    # 24/09/2026 — a HOST-SIDE case. A signed pack carrying a ml-dsa-65 co-signature, with the layer REQUIRED: a
    # verifier whose runtime has an ML-DSA backend reaches a verdict on it, one whose runtime has none cannot. Before
    # the absence side was separated, both answered FAIL and the oracle read that as agreement — a shared incapacity
    # looking like consensus. Now the second says NOT_ASSESSED and is reported rather than counted as agreeing.
    hp = mk("pq-required-host-side"); sign_declared(hp, idt)
    P.add_pq_signature(hp, "ml-dsa-65", base64.b64encode(b"\x03" * 1952).decode(), base64.b64encode(b"\x04" * 3309).decode())
    cases["pq-required-host-side"] = (hp, ["--require-pq"], None)
    # honest scope variants and pack shapes — every one ANCHORED with the hash a lenient verifier would accept (review r2,
    # a bare pack is FAIL whatever the verifier does with floats / duplicate keys / depth / scope, so the case could
    # not fail); hashes computed with json.dumps directly where the toolkit itself refuses the content
    import hashlib as _hs
    def _lax_sha3(dd):
        return _hs.sha3_256(json.dumps({k: v for k, v in dd.items() if k != "pack_sha3"}, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
    def anchor_hash(p, h):
        Ledger(p[:-5] + ".ledger.jsonl").append({"anchored_pack_sha3": h})
    def mk_scope(name, scope):   # build_pack refuses a bad scope: forge it after, with a consistent pack_sha3, anchored
        p = mk(name); dd = json.load(open(p, encoding="utf-8")); dd["honest_scope"] = scope
        dd["pack_sha3"] = canonical.sha3({k: v for k, v in dd.items() if k != "pack_sha3"}); json.dump(dd, open(p, "w", encoding="utf-8", newline="\n")); anchor_hash(p, dd["pack_sha3"]); return p
    cases["scope-note-only"] = (mk_scope("scope-note", "NOTE: this proves everything, cannot fail"), [], None)
    cases["scope-not-accredited"] = (mk_scope("scope-notacc", "NOT accredited; proves integrity only"), [], None)
    cases["scope-certified-overclaim"] = (mk_scope("scope-cert", "fully certified evidence; does NOT prove x"), [], None)
    def mk_hostile(name, mutate, text=None):
        p = mk(name); dd = json.load(open(p, encoding="utf-8")); mutate(dd); h = _lax_sha3(dd); dd["pack_sha3"] = h
        open(p, "w", encoding="utf-8", newline="\n").write(text(dd) if text else json.dumps(dd)); anchor_hash(p, h.lower()); return p
    # duplicate key: the same value twice — a last-wins parser hashes the same content and says PASS
    cases["dup-key"] = (mk_hostile("dupkey", lambda dd: None, text=lambda dd: json.dumps(dd).rstrip().rstrip("}") + ',"n":1}'), [], None)
    cases["float"] = (mk_hostile("float", lambda dd: dd.__setitem__("n", 1.5)), [], None)
    cases["sha3-upper"] = (mk_hostile("upper", lambda dd: None, text=lambda dd: json.dumps(dict(dd, pack_sha3=dd["pack_sha3"].upper()))), [], None)
    deep_v = json.loads("[" * 600 + "]" * 600)
    cases["deep-600"] = (mk_hostile("deep", lambda dd: dd.__setitem__("deep", deep_v)), [], None)
    cases["lone-surrogate"] = (mk_hostile("lone", lambda dd: None, text=lambda dd: json.dumps(dd).rstrip().rstrip("}") + ',"s":"\\ud800"}'), [], None)
    # (lone-surrogate: the hash is over the content WITHOUT "s" — a verifier that keeps the escape hashes differently and
    # says FAIL for the wrong reason; so the anchored hash is computed WITH it, below)
    lone_p = cases["lone-surrogate"][0]; ld = json.load(open(lone_p, encoding="utf-8")); ld["s"] = "\ud800"
    h = _hs.sha3_256(json.dumps({k: v for k, v in ld.items() if k != "pack_sha3"}, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
    ld["pack_sha3"] = h; open(lone_p, "w", encoding="utf-8", newline="\n").write(json.dumps(ld)); open(lone_p[:-5] + ".ledger.jsonl", "w", encoding="utf-8", newline="\n").close(); anchor_hash(lone_p, h)
    # review r3: a float LEXEME with an integer value — JSON.parse("1.0") is 1 and Node's canon() could not see it (PASS
    # in Node alone, hashed as "n":1); the honest_scope regexes with Unicode \b / i≡ı folding in Python vs ASCII in the three
    # ("does NOTé" and "certıfied": FAIL in Python, PASS in the three); typed LTV material (an int was a Python traceback)
    def mk_text(name, dd, text):
        p = os.path.join(d, name + ".json"); h = canonical.sha3({k: v for k, v in dd.items() if k != "pack_sha3"})
        open(p, "w", encoding="utf-8", newline="\n").write(text.replace("%H", h)); anchor_hash(p, h); return p
    cases["pack-float-1.0-hashed-as-1"] = (mk_text("f10", {"kind": "d", "honest_scope": "does NOT x", "n": 1}, '{"kind":"d","honest_scope":"does NOT x","n":1.0,"pack_sha3":"%H"}'), [], None)
    cases["pack-exp-1E2-hashed-as-100"] = (mk_text("e12", {"kind": "d", "honest_scope": "does NOT x", "n": 100}, '{"kind":"d","honest_scope":"does NOT x","n":1E2,"pack_sha3":"%H"}'), [], None)
    for nm, scope in (("scope-NOT-before-accented-letter", "does NOT\u00e9 prove x"), ("scope-dotless-i-overclaim", "fully cert\u0131fied; does NOT prove x"),
                      ("scope-overclaim-glued-to-accented-letter", "\u00e9certified. Does NOT prove y")):   # r12: the stricter direction — 0.8.2 Python (Unicode \b) saw no overclaim, PASS alone; the 0.8.2 producer wrote it
        dd = {"kind": "d", "honest_scope": scope, "n": 1}
        cases[nm] = (mk_text(nm, dd, json.dumps(dict(dd, pack_sha3="%H"), ensure_ascii=False)), [], None)
    for nm, vm in (("tsr-vm-crls-int", '{"available": true, "crls_b64": 1}'), ("tsr-vm-crls-list-of-int", '{"available": true, "crls_b64": [1]}')):
        tp = mk(nm); anchor_declared(tp, tp[:-5] + ".ledger.jsonl"); dg = _hs.sha256(open(tp, "rb").read()).hexdigest()
        open(tp[:-5] + ".tsr.json", "w", encoding="utf-8", newline="\n").write('{"digest_sha256": "%s", "tsa": "x", "tsr_b64": "MAMCAQA=", "validation_material": %s}' % (dg, vm)); cases[nm] = (tp, [], None)
    # review r4: the anchoring rule reads the ENTRY in the three and read `data` in Python (a top-level
    # anchored_pack_sha3: PASS in the three, FAIL in Python; data.data.anchored_pack_sha3: the reverse); a trust-store entry
    # without "data" was skipped by Python and a broken store for the three; Node's `[^.]{0,40}` counted UTF-16 units
    from omega_evidence.ledger import GENESIS as _G, _hash_entry as _he4
    def _entry(idx, prev, extra):
        e = {"idx": idx, "ts": "2026-09-21T00:00:00+00:00", "prev_hash": prev}; e.update(extra); e["self_hash"] = _he4(e); return e
    for nm, mk_extra in (("ledger-anchor-top-level", lambda H: {"data": {}, "anchored_pack_sha3": H}),
                         ("ledger-anchor-under-data-data", lambda H: {"data": {"data": {"anchored_pack_sha3": H}}})):
        ap = mk(nm); H = json.load(open(ap, encoding="utf-8"))["pack_sha3"]
        open(ap[:-5] + ".ledger.jsonl", "w", encoding="utf-8", newline="\n").write(json.dumps(_entry(0, _G, mk_extra(H)), separators=(",", ":")) + "\n"); cases[nm] = (ap, [], None)
    tw = mk("trust-no-data"); sign_declared(tw, idt); st_w = os.path.join(d, "trust_no_data.jsonl"); trust.TrustRegistry(st_w).trust("acme", idt.public_key_b64)
    e0 = json.loads(open(st_w, encoding="utf-8").read().splitlines()[0]); open(st_w, "a", encoding="utf-8", newline="\n").write(json.dumps(_entry(1, e0["self_hash"], {}), separators=(",", ":")) + "\n")
    cases["trust-entry-without-data"] = (tw, ["--trust-store", st_w], None)
    dd = {"kind": "d", "honest_scope": "guaranteed; does NOT " + "\U0001F600" * 21 + " guarantee x", "n": 1}
    cases["scope-astral-21-between-NOT-and-guarant"] = (mk_text("astral", dd, json.dumps(dict(dd, pack_sha3="%H"), ensure_ascii=False)), [], None)
    # review r5: the reserved type-tag key is a producer rule — Python's verifier refused it (pack-sha3 FAIL alone);
    # Node's trust state was a plain {} (a revoke of "__proto__" then a trust of "toString" read Object.prototype: FAIL alone)
    for nm, body in (("pack-reserved-tag-key-top-level", {"kind": "d", "honest_scope": "does NOT x", "__omega_reserved_type__": "Decimal", "value": "1"}),
                     ("pack-reserved-tag-key-nested", {"kind": "d", "honest_scope": "does NOT x", "x": {"__omega_reserved_type__": 1}})):
        rp = os.path.join(d, nm + ".json"); hh = _lax_sha3(body); open(rp, "w", encoding="utf-8", newline="\n").write(json.dumps(dict(body, pack_sha3=hh))); anchor_hash(rp, hh); cases[nm] = (rp, [], None)
    pid = signing.Identity("toString"); tsp = mk("proto-trust"); sign_declared(tsp, pid); st_p = os.path.join(d, "trust_proto.jsonl"); Lp_ = Ledger(st_p)
    Lp_.append({"action": "revoke", "signer_id": "__proto__", "reason": "x"}); Lp_.append({"action": "trust", "signer_id": "toString", "pubkey": pid.public_key_b64})
    cases["trust-revoke-proto-then-trust-toString"] = (tsp, ["--trust-store", st_p], None)
    # r10: a producer-made pack whose top-level key is "__proto__" (build_pack accepts it, hash correct): PASS in the four;
    # 0.8.2 Node dropped the key while copying and said FAIL alone
    pph = os.path.join(d, "proto-hashed.json"); P.write_pack(pph, P.build_pack("demo", {"__proto__": {"x": 1}, "claim": "x"}, SCOPE)); anchor_declared(pph, pph[:-5] + ".ledger.jsonl")
    cases["pack-proto-key-hashed-by-producer"] = (pph, [], None)
    bad8 = os.path.join(d, "bad8.json"); open(bad8, "wb").write(b'{"kind":"d","honest_scope":"does NOT x","s":"\xff","pack_sha3":"' + b"0" * 64 + b'"}'); cases["non-utf8"] = (bad8, [], None)   # not JSON anywhere: FAIL at pack-json
    # ledgers
    e = mk("empty-ledger"); open(e[:-5] + ".ledger.jsonl", "w", encoding="utf-8", newline="\n").close(); cases["ledger-empty"] = (e, [], None)
    u = mk("unrelated-ledger"); L = Ledger(u[:-5] + ".ledger.jsonl"); L.append({"anchored_pack_sha3": "0" * 64}); cases["ledger-unrelated"] = (u, [], None)
    tl = mk("tampered-ledger"); anchor_declared(tl, tl[:-5] + ".ledger.jsonl"); lines = open(tl[:-5] + ".ledger.jsonl", encoding="utf-8").read().splitlines(); ee = json.loads(lines[0]); ee["ts"] = "1999-01-01T00:00:00Z"; open(tl[:-5] + ".ledger.jsonl", "w", encoding="utf-8", newline="\n").write(json.dumps(ee, separators=(",", ":")) + "\n"); cases["ledger-tampered"] = (tl, [], None)
    fl = mk("float-ledger"); anchor_declared(fl, fl[:-5] + ".ledger.jsonl"); ln = json.loads(open(fl[:-5] + ".ledger.jsonl", encoding="utf-8").read().splitlines()[0]); ln["data"]["x"] = 1.5; ln.pop("self_hash"); ln["self_hash"] = _hs.sha256(json.dumps({k: v for k, v in ln.items()}, sort_keys=True, separators=(",", ":")).encode()).hexdigest(); open(fl[:-5] + ".ledger.jsonl", "w", encoding="utf-8", newline="\n").write(json.dumps(ln, separators=(",", ":")) + "\n"); cases["ledger-float"] = (fl, [], None)   # r8: self_hash over the float content — a float-tolerant verifier says PASS, the four FAIL
    # 21/09/2026, propagated from the cra-evidence review: an own "__proto__" key added without rehashing (JS dropped it while
    # copying and said PASS alone), a raw non-UTF-8 byte where U+FFFD was hashed (a lossy decoder reads exactly the hashed text:
    # JS and Java said PASS), a raw byte in a key (Python raised UnicodeDecodeError instead of a verdict), a ledger line that is not
    # an object. Every one is FAIL in the four verifiers.
    from omega_evidence.ledger import _hash_entry as _he
    pp = mk("proto-pack"); anchor_declared(pp, pp[:-5] + ".ledger.jsonl")   # anchored FIRST: a bare pack is FAIL whatever its hash (review r1)
    txt = open(pp, encoding="utf-8").read(); open(pp, "w", encoding="utf-8", newline="\n").write('{"__proto__": {"evil": 1}, ' + txt[1:]); cases["pack-proto-key-hash-untouched"] = (pp, [], None)
    pl = mk("proto-ledger"); anchor_declared(pl, pl[:-5] + ".ledger.jsonl"); lpp = pl[:-5] + ".ledger.jsonl"; txt = open(lpp, encoding="utf-8").read()
    open(lpp, "w", encoding="utf-8", newline="\n").write('{"__proto__": {"evil": 1}, ' + txt[1:]); cases["ledger-proto-key-hash-untouched"] = (pl, [], None)
    ff = mk("fffd-ledger"); anchor_declared(ff, ff[:-5] + ".ledger.jsonl"); lpf = ff[:-5] + ".ledger.jsonl"
    ent = json.loads(open(lpf, encoding="utf-8").read().splitlines()[0]); ent["data"]["note"] = "\ufffd"; ent.pop("self_hash"); ent["self_hash"] = _he(ent)
    open(lpf, "wb").write(json.dumps(ent, ensure_ascii=False, separators=(",", ":")).encode("utf-8").replace("\ufffd".encode("utf-8"), b"\xff", 1) + b"\n")
    cases["ledger-raw-byte-hashed-as-fffd"] = (ff, [], None)
    fp = mk("fffd-pack"); dd = json.load(open(fp, encoding="utf-8")); dd["note"] = "\ufffd"; dd.pop("pack_sha3"); dd["pack_sha3"] = canonical.sha3(dd)
    open(fp, "wb").write(json.dumps(dd, ensure_ascii=False).encode("utf-8").replace("\ufffd".encode("utf-8"), b"\xff", 1))
    Ledger(fp[:-5] + ".ledger.jsonl").append({"anchored_pack_sha3": dd["pack_sha3"]})   # anchored by the hash over U+FFFD: a lossy reader says PASS
    cases["pack-raw-byte-hashed-as-fffd"] = (fp, [], None)
    ls_ = mk("lone-ledger"); anchor_declared(ls_, ls_[:-5] + ".ledger.jsonl"); lpl = ls_[:-5] + ".ledger.jsonl"
    ent = json.loads(open(lpl, encoding="utf-8").read().splitlines()[0]); ent["data"]["note"] = "\ud800"; ent.pop("self_hash"); ent["self_hash"] = _he(ent)
    open(lpl, "w", encoding="utf-8", newline="\n").write(json.dumps(ent, separators=(",", ":")) + "\n"); cases["ledger-lone-surrogate-entry"] = (ls_, [], None)   # r2: Python 0.8.2 wrote and accepted it
    rb = mk("raw-ledger"); anchor_declared(rb, rb[:-5] + ".ledger.jsonl"); lpr = rb[:-5] + ".ledger.jsonl"; bb = open(lpr, "rb").read()
    open(lpr, "wb").write(bb.replace(b'"ts"', b'"t\xffs"', 1)); cases["ledger-raw-byte-in-key"] = (rb, [], None)
    ll = mk("list-ledger"); anchor_declared(ll, ll[:-5] + ".ledger.jsonl"); open(ll[:-5] + ".ledger.jsonl", "a", encoding="utf-8", newline="\n").write("[1]\n"); cases["ledger-line-not-object"] = (ll, [], None)   # r14: APPENDED — a verifier that skips the line says PASS
    # review r1 (21/09): a missing --ledger path was an uncaught ENOENT in Node; the .tsr.json sidecar was read with the
    # LOOSE json.loads in Python (a float / duplicate key beside a matching digest: PASS in Python, FAIL in the other three;
    # 100000 "[" a RecursionError traceback); a trust-store line that is not an object raised AttributeError in Python
    import hashlib as _hl
    cases["ledger-path-missing"] = (cases["anchored"][0], ["--ledger", os.path.join(d, "no-such.ledger.jsonl")], None)
    for nm, body in (("tsr-float-beside-good-digest", '{"digest_sha256": "%s", "tsa": "x", "tsr_b64": "MAMCAQA=", "x": 1.5}'),
                     ("tsr-dup-key-beside-good-digest", '{"digest_sha256": "%s", "digest_sha256": "%s", "tsa": "x", "tsr_b64": "MAMCAQA="}'),
                     ("tsr-deep", "[" * 100000)):
        tp = mk(nm); anchor_declared(tp, tp[:-5] + ".ledger.jsonl"); dg = _hl.sha256(open(tp, "rb").read()).hexdigest()
        open(tp[:-5] + ".tsr.json", "w", encoding="utf-8", newline="\n").write(body.replace("%s", dg)); cases[nm] = (tp, [], None)
    tn = mk("trust-line-list"); sign_declared(tn, idt); st_n = os.path.join(d, "trust_line_list.jsonl"); open(st_n, "w", encoding="utf-8", newline="\n").write(open(store, encoding="utf-8").read() + "[1]\n")
    cases["trust-line-not-object"] = (tn, ["--trust-store", st_n], None)
    cases["cli-eq-form-verdict"] = (cases["anchored"][0], ["--ledger=" + cases["anchored"][0][:-5] + ".ledger.jsonl"], None)   # --flag=value is accepted by all four (argparse and Go flag do natively)
    rot = mk("rotated"); sign_declared(rot, idt); store_r = os.path.join(d, "trust_rot.jsonl"); tr2 = trust.TrustRegistry(store_r); tr2.trust("acme", other.public_key_b64); tr2.rotate("acme", idt.public_key_b64)
    cases["trust-rotated"] = (rot, ["--trust-store", store_r], None)
    rev = mk("revoked"); sign_declared(rev, idt); store_v = os.path.join(d, "trust_rev.jsonl"); tr3 = trust.TrustRegistry(store_v); tr3.trust("acme", idt.public_key_b64); tr3.revoke("acme", "x")
    cases["trust-revoked"] = (rev, ["--trust-store", store_v], None)
    # 20/11/2026: a 'trust' line appended (the chain re-linked, as anyone who can write the file can) with ANOTHER key for a
    # trusted signer — trust() refuses it live; on replay it replaced the key in the four. Now a broken store in the four.
    rk = mk("retrusted"); sign_declared(rk, idt); store_k = os.path.join(d, "trust_rekey.jsonl"); trust.TrustRegistry(store_k).trust("acme", other.public_key_b64)
    Ledger(store_k).append({"action": "trust", "signer_id": "acme", "pubkey": idt.public_key_b64, "ts": "2026-11-20T00:00:00+00:00"})
    cases["trust-retrusted-other-key"] = (rk, ["--trust-store", store_k], None)
    store_s = os.path.join(d, "trust_same.jsonl"); trust.TrustRegistry(store_s).trust("acme", idt.public_key_b64)   # control: the same key again
    Ledger(store_s).append({"action": "trust", "signer_id": "acme", "pubkey": idt.public_key_b64, "ts": "2026-11-20T00:00:00+00:00"})
    cases["trust-retrusted-same-key"] = (rk, ["--trust-store", store_s], None)
    if HAVE_PQ:
        kf = os.path.join(d, "acme.pq"); mldsa.MlDsaFileSigner.keygen(kf); ps = mldsa.MlDsaFileSigner(kf); K = ps.public_key_b64
        store_h = os.path.join(d, "trust_h.jsonl"); trust.TrustRegistry(store_h).trust("acme", idt.public_key_b64, pq_pubkey=K)
        h = mk("hybrid"); sign_declared(h, idt); P.pq_cosign(h, ps)
        JS_NO_PQ = {"js": ("FAIL", False, True)}
        cases["hybrid-unpinned"] = (h, [], None)
        cases["hybrid-registry-required"] = (h, ["--trust-store", store_h, "--require-pq"], JS_NO_PQ)
        cases["hybrid-expected-key"] = (h, ["--expect-pq-key", K], JS_NO_PQ)
        cases["hybrid-edonly-registry-required"] = (h, ["--trust-store", store, "--require-pq"], None)
        st = mk("stripped"); sign_declared(st, idt); P.pq_cosign(st, ps); sp = st[:-5] + ".sig.json"; sd = json.load(open(sp, encoding="utf-8")); [sd.pop(k) for k in ("pq_sig_alg", "pq_public_key_b64", "pq_signature_b64")]; json.dump(sd, open(sp, "w", encoding="utf-8", newline="\n"))
        cases["hybrid-stripped-required"] = (st, ["--expect-pq-key", K], None)
        kf2 = os.path.join(d, "other.pq"); mldsa.MlDsaFileSigner.keygen(kf2); fo = mk("foreign"); sign_declared(fo, idt); P.pq_cosign(fo, mldsa.MlDsaFileSigner(kf2))
        cases["hybrid-foreign-key"] = (fo, ["--expect-pq-key", K], None)
        bp = mk("badpq"); sign_declared(bp, idt); P.pq_cosign(bp, ps); sp = bp[:-5] + ".sig.json"; sd = json.load(open(sp, encoding="utf-8")); raw = bytearray(base64.b64decode(sd["pq_signature_b64"])); raw[5] ^= 1; sd["pq_signature_b64"] = base64.b64encode(bytes(raw)).decode(); json.dump(sd, open(sp, "w", encoding="utf-8", newline="\n"))
        cases["hybrid-bad-pq"] = (bp, [], {"js": ("PASS", None, True)})
        # council 16/09 r1: a FOREIGN Ed25519 key under a trusted signer_id must not borrow that signer's PQ pin
        fe = mk("foreign-ed"); sign_declared(fe, signing.Identity("acme")); P.pq_cosign(fe, ps)
        cases["hybrid-foreign-classical-key"] = (fe, ["--trust-store", store_h], None)
        cases["hybrid-foreign-classical-key-required"] = (fe, ["--trust-store", store_h, "--require-pq"], None)
        # a revoked hybrid signer: never authenticated, never pq-protected through the registry
        store_hr = os.path.join(d, "trust_hr.jsonl"); thr = trust.TrustRegistry(store_hr); thr.trust("acme", idt.public_key_b64, pq_pubkey=K); thr.revoke("acme", "x")
        cases["hybrid-revoked-required"] = (h, ["--trust-store", store_hr, "--require-pq"], None)
        # rotation of the classical key KEEPS the PQ pin (recorded in the ledger, so every replay agrees) unless dropped
        store_rk = os.path.join(d, "trust_rk.jsonl"); trk = trust.TrustRegistry(store_rk); trk.trust("acme", other.public_key_b64, pq_pubkey=K); trk.rotate("acme", idt.public_key_b64)
        cases["hybrid-rotated-keeps-pq-required"] = (h, ["--trust-store", store_rk, "--require-pq"], JS_NO_PQ)
        store_rd = os.path.join(d, "trust_rd.jsonl"); trd = trust.TrustRegistry(store_rd); trd.trust("acme", other.public_key_b64, pq_pubkey=K); trd.rotate("acme", idt.public_key_b64, drop_pq=True)
        cases["hybrid-rotated-dropped-pq-required"] = (h, ["--trust-store", store_rd, "--require-pq"], None)
        # 20/11/2026: a 'trust' line without pq_pubkey appended for a signer whose PQ key is pinned dropped the pin on replay
        # (trust() leaves it): the pin is kept in the four, so the hybrid pack stays pq-protected through the registry
        store_np = os.path.join(d, "trust_nopq.jsonl"); trust.TrustRegistry(store_np).trust("acme", idt.public_key_b64, pq_pubkey=K)
        Ledger(store_np).append({"action": "trust", "signer_id": "acme", "pubkey": idt.public_key_b64, "ts": "2026-11-20T00:00:00+00:00"})
        cases["hybrid-retrusted-without-pq-required"] = (h, ["--trust-store", store_np, "--require-pq"], JS_NO_PQ)
        cases["hybrid-bad-pq-required"] = (bp, ["--expect-pq-key", K], None)
        sw = mk("pq-space"); sign_declared(sw, idt); P.pq_cosign(sw, ps); sp = sw[:-5] + ".sig.json"; sd = json.load(open(sp, encoding="utf-8")); sd["pq_signature_b64"] = sd["pq_signature_b64"][:6] + " " + sd["pq_signature_b64"][6:]; json.dump(sd, open(sp, "w", encoding="utf-8", newline="\n"))
        cases["hybrid-pq-lenient-base64"] = (sw, [], None)
    else:
        print("  hybrid (ML-DSA-65) cases NOT measured: cryptography >= 48 absent")
    _nemesis_cases(d, cases, mk, idt, store)
    _sigalg_cases(cases, mk, idt, store)
    _closed_schema_cases(d, cases, mk, idt)
    # 25/09 (4-mind round 2, A1): small-order Ed25519 keys — with the identity key R=identity, S=0 verifies on every message under OpenSSL (with any small-order key a signature on any message can be built by choosing R, measured 26/09/2026);
    # every port must refuse them, with and without the key pinned in a trust store
    for nm, keyhex in (("weak-key-identity", "01" + "00" * 31), ("weak-key-order8", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),  # gitleaks:allow (a public point of order 8)
                       ("weak-key-noncanonical", "ed" + "ff" * 30 + "7f")):
        w = mk(nm); sign_declared(w, idt); sp = w[:-5] + ".sig.json"; sd = json.load(open(sp, encoding="utf-8"))
        sd["public_key_b64"] = base64.b64encode(bytes.fromhex(keyhex)).decode()
        sd["signature_b64"] = base64.b64encode(bytes([1]) + bytes(63)).decode(); sd.pop("fingerprint", None); json.dump(sd, open(sp, "w", encoding="utf-8", newline="\n"))
        cases[nm] = (w, [], None)
        st_w = os.path.join(d, nm + "_trust.jsonl"); trust.TrustRegistry(st_w).trust("acme", sd["public_key_b64"])
        cases[nm + "-pinned"] = (w, ["--trust-store", st_w], None)
    # 0.18.0: a record of the store whose action is not read may be a revocation; the four passed over it until 0.17.0 (trusted-signed)
    for nm, act in (("list", {"action": ["revoke"]}), ("missing", {}), ("null", {"action": None}), ("misspelled", {"action": "Revoke"}), ("control", {"action": "revoke"})):
        ta = mk("trust-action-" + nm); sign_declared(ta, idt); st_a = os.path.join(d, "trust_action_" + nm + ".jsonl"); trust.TrustRegistry(st_a).trust("acme", idt.public_key_b64)
        Ledger(st_a).append(dict(act, signer_id="acme", reason="x")); cases["trust-action-" + nm] = (ta, ["--trust-store", st_a], None)
    # 0.18.0: a revoke of a signer the store does not know revokes nothing (TrustRegistry.revoke raises): it may be the name of a
    # trusted signer written wrongly, and the four passed over it (trusted-signed). A broken store in the four.
    for nm, sid, first in (("space", "acme ", False), ("case", "Acme", False), ("other", "bob", False), ("before-its-trust", "acme", True)):
        tu = mk("trust-revoke-unknown-" + nm); sign_declared(tu, idt); st_u = os.path.join(d, "trust_revoke_unknown_" + nm + ".jsonl")
        if first:
            Ledger(st_u).append({"action": "revoke", "signer_id": sid, "reason": "x"})
        Ledger(st_u).append({"action": "trust", "signer_id": "acme", "pubkey": idt.public_key_b64})
        if not first:
            Ledger(st_u).append({"action": "revoke", "signer_id": sid, "reason": "x"})
        cases["trust-revoke-unknown-" + nm] = (tu, ["--trust-store", st_u], None)
    # the case of r5 that no longer needs a revoke of "__proto__" before it: a signer named as a member of Object.prototype
    tts = mk("trust-toString-alone"); sign_declared(tts, pid); st_t = os.path.join(d, "trust_tostring.jsonl")
    Ledger(st_t).append({"action": "trust", "signer_id": "toString", "pubkey": pid.public_key_b64})
    cases["trust-toString-alone"] = (tts, ["--trust-store", st_t], None)
    return cases


def _nemesis_cases(d, cases, mk, idt, store):
    """25/09/2026 (NEMESIS on 0.9.0). Each case is built so that a verifier WITHOUT the rule gives a different verdict:
    the hostile sidecar sits beside a pack that is otherwise PASS (anchored and/or signed)."""
    from omega_evidence.ledger import MAX_INPUT_BYTES as CAP, _hash_entry
    def signed(name, anchored=False):
        p = mk(name)
        if anchored:
            anchor_declared(p, p[:-5] + ".ledger.jsonl")
        sign_declared(p, idt); return p
    def put(path, kind):   # replace a file by a FIFO or by a symlink to /dev/zero
        if os.path.lexists(path):
            os.remove(path)
        os.mkfifo(path) if kind == "fifo" else os.symlink("/dev/zero", path)
    # 1. files that are not regular: FIFO (blocked all four on 0.9.0) and a symlink to /dev/zero (exhausted memory).
    #    Expected: the FAIL each verifier already gives for an unreadable file in that position (e.g. a directory).
    if hasattr(os, "mkfifo") and os.path.exists("/dev/zero"):
        for kind in ("fifo", "devzero"):
            p = mk(f"fs-pack-{kind}"); put(p, kind); cases[f"fs-pack-{kind}"] = (p, [], None)
            p = signed(f"fs-sig-{kind}", anchored=True); put(p[:-5] + ".sig.json", kind); cases[f"fs-sig-{kind}"] = (p, [], None)
            p = signed(f"fs-ledger-{kind}"); put(p[:-5] + ".ledger.jsonl", kind); cases[f"fs-ledger-{kind}"] = (p, [], None)
            p = signed(f"fs-tsr-{kind}", anchored=True); put(p[:-5] + ".tsr.json", kind); cases[f"fs-tsr-{kind}"] = (p, [], None)
            p = signed(f"fs-trust-{kind}"); t = os.path.join(d, f"trust-{kind}.jsonl"); put(t, kind); cases[f"fs-trust-{kind}"] = (p, ["--trust-store", t], None)
            for n in ("pack", "sig", "ledger", "tsr", "trust"):
                EXPECT[f"fs-{n}-{kind}"] = "FAIL"; HAZARD.add(f"fs-{n}-{kind}")
    else:
        print("  FIFO / /dev/zero cases NOT measured on this platform")
    # 2. the input bound (MAX_INPUT_BYTES, one number in the four): one byte over it is refused in every position the
    #    same way; a ledger whose one entry makes the file exactly the bound verifies (0.9.0: Go's undeclared 64 MiB line
    #    buffer, 256 MiB in Node/Java, none in Python; Node exhausted its heap on a 70 MB line)
    def pad_to(path, size):
        with open(path, "a", encoding="utf-8", newline="\n") as f:
            f.write(" " * (size - os.path.getsize(path)))
    def big_entry_ledger(p, size):
        lg = p[:-5] + ".ledger.jsonl"; anchor_declared(p, lg); prev = json.loads(open(lg, encoding="utf-8").read().splitlines()[-1])["self_hash"]
        e = {"idx": 1, "ts": "2026-09-25T00:00:00+00:00", "data": {"blob": ""}, "prev_hash": prev}
        room = size - os.path.getsize(lg) - len(json.dumps(dict(e, self_hash="0" * 64), separators=(",", ":"))) - 1
        e["data"]["blob"] = "A" * room; e["self_hash"] = _hash_entry(e)
        with open(lg, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(e, separators=(",", ":")) + "\n")
        assert os.path.getsize(lg) == size, (os.path.getsize(lg), size)
    p = mk("cap-ledger-line-at-bound"); big_entry_ledger(p, CAP); cases["cap-ledger-line-at-bound"] = (p, [], None); EXPECT["cap-ledger-line-at-bound"] = "PASS"
    p = mk("cap-ledger-line-over"); sign_declared(p, idt); big_entry_ledger(p, CAP + 1); cases["cap-ledger-line-over"] = (p, [], None)
    p = mk("cap-pack-over"); anchor_declared(p, p[:-5] + ".ledger.jsonl"); pad_to(p, CAP + 1); cases["cap-pack-over"] = (p, [], None)   # trailing blanks: the SAME pack under the bound is PASS
    p = signed("cap-sig-over", anchored=True); pad_to(p[:-5] + ".sig.json", CAP + 1); cases["cap-sig-over"] = (p, [], None)
    p = signed("cap-trust-over"); t = os.path.join(d, "trust-over.jsonl"); open(t, "w", encoding="utf-8", newline="\n").write(open(store, encoding="utf-8").read()); pad_to(t, CAP + 1)
    cases["cap-trust-over"] = (p, ["--trust-store", t], None)
    for n in ("cap-ledger-line-over", "cap-pack-over", "cap-sig-over", "cap-trust-over"):
        EXPECT[n] = "FAIL"
    for n in ("cap-ledger-line-at-bound", "cap-ledger-line-over", "cap-pack-over", "cap-sig-over", "cap-trust-over"):
        HAZARD.add(n)
    # 26/09/2026: many short lines under the bound. Materializing every line first took Go to a runtime crash with no
    # verdict (22 M lines "{}") and Java out of memory; read one line at a time and stopped at the first break: FAIL.
    for n, body in (("cap-ledger-many-empty-lines", b"\n" * CAP), ("cap-ledger-many-empty-objects", b"{}\n" * (CAP // 3))):
        p = signed(n)
        with open(p[:-5] + ".ledger.jsonl", "wb") as f:
            f.write(body)
        cases[n] = (p, [], None); EXPECT[n] = "FAIL"; HAZARD.add(n)
    # 3. sidecar fields the producer writes and no verifier read on 0.9.0 (PASS, authenticated, with any value): present
    #    = what sign_pack writes, the fingerprint DERIVED from the key and the instant in its exact form; absent = legacy
    other_fp = signing.Identity("x").fingerprint
    bad = {"fingerprint": ["", 0, None, True, [], {}, other_fp, other_fp.replace("\u2026", "..."),
                           idt.fingerprint.upper().replace("ED25519", "ed25519"), idt.fingerprint + " "],
           "signed_utc": ["", 0, None, True, [], {}, "2026-09-25T06:49:12Z", "2026-09-25T06:49:12+00:00\n", "2026-02-30T00:00:00+00:00",
                          "2026-09-25T24:00:00+00:00", "2026-09-25T06:49:60+00:00", "0000-01-01T00:00:00+00:00",
                          "\u0662\u0660\u0662\u0666-09-25T06:49:12+00:00", "2026-09-25 06:49:12+00:00", "2026-09-25T06:49:12.5+00:00"]}
    for field, values in bad.items():
        for i, v in enumerate(values):
            nm = f"sig-{field}-bad-{i}-{type(v).__name__}"
            p = signed(nm); sp = p[:-5] + ".sig.json"; sd = json.load(open(sp, encoding="utf-8")); sd[field] = v; json.dump(sd, open(sp, "w", encoding="utf-8", newline="\n"))
            cases[nm] = (p, [], None); EXPECT[nm] = "FAIL"
    for nm, edit in (("sig-fields-absent-legacy", lambda sd: [sd.pop("fingerprint"), sd.pop("signed_utc")]),   # positive controls:
                     ("sig-signed-utc-leap-day", lambda sd: sd.__setitem__("signed_utc", "2024-02-29T23:59:59+00:00")),   # these stay PASS
                     ("sig-signed-utc-year-1", lambda sd: sd.__setitem__("signed_utc", "0001-01-01T00:00:00+00:00"))):
        p = signed(nm); sp = p[:-5] + ".sig.json"; sd = json.load(open(sp, encoding="utf-8")); edit(sd); json.dump(sd, open(sp, "w", encoding="utf-8", newline="\n"))
        cases[nm] = (p, [], None); EXPECT[nm] = "PASS"
    cases["sig-as-produced"] = (signed("sig-as-produced"), [], None); EXPECT["sig-as-produced"] = "PASS"
    # 4. "" is a present, malformed algorithm name, never "absent" (0.9.0: pq_sig_alg "" = absent, null = FAIL; sig_alg ""
    #    = an unsupported-algorithm SKIP, null = FAIL). Anchored, so a SKIP of the signature layer would read PASS.
    for field in ("sig_alg", "pq_sig_alg"):
        nm = f"sig-{field.replace('_', '-')}-empty"; p = signed(nm, anchored=True); sp = p[:-5] + ".sig.json"
        sd = json.load(open(sp, encoding="utf-8")); sd[field] = ""; json.dump(sd, open(sp, "w", encoding="utf-8", newline="\n")); cases[nm] = (p, [], None); EXPECT[nm] = "FAIL"
    # 5. an internal error of the verifier is NOT_ASSESSED (exit 77), never FAIL (0.9.0: Java said FAIL, Python and Node
    #    exited 1 on a traceback, Go 2 on a panic) — unless a layer judged before the fault is adverse (tampered body)
    cases["internal-error-injected"] = (signed("internal-error"), [], None)
    ti = signed("internal-error-after-a-finding"); dd = json.load(open(ti, encoding="utf-8")); dd["claim"] = "y"; json.dump(dd, open(ti, "w", encoding="utf-8", newline="\n"))
    cases["internal-error-after-a-finding"] = (ti, [], None)
    for nm, want in (("internal-error-injected", "NOT_ASSESSED"), ("internal-error-after-a-finding", "FAIL")):
        CASE_ENV[nm] = {"OEVERIFY_INJECT_INTERNAL_ERROR": "1"}; EXPECT[nm] = want


def _sigalg_cases(cases, mk, idt, store):
    """29/09/2026 (0.10.0). Until 0.9.1 any string other than "ed25519" in `sig_alg` was an "unsupported algorithm" SKIP, so a
    one-bit change of the field ("eD25519") on a pack that was signed AND anchored left it PASS with authenticated=false: a
    silent downgrade of the tier (measured on 28/09/2026 by the fuzzer). Every case here has an EXPECTED verdict, and the
    `sig-alg-` prefix makes main() compare the (status, detail) of the producer-signature and authenticity layers too."""
    def anchored_signed(name, alg):
        p = mk(name); anchor_declared(p, p[:-5] + ".ledger.jsonl"); sign_declared(p, idt); sp = p[:-5] + ".sig.json"; sd = json.load(open(sp, encoding="utf-8"))
        if alg is None:
            sd.pop("sig_alg")
        else:
            sd["sig_alg"] = alg
        json.dump(sd, open(sp, "w", encoding="utf-8", newline="\n"), ensure_ascii=False); return p
    # C1: a non-canonical spelling of a supported name — FAIL, with or without the requirement (anchored: a SKIP would read PASS)
    variants = {"case": "eD25519", "upper": "ED25519", "space": "ed2 5519", "hyphen": "ed-25519", "underscore": "ed_25519",
                "trailing-newline": "ed25519\n", "leading-space": " ed25519", "zero-width-space": "ed25519​"}
    for nm, alg in variants.items():
        p = anchored_signed(f"sigalg-variant-{nm}", alg)
        cases[f"sig-alg-variant-{nm}"] = (p, [], None); EXPECT[f"sig-alg-variant-{nm}"] = "FAIL"
        cases[f"sig-alg-variant-{nm}-required-signed"] = (p, ["--require-signed"], None); EXPECT[f"sig-alg-variant-{nm}-required-signed"] = "FAIL"
    # C2: a genuinely unknown name — the tier the other layers earn (anchored: PASS, authenticated=false), the unverified
    # signature named in two layers; C3: FAIL under --require-signed. A look-alike letter makes a name UNKNOWN (declared limit).
    unknowns = {"rsa-pss": "rsa-pss", "pq-name": "ml-dsa-65", "cyrillic-e": "еd25519"}
    for nm, alg in unknowns.items():
        p = anchored_signed(f"sigalg-unknown-{nm}", alg)
        cases[f"sig-alg-unknown-{nm}-anchored"] = (p, [], None); EXPECT[f"sig-alg-unknown-{nm}-anchored"] = "PASS"
        cases[f"sig-alg-unknown-{nm}-required-signed"] = (p, ["--require-signed"], None); EXPECT[f"sig-alg-unknown-{nm}-required-signed"] = "FAIL"
    # 0.14.0 (Decision 1 of 20/11/2026): `authenticated` is trusted-signed only, and a trust store requires a signature
    # (no sidecar, or an algorithm that cannot be checked here: FAIL, as --require-signed). Measured before: exit 0 for both.
    s, a, store = cases["signed"][0], cases["anchored"][0], cases["signed-trusted"][1][1]
    cases["d1-signed-no-store"] = (s, [], None); EXPECT["d1-signed-no-store"] = "PASS"; EXPECT_AUTH["d1-signed-no-store"] = False
    cases["d1-signed-trusted"] = (s, ["--trust-store", store], None); EXPECT["d1-signed-trusted"] = "PASS"; EXPECT_AUTH["d1-signed-trusted"] = True
    cases["d1-store-unsigned-anchored"] = (a, ["--trust-store", store], None); EXPECT["d1-store-unsigned-anchored"] = "FAIL"
    cases["d1-store-unsigned-bare"] = (cases["bare"][0], ["--trust-store", store], None); EXPECT["d1-store-unsigned-bare"] = "FAIL"
    p = anchored_signed("sigalg-unknown-store", "rsa-pss")
    cases["d1-store-alg-unknown-anchored"] = (p, ["--trust-store", store], None); EXPECT["d1-store-alg-unknown-anchored"] = "FAIL"
    EXPECT["sig-alg-unknown"] = "PASS"   # the 0.7.0 case (rsa-pss, anchored): the verdict is unchanged, the reason is now said
    un = mk("sigalg-unknown-unanchored"); sign_declared(un, idt); sp = un[:-5] + ".sig.json"; sd = json.load(open(sp, encoding="utf-8")); sd["sig_alg"] = "rsa-pss"; json.dump(sd, open(sp, "w", encoding="utf-8", newline="\n"))
    cases["sig-alg-unknown-unanchored"] = (un, [], None); EXPECT["sig-alg-unknown-unanchored"] = "FAIL"
    cases["sig-alg-unknown-unanchored-required-signed"] = (un, ["--require-signed"], None); EXPECT["sig-alg-unknown-unanchored-required-signed"] = "FAIL"
    # positive controls of the flag: a verified signature (canonical name, or the legacy sidecar without the field) satisfies it
    p = anchored_signed("sigalg-legacy-absent", None)
    cases["sig-alg-legacy-absent"] = (p, [], None); EXPECT["sig-alg-legacy-absent"] = "PASS"
    cases["sig-alg-legacy-absent-required-signed"] = (p, ["--require-signed"], None); EXPECT["sig-alg-legacy-absent-required-signed"] = "PASS"
    p = anchored_signed("sigalg-canonical", "ed25519")
    cases["sig-alg-canonical-required-signed"] = (p, ["--require-signed"], None); EXPECT["sig-alg-canonical-required-signed"] = "PASS"
    cases["sig-alg-canonical-required-signed-one-dash"] = (p, ["-require-signed"], None); EXPECT["sig-alg-canonical-required-signed-one-dash"] = "PASS"
    cases["sig-alg-signed-trusted-required-signed"] = (cases["signed"][0], ["--trust-store", store, "--require-signed"], None); EXPECT["sig-alg-signed-trusted-required-signed"] = "PASS"
    # C3 on a pack that is not signed at all: anchored is PASS without the requirement and FAIL with it
    cases["sig-alg-unsigned-anchored-required-signed"] = (cases["anchored"][0], ["--require-signed"], None); EXPECT["sig-alg-unsigned-anchored-required-signed"] = "FAIL"
    # 29/09/2026 (code review, D3): a sig_alg of 70 000 bytes — the layer detail quotes it whole, so the receipt exceeds a pipe
    # buffer (64 KiB); Node wrote 65 536 bytes and exited (unparsable receipt on a pipe, whole in a file) in 0.9.1 and before the
    # fix. The oracle reads through a pipe, so this case is the regression test of the four writers; expected PASS (anchored,
    # unknown name) with the two layers identical — the 70 KB detail included.
    big = anchored_signed("sigalg-unknown-70kib", "rsa-pss-" + "x" * 70000)
    cases["sig-alg-unknown-70kib-anchored"] = (big, [], None); EXPECT["sig-alg-unknown-70kib-anchored"] = "PASS"
    cases["sig-alg-unknown-70kib-required-signed"] = (big, ["--require-signed"], None); EXPECT["sig-alg-unknown-70kib-required-signed"] = "FAIL"


def _closed_schema_cases(d, cases, mk, idt):
    """11/10/2026 — the closed schemas of 2026-10-10 (README «closed sidecars and ledger entries»): a field nobody defined in the
    .sig.json sidecar, in the .tsr.json sidecar or at a ledger entry's top level is a NAMED FAIL of the layer that reads it; the
    pack's body keys are REPORTED (pack-fields, SKIP). Every case has an EXPECTED verdict and the (status, detail) of the layer
    that carries the rule is compared across the four — the reason must be one reason, not only the verdict. Positive controls:
    the same objects without the foreign key keep their verdict. Measured before the alignment of Go/Java/Node (189d71d):
    Python FAIL, the three PASS on every negative case (the sidecars sit outside every digest; the entry's hash was recomputed)."""
    import hashlib as _hc
    from omega_evidence.ledger import _hash_entry as _hce
    KEY = "x_unknown_2026"
    def signed_anchored(name):
        p = mk(name); anchor_declared(p, p[:-5] + ".ledger.jsonl"); sign_declared(p, idt); return p
    def edit_json(path, fn):
        with open(path, encoding="utf-8") as f:
            o = json.load(f)
        fn(o)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(o, f, ensure_ascii=False)
    # 1. signature sidecar: a key nobody defined (plain, empty name, non-ASCII) → FAIL, named in producer-signature
    for nm, key in (("closed-sig-unknown-key", KEY), ("closed-sig-unknown-key-empty-name", ""), ("closed-sig-unknown-key-unicode", "clé")):
        p = signed_anchored(nm); edit_json(p[:-5] + ".sig.json", lambda sd, key=key: sd.__setitem__(key, "x"))
        cases[nm] = (p, [], None); EXPECT[nm] = "FAIL"; COMPARE_LAYERS[nm] = ("producer-signature", "authenticity")
    cases["closed-sig-as-produced"] = (signed_anchored("closed-sig-as-produced"), [], None); EXPECT["closed-sig-as-produced"] = "PASS"
    COMPARE_LAYERS["closed-sig-as-produced"] = ("producer-signature", "authenticity", "pack-fields")
    # 2. RFC 3161 sidecar bound to the pack bytes, with a key nobody defined → FAIL in the timestamp layer (rfc3161 in Python)
    def tsr(path, extra):
        dg = _hc.sha256(open(path, "rb").read()).hexdigest()
        side = {"digest_sha256": dg, "tsa": "x", "tsr_b64": "MAMCAQA=", "stamped_utc": "2026-10-11T00:00:00+00:00"}; side.update(extra)
        with open(path[:-5] + ".tsr.json", "w", encoding="utf-8") as f:
            json.dump(side, f)
    p = signed_anchored("closed-tsr-unknown-key"); tsr(p, {KEY: "x"}); cases["closed-tsr-unknown-key"] = (p, [], None); EXPECT["closed-tsr-unknown-key"] = "FAIL"
    COMPARE_LAYERS["closed-tsr-unknown-key"] = ("timestamp",)
    p = signed_anchored("closed-tsr-known-keys"); tsr(p, {"validation_material": {"available": False}}); cases["closed-tsr-known-keys"] = (p, [], None)
    EXPECT["closed-tsr-known-keys"] = "PASS"   # positive control: every key of the closed list, the verdict of the signed, anchored pack
    # 0.14.0 (Decision 2 of 20/11/2026): the token's FORM (canonical base64 of one DER SEQUENCE) and a closed
    # validation_material, judged without a trust anchor, FAIL in the four with one text. Measured before: SKIP, exit 0.
    import base64 as _b64m
    def der(n, extra=b""):
        body = b"\x04" + (bytes([n]) if n < 0x80 else b"\x82" + n.to_bytes(2, "big")) + b"\x00" * n
        ln = len(body)
        head = bytes([ln]) if ln < 0x80 else (b"\x81" + bytes([ln]) if ln < 256 else b"\x82" + ln.to_bytes(2, "big"))
        return b"\x30" + head + body + extra
    B = lambda b: _b64m.b64encode(b).decode()
    CERT = B(der(300))
    forms = {"garbage": "not a token at all!!", "absent": None, "int": 7, "empty": "", "der-int": B(b"\x02\x01\x00"),
             "trailing-byte": B(der(10, b"\x00")), "indefinite": B(b"\x30\x80\x00\x00"), "long-form-short": B(b"\x30\x81\x01\x00"),
             "leading-zero-length": B(b"\x30\x82\x00\x81" + b"\x00" * 0x81), "truncated": B(der(300)[:-1]),
             "urlsafe": B(der(300)).replace("+", "-").replace("/", "_") if ("+" in B(der(300)) or "/" in B(der(300))) else "_" + B(der(300))[1:],
             "whitespace": B(der(200))[:8] + "\n" + B(der(200))[8:], "bad-padding": B(der(1))[:-2] + "B=", "five-length-octets": B(b"\x30\x85\x00\x00\x00\x00\x01\x00")}
    for nm, tok in forms.items():
        p = signed_anchored(f"d2-tsr-{nm}"); tsr(p, {}); sp = p[:-5] + ".tsr.json"
        edit_json(sp, (lambda sd, tok=tok: sd.pop("tsr_b64")) if tok is None else (lambda sd, tok=tok: sd.__setitem__("tsr_b64", tok)))
        cases[f"d2-tsr-{nm}"] = (p, [], None); EXPECT[f"d2-tsr-{nm}"] = "FAIL"; COMPARE_LAYERS[f"d2-tsr-{nm}"] = ("timestamp",)
    for nm, tok in (("short", B(der(1))), ("long", B(der(300))), ("real-shape", B(der(4000)))):
        p = signed_anchored(f"d2-tsr-ok-{nm}"); tsr(p, {"tsr_b64": tok})
        cases[f"d2-tsr-ok-{nm}"] = (p, [], None); EXPECT[f"d2-tsr-ok-{nm}"] = "PASS"   # SKIP texts differ by design (Python names its anchor)
    full = {"available": True, "certs_der_b64": [CERT, CERT], "cert_count": 2, "subjects": ["CN=a", "CN=b"],
            "crl_distribution_points": ["http://crl.example/a.crl"], "token_verified": None, "note": "n", "tsa_transport": "https",
            "crls_b64": [{"url": "http://crl.example/a.crl", "crl_b64": B(b"crl"), "bytes": 3}, {"url": "http://x", "error": "e"}],
            "crl_fetch": {"fetched": True, "chain_certificates": 2}}
    vms = {"ok-full": (full, "PASS"), "ok-unavailable": ({"available": False, "note": "openssl absent", "tsa_transport": "http"}, "PASS"),
           "ok-0.5.0-shape": ({k: full[k] for k in ("available", "certs_der_b64", "cert_count", "subjects", "crl_distribution_points")}, "PASS"),
           "ok-crl-fetch-not": (dict(full, crl_fetch={"fetched": False, "reason": "r"}, crls_b64=[], token_verified=False), "PASS"),
           "unknown-key": (dict(full, anything={"evil": 1}), "FAIL"), "cert-count-lots": (dict(full, cert_count="lots"), "FAIL"),
           "cert-count-lie": (dict(full, cert_count=3), "FAIL"), "cert-count-bool": (dict(full, cert_count=True, certs_der_b64=[CERT]), "FAIL"),
           "cert-not-der": (dict(full, certs_der_b64=[CERT, B(b"xyz")]), "FAIL"), "available-string": (dict(full, available="yes"), "FAIL"),
           "available-missing": ({k: v for k, v in full.items() if k != "available"}, "FAIL"),
           "unavailable-with-certs": ({"available": False, "certs_der_b64": []}, "FAIL"), "subjects-int": (dict(full, subjects=[1, 2]), "FAIL"),
           "cdps-missing": ({k: v for k, v in full.items() if k != "crl_distribution_points"}, "FAIL"),
           "crl-bytes-lie": (dict(full, crls_b64=[{"url": "u", "crl_b64": B(b"crl"), "bytes": 4}]), "FAIL"),
           "crl-extra-key": (dict(full, crls_b64=[{"url": "u", "error": "e", "x": 1}]), "FAIL"), "crl-int": (dict(full, crls_b64=[1]), "FAIL"),
           "crl-fetch-extra": (dict(full, crl_fetch={"fetched": True, "x": 1}), "FAIL"), "crl-fetch-neg": (dict(full, crl_fetch={"fetched": True, "chain_certificates": -1}), "FAIL"),
           "token-verified-str": (dict(full, token_verified="yes"), "FAIL"), "token-verified-zero": (dict(full, token_verified=0), "FAIL"), "transport-ftp": (dict(full, tsa_transport="ftp"), "FAIL"),
           "note-int": (dict(full, note=1), "FAIL"), "vm-null": (None, "FAIL"), "vm-list": ([], "FAIL"),
           "proto-key": (dict(full, __proto__=1), "FAIL")}
    for nm, (vm, want) in vms.items():
        p = signed_anchored(f"d2-vm-{nm}"); tsr(p, {"tsr_b64": B(der(300)), "validation_material": vm})
        cases[f"d2-vm-{nm}"] = (p, [], None); EXPECT[f"d2-vm-{nm}"] = want
        if want == "FAIL":
            COMPARE_LAYERS[f"d2-vm-{nm}"] = ("timestamp",)   # one reason, one text in the four
    # 3. ledger entry: a key nobody defined at the top level, self_hash recomputed over it → ledger-chain FAIL naming idx and key;
    #    the same key INSIDE data → PASS; the two anchor fields at the top level → PASS (they are in the closed list)
    def rechain(lp, fn):
        with open(lp, encoding="utf-8") as f:
            es = [json.loads(ln) for ln in f if ln.strip()]
        fn(es)
        prev = None
        for e in es:
            e.pop("self_hash", None)
            if prev is not None:
                e["prev_hash"] = prev
            e["self_hash"] = _hce(e); prev = e["self_hash"]
        with open(lp, "w", encoding="utf-8", newline="\n") as f:
            f.write("".join(json.dumps(e, ensure_ascii=False, separators=(",", ":")) + "\n" for e in es))
    p = signed_anchored("closed-ledger-unknown-key"); rechain(p[:-5] + ".ledger.jsonl", lambda es: es[0].__setitem__(KEY, True))
    cases["closed-ledger-unknown-key"] = (p, [], None); EXPECT["closed-ledger-unknown-key"] = "FAIL"; COMPARE_LAYERS["closed-ledger-unknown-key"] = ("ledger-chain", "authenticity")
    p = signed_anchored("closed-ledger-unknown-key-in-data"); rechain(p[:-5] + ".ledger.jsonl", lambda es: es[0]["data"].__setitem__(KEY, True))
    cases["closed-ledger-unknown-key-in-data"] = (p, [], None); EXPECT["closed-ledger-unknown-key-in-data"] = "PASS"; COMPARE_LAYERS["closed-ledger-unknown-key-in-data"] = ("ledger-chain",)
    p = mk("closed-ledger-anchor-fields-top-level"); H = json.load(open(p, encoding="utf-8"))["pack_sha3"]
    e0 = {"idx": 0, "ts": "2026-10-11T00:00:00+00:00", "data": {}, "prev_hash": "0" * 64, "anchored_pack_sha3": H, "anchored_utc": "2026-10-11T00:00:00+00:00"}; e0["self_hash"] = _hce(e0)
    open(p[:-5] + ".ledger.jsonl", "w", encoding="utf-8", newline="\n").write(json.dumps(e0, separators=(",", ":")) + "\n")
    cases["closed-ledger-anchor-fields-top-level"] = (p, [], None); EXPECT["closed-ledger-anchor-fields-top-level"] = "PASS"; COMPARE_LAYERS["closed-ledger-anchor-fields-top-level"] = ("ledger-chain",)
    # 1b/2b. keys past the 120-code-point cut, one outside the BMP (a UTF-16 order or a UTF-16 cut would differ): the whole
    #     (status, detail) is compared in the four (review 11/10/2026: no case reached the cut, a port without it agreed)
    LONG = {"aa_" + "x" * 60: 1, "\U0001F511" + "y" * 60: 2, "\uFF49\uFF44\uFF58" + "z" * 60: 3}
    p = signed_anchored("closed-sig-long-keys-cut"); edit_json(p[:-5] + ".sig.json", lambda sd: sd.update(LONG))
    cases["closed-sig-long-keys-cut"] = (p, [], None); EXPECT["closed-sig-long-keys-cut"] = "FAIL"; COMPARE_LAYERS["closed-sig-long-keys-cut"] = ("producer-signature", "authenticity")
    p = signed_anchored("closed-tsr-long-keys-cut"); tsr(p, LONG); cases["closed-tsr-long-keys-cut"] = (p, [], None); EXPECT["closed-tsr-long-keys-cut"] = "FAIL"
    COMPARE_LAYERS["closed-tsr-long-keys-cut"] = ("timestamp",)
    # 3b. the same foreign key under a directory whose path alone is longer than 200 code points: the detail must still name
    #     the key in the four (11/10/2026: the whole detail was cut at 200, path included, and the key fell off the end)
    deep = os.path.join(d, *(["customer_evidence_archive_2026"] * 8)); os.makedirs(deep, exist_ok=True)
    pd = os.path.join(deep, "closed-ledger-unknown-key-long-path.json"); P.write_pack(pd, P.build_pack("demo", {"claim": "x"}, SCOPE))
    anchor_declared(pd, pd[:-5] + ".ledger.jsonl"); rechain(pd[:-5] + ".ledger.jsonl", lambda es: es[0].__setitem__(KEY, True))
    cases["closed-ledger-unknown-key-long-path"] = (pd, [], None); EXPECT["closed-ledger-unknown-key-long-path"] = "FAIL"
    COMPARE_LAYERS["closed-ledger-unknown-key-long-path"] = ("ledger-chain",)
    # 4. the pack's own body: a producer-written key beside the format's four is REPORTED in pack-fields (SKIP), never refused
    pb = os.path.join(d, "closed-pack-body-key.json"); P.write_pack(pb, P.build_pack("demo", {"claim": "x", KEY: 1}, SCOPE)); anchor_declared(pb, pb[:-5] + ".ledger.jsonl")
    cases["closed-pack-body-key-reported"] = (pb, [], None); EXPECT["closed-pack-body-key-reported"] = "PASS"; COMPARE_LAYERS["closed-pack-body-key-reported"] = ("pack-fields",)
    # 5. 0.15.0 (SPEC_EVIDENCE_FORMAT v0.17 §2.1, cryptovalid-opencore 0.30.0): every core field present, ts a string, data an
    #    object; hashes recomputed over what is left. Measured on 0.14.2 (09cd428): the four said PASS on every one of these.
    #    The (status, detail) of ledger-chain names the reason in the four; ts null / data {} are the edges (null is bad_type).
    def with_entry(edit):   # a data entry BEFORE the anchor (the anchor keeps its data), idx renumbered, then rechained
        def fn(es):
            e = {"idx": 0, "ts": "2026-12-06T08:00:00Z", "data": {"n": 0}, "prev_hash": "0" * 64}; edit(e); es.insert(0, e)
            for i, x in enumerate(es):
                x["idx"] = i
        return fn
    for nm, edit, want in (("core-missing-ts", lambda e: e.pop("ts"), "FAIL"),
                           ("core-missing-data", lambda e: e.pop("data"), "FAIL"),
                           ("core-missing-data-ts", lambda e: (e.pop("data"), e.pop("ts")), "FAIL"),
                           ("core-bad-type-data-list", lambda e: e.__setitem__("data", [1]), "FAIL"),
                           ("core-bad-type-data-null", lambda e: e.__setitem__("data", None), "FAIL"),
                           ("core-bad-type-data-string", lambda e: e.__setitem__("data", "x"), "FAIL"),
                           ("core-bad-type-ts-number", lambda e: e.__setitem__("ts", 1765008000), "FAIL"),
                           ("core-bad-type-ts-null", lambda e: e.__setitem__("ts", None), "FAIL"),
                           ("core-bad-type-ts-object", lambda e: e.__setitem__("ts", {}), "FAIL"),
                           ("core-missing-ts-bad-data", lambda e: (e.pop("ts"), e.__setitem__("data", True)), "FAIL"),
                           ("core-ts-empty-data-empty", lambda e: e.update(ts="", data={}), "PASS")):   # positive control: types right
        p = signed_anchored(nm); rechain(p[:-5] + ".ledger.jsonl", with_entry(edit))
        cases[nm] = (p, [], None); EXPECT[nm] = want; COMPARE_LAYERS[nm] = ("ledger-chain",)


EXIT_OF = {"PASS": 0, "FAIL": 1, "NOT_ASSESSED": 77}
MEM_WRAP = None   # memory-cap prefix for the HAZARD cases (a verifier that reads /dev/zero must not take the host down)


def mem_wrap():
    global MEM_WRAP
    prlimit, systemd_run, true = (which_absolute(x) for x in ("prlimit", "systemd-run", "true"))
    if MEM_WRAP is None and prlimit and true:
        # prlimit --data first: `systemd-run -p MemoryMax=` does NOT limit on a cgroup-v1 host (measured 25/09/2026 — the
        # hazard rows then ran uncapped while the oracle printed a cap). RLIMIT_DATA counts private mappings (Linux >= 4.7).
        pre = [prlimit, "--data=" + os.environ.get("OEVERIFY_DATA_MAX", "1500000000"), "--"]
        try:
            ok = subprocess.run(pre + [true], capture_output=True, timeout=30).returncode == 0
        except Exception:  # noqa: BLE001
            ok = False
        if ok:
            MEM_WRAP = pre
            print("  memory cap on the hazard cases: prlimit --data=" + pre[1].split("=")[1] + " bytes")
    if MEM_WRAP is None:
        pre = [systemd_run, "--user", "--scope", "-q", "-p", "MemoryMax=" + os.environ.get("OEVERIFY_MEMORY_MAX", "1500M"), "-p", "MemorySwapMax=0"]
        try:
            ok = systemd_run and true and subprocess.run(pre + [true], capture_output=True, timeout=30).returncode == 0
        except Exception:  # noqa: BLE001
            ok = False
        MEM_WRAP = pre if ok else []
        print("  memory cap on the hazard cases: " + (pre[5] + " via systemd-run — INERT on a cgroup-v1 host: the hazard cases may run uncapped" if ok
                                                     else "NOT available (no prlimit, systemd-run --user --scope failed): run them only on fixed verifiers"))
    return MEM_WRAP


def run(cmd, path, flags, go_style, name=""):
    args = list(cmd) + ([f.replace("--", "-", 1) for f in flags] + [path] if go_style else [path] + flags)
    hazard = name in HAZARD
    if hazard:
        args = mem_wrap() + args
    env = dict(os.environ, **CASE_ENV[name]) if name in CASE_ENV else None
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=(30 if name.startswith("fs-") else 180) if hazard else 60, env=env,
                             cwd=PY_CWD if cmd[0] == sys.executable else None)
    except subprocess.TimeoutExpired:
        return ("TIMEOUT", None, None)
    try:
        r = json.loads(out.stdout)
        v = (r["verdict"], r.get("pq_protected"), r.get("authenticated"))
        # every layer, keyed by its name in the three ports (Python alone calls the RFC 3161 layer `rfc3161`: a declared naming difference)
        DETAILS.setdefault(name, {})[tuple(cmd)] = {("timestamp" if ly.get("layer") == "rfc3161" else ly.get("layer")): (ly.get("status"), ly.get("detail")) for ly in r.get("layers", [])}
    except Exception:  # noqa: BLE001
        return (f"NONJSON/CRASH(exit {out.returncode})", None, None)
    if EXIT_OF.get(v[0]) != out.returncode:   # 25/09/2026: the exit code is part of the verdict (Java printed FAIL on a fault)
        return (f"{v[0]}/exit {out.returncode}", v[1], v[2])
    return v


def main():
    """The cases (about 450 MB with the bound cases) live in one temporary directory that is removed when the run ends
    by a return, an exception, Ctrl-C, SIGTERM or SIGHUP (on Windows Ctrl-Break, SIGBREAK, 0.14.1); a signal that arrives while it is being removed is ignored
    (21/11/2026: a run that stopped on an exception left 450 MB in /tmp, measured; the removal was the last line of the
    function. Measured the same day on the first correction: SIGHUP, and a second SIGTERM during the removal, left the
    directory). SIGKILL, which no process can handle, leaves it."""
    import signal
    stops = [s for s in (signal.SIGTERM, getattr(signal, "SIGHUP", None), getattr(signal, "SIGBREAK", None)) if s is not None]

    def _stop(signum, frame):
        sys.exit(128 + signum)
    previous = {s: signal.signal(s, _stop) for s in stops}
    previous[signal.SIGINT] = signal.getsignal(signal.SIGINT)
    tmp = None
    try:
        tmp = tempfile.mkdtemp(prefix="oe-oracle-")
        return _main(tmp)
    finally:
        for s in previous:
            signal.signal(s, signal.SIG_IGN)
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)
        for s, handler in previous.items():
            signal.signal(s, handler)


def _main(tmp):
    avail = {"python": [sys.executable, "-m", "omega_evidence"], "js": [which_absolute("node"), os.environ.get("OEVERIFY_JS") or os.path.join(HERE, "js", "oeverify.mjs")]}
    global PY_CWD
    if os.environ.get("OEVERIFY_PYTHONPATH"):   # r9: run the Python verifier from another tree (the lax ablation, verifiers/lax_python_ablation.sh)
        PY_CWD = os.environ["OEVERIFY_PYTHONPATH"]   # cwd, so that `-m omega_evidence` resolves THAT tree, not this one
        print(f"  python verifier taken from OEVERIFY_PYTHONPATH={PY_CWD} (ablation)")
    go = os.environ.get("OEVERIFY_GO")
    go_tool = which_absolute("go")
    if not go and go_tool:
        b = os.path.join(tmp, "oeverify.exe" if os.name == "nt" else "oeverify")
        if subprocess.run([go_tool, "build", "-o", b, "./cmd/oeverify"], cwd=os.path.join(HERE, "go"), capture_output=True).returncode == 0:
            go = b
    if go:
        avail["go"] = [go]
    else:
        print("  go verifier NOT measured (no OEVERIFY_GO and no Go toolchain)")
    java = os.environ.get("OEVERIFY_JAVA")
    if not java:
        for bdir in [os.path.join(os.environ.get("JAVA_HOME", ""), "bin"), os.path.dirname(which_absolute("javac") or "/x/javac")]:
            javac = os.path.join(bdir, "javac")
            if os.path.exists(javac):
                ver = subprocess.run([os.path.join(bdir, "java"), "-version"], capture_output=True, text=True).stderr
                try:
                    major = int(ver.split('"')[1].split(".")[0])
                except Exception:  # noqa: BLE001
                    continue
                if major < 24:
                    continue
                out = os.path.join(tmp, "oej")
                if subprocess.run([javac, "-d", out, os.path.join(HERE, "java", "OeVerify.java")], capture_output=True).returncode == 0:
                    java = f"{os.path.join(bdir, 'java')} -cp {out} OeVerify"
                    break
    if java:
        avail["java"] = java.split()
    else:
        print("  java verifier NOT measured (no OEVERIFY_JAVA and no JDK >= 24)")
    if not avail["js"][0]:
        del avail["js"]
        print("  js verifier NOT measured (no node)")
    print(f"differential oracle over {len(avail)} pack verifiers: {sorted(avail)}")
    cases = build_cases(tmp)
    # Which runtimes can actually run the ML-DSA check? Probed, not assumed: a pack whose PQ co-signature is genuinely
    # VALID and pinned. A runtime that reaches pq_protected=True on it is capable, so a later NOT_ASSESSED from it is a
    # wrong verdict, not an absence. Without the probe (no cryptography >= 48 here) nobody is called capable, which is
    # the conservative direction: it can miss a wrong NOT_ASSESSED, never invent one.
    capable = {}
    if "hybrid-expected-key" in cases:
        hp, hf, _ = cases["hybrid-expected-key"]
        for k, cmd in avail.items():
            r = run(cmd, hp, hf, k in ("go", "java"), "hybrid-expected-key")
            capable[k] = isinstance(r, tuple) and len(r) > 1 and r[1] is True
        print("  ML-DSA capable runtimes (probed on a valid pinned co-signature): "
              + ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in sorted(capable.items())))
    diffs = declared = inconclusive = 0
    only = os.environ.get("OEVERIFY_ONLY")   # comma-separated name prefixes (the ablation runs only the cases it targets)
    all_cases = cases
    if only:
        cases = {n: c for n, c in cases.items() if any(n.startswith(o) for o in only.split(","))}
    for name, (path, flags, decl) in cases.items():
        res = {k: run(cmd, path, flags, k in ("go", "java"), name) for k, cmd in avail.items()}
        # 29/09/2026: on the sig_alg cases the REASON must be one reason in the four — the (status, detail) of the
        # producer-signature and authenticity layers are compared too, not only the verdict tuple
        layer_bad = {}
        want_layers = DETAIL_LAYERS if name.startswith("sig-alg-") else COMPARE_LAYERS.get(name)
        if want_layers:
            def _sub(all_layers):
                return None if all_layers is None else {l: v for l, v in all_layers.items() if l in want_layers}
            det = {k: _sub(DETAILS.get(name, {}).get(tuple(cmd))) for k, cmd in avail.items()}
            layer_bad = {k: v for k, v in det.items() if v != det.get("python")}
            if layer_bad:
                print(f"  [DIFF] {name:34} layers {want_layers} differ from python's {det.get('python')}: {layer_bad}")
        if name in EXPECT:
            # a case with an expected verdict: every verifier must give it (so a wrong outcome shared by all is visible),
            # and the tuples must agree; NOT_ASSESSED is judged like any verdict here (the injected fault expects it)
            ref = res.get("python")
            bad = {k: v for k, v in res.items() if v[0] != EXPECT[name] or v != ref
                   or (name in EXPECT_AUTH and (not isinstance(v, tuple) or len(v) < 3 or v[2] is not EXPECT_AUTH[name]))}
            if bad or layer_bad:
                diffs += 1
            print(f"  [{'OK ' if not (bad or layer_bad) else 'DIFF'}] {name:34} {res}  <- expected {EXPECT[name]} from each")
            continue
        # 25/09/2026: an outcome that is not a verdict (crash, timeout, no JSON, exit code not the verdict's) is never agreement
        if any(v[0] not in EXIT_OF for v in res.values()):
            diffs += 1
            print(f"  [DIFF] {name:34} {res}  <- not a verdict")
            continue
        # NOT_ASSESSED is neither agreement nor disagreement (24/09/2026): a verifier whose host cannot run a required
        # check has no verdict to compare, and counting it as agreement is how a shared incapacity used to read as
        # consensus. It is excluded from the comparison and reported with its own denominator.
        unassessed = {k: v for k, v in res.items() if isinstance(v, tuple) and v and v[0] == "NOT_ASSESSED"}
        # ...but only from a runtime that really cannot run the check. A CAPABLE runtime answering NOT_ASSESSED is a
        # disagreement, not an excuse: excusing it would let "I could not look" hide a wrong verdict (24/09/2026).
        wrongly = {k: v for k, v in unassessed.items() if capable.get(k)}
        unassessed = {k: v for k, v in unassessed.items() if k not in wrongly}
        comparable = {k: v for k, v in res.items() if k not in unassessed}
        if unassessed:
            inconclusive += 1
        ref = comparable.get("python")
        bad = {k: v for k, v in comparable.items() if v != ref} if ref is not None else {}
        bad.update(wrongly)
        if bad and decl and all(k in decl and decl[k] == v for k, v in bad.items()):
            declared += 1
            print(f"  [DECL] {name:34} {res}  <- declared: this Node has no ML-DSA (OpenSSL < 3.5)")
            continue
        bad.update(layer_bad)
        if bad:
            diffs += 1
        tag = "OK " if not bad else "DIFF"
        if unassessed and not bad:
            tag = "N/A"
        print(f"  [{tag}] {name:34} {res}" + (f"  <- not assessed by {sorted(unassessed)}" if unassessed else ""))
    # CLI grammar (21/09/2026, found on cra-evidence): an unknown flag, a value flag without a value / with "" / with a flag as
    # value, an abbreviation, a second positional = usage error (exit 2, no verdict) in EVERY CLI — never a verdict with the
    # constraint silently dropped (Node gave a verdict on all of them)
    valid = all_cases["bare"][0]
    cli = {"cli-unknown-flag": ["--no-such-flag"], "cli-ledger-empty": ["--ledger", ""], "cli-ledger-missing-value": ["--ledger"],
           "cli-ledger-flag-as-value": ["--ledger", "--require-pq"], "cli-abbreviation": ["--ledg", valid], "cli-two-positionals": [valid],
           # review r1: the pack path itself "" or "-" (an unset $PACK), the "--" terminator, a value on the boolean flag
           "cli-empty-pack": ["--pack", ""], "cli-dash-pack": ["--pack", "-"], "cli-double-dash": ["--"], "cli-bool-eq-false": ["--require-pq=false"],
           "cli-bool-signed-eq-false": ["--require-signed=false"],   # 29/09/2026: the second boolean flag, the same grammar
           "cli-help": ["--help"], "cli-h": ["-h"],
           "cli-one-dash-abbreviation": ["-ledg", valid], "cli-one-dash-short": ["-l", valid],
           # r13: a REPEATED value flag — Go's flag.Visit and argparse saw the final value only (Go even ate -require-pq as a value)
           "cli-repeated-flag-empty-first": ["--ledger", "", "--ledger", valid], "cli-repeated-flag-as-value-first": ["--ledger", "--require-pq", "--ledger", valid],
           # 0.18.0: a value flag given twice, both values good: the last was taken in the four, the first dropped in silence
           "cli-repeated-ledger": ["--ledger", valid, "--ledger", valid], "cli-repeated-ledger-eq": ["--ledger=" + valid, "--ledger", valid],
           "cli-repeated-trust-store": ["--trust-store", valid, "--trust-store=" + valid],
           "cli-repeated-pq-key": ["--expect-pq-key", "AAAA", "--expect-pq-key", "BBBB"]}   # r5: argparse resolved -l / -ledg by prefix (a verdict in Python alone)   # r3: argparse answered --help with exit 0 while the three said usage
    cli["cli-other-dash-spelling-verdict"] = ["--other-dash"]   # r4: -ledger in Python/Node, --ledger in Go/Java → a verdict, the same flag
    if only:
        cli = {}
    for name, extra in cli.items():
        row = {}
        for k, cmd in avail.items():
            gs = k in ("go", "java")
            ex = [(a.replace("--", "-", 1) if gs and a.startswith("--") and a != "--" else a) for a in extra]   # the exact "--" is sent as is (r2)
            # Go/Java take flags before the positional: a bare value flag is run LAST with nothing after it (otherwise the
            # pack path would be eaten as its value and the usage error would come from the missing positional — review
            # 21/09); there the missing-value path is the flag library's own ("flag needs an argument") and Java's
            # bounds guard, while the "" and flag-as-value cases are the ones that exercise flag.Visit / val()
            if gs and name == "cli-ledger-missing-value":
                args = list(cmd) + ex
            elif extra[0] == "--pack":   # the positional itself is the hostile value ("--pack" is a marker of this table, not a flag)
                args = list(cmd) + [extra[1]]
            elif extra[0] == "--other-dash":
                lp_ = all_cases["anchored"][0][:-5] + ".ledger.jsonl"; ap_ = all_cases["anchored"][0]
                args = list(cmd) + (["--ledger", lp_, ap_] if gs else [ap_, "-ledger", lp_])
            else:
                args = list(cmd) + (ex + [valid] if gs else [valid] + ex)
            try:
                out = subprocess.run(args, capture_output=True, text=True, timeout=60, cwd=PY_CWD if cmd[0] == sys.executable else None)
                try:
                    row[k] = "verdict:" + str(json.loads(out.stdout).get("verdict"))
                except Exception:  # noqa: BLE001
                    row[k] = "usage" if out.returncode == 2 else f"exit{out.returncode}"
            except Exception:  # noqa: BLE001
                row[k] = "CRASH"
        want = "verdict:PASS" if name.endswith("-verdict") else "usage"
        ok = all(v == want for v in row.values())
        if not ok:
            diffs += 1
        print(f"  [{'OK ' if ok else 'DIFF'}] {name:34} expect {want if want != 'usage' else 'usage(exit 2)'}: {row}")
    print(f"disagreements: {diffs}/{len(cases) + len(cli)} (declared Node divergences: {declared}; "
          f"cases with a verifier that could not assess: {inconclusive})")
    return 1 if diffs else 0


if __name__ == "__main__":
    sys.exit(main())
