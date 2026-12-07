# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""0.15.0 — every core field of a ledger entry (`idx`, `ts`, `data`, `prev_hash`, `self_hash`) is present, `ts` is a JSON string
and `data` a JSON object; otherwise the chain is broken and the first breaking entry is named `missing_field:<keys>` /
`bad_type:<keys>` (keys in code-point order). The rule of SPEC_EVIDENCE_FORMAT v0.17 §2.1 (cryptovalid-opencore 0.30.0, whose
seven vectors missing_core_field_<field>, bad_type_ts and bad_type_data are built here the same way: three entries, entry 1
changed, every hash recomputed). Written for this repository (Apache-2.0); no code is taken from cryptovalid-opencore.

Measured on 0.14.2 (09cd428), 2026-12-06: an entry without `ts`, without `data`, with `data` a list or with `ts` a number,
self_hash recomputed, verified PASS in the four verifiers (Python, Go, Java, Node); a changed byte was FAIL (positive control).
The tests are generative: every non-empty subset of the five core fields removed at every position, every wrong JSON type,
null, duplicate, escaped and reordered keys, unknown keys, CRLF line ends — always with the hashes recomputed, so that only the
rule under test can see the defect."""
import itertools
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from omega_evidence import ledger as L, pack as P, verifier as VF, trust as T   # noqa: E402

CORE = ("data", "idx", "prev_hash", "self_hash", "ts")
GENESIS = "0" * 64
SCOPE = "Proves the recorded facts' integrity and order; does NOT prove their truth and is NOT an accredited certification."


def chain(n=3, at=1, drop=(), extra=None):
    """n entries; entry `at` without the fields `drop` and with `extra` members; every hash recomputed over what is there (a
    removed self_hash stays removed, and the next entry links to the hash the removed one would have had)."""
    out, prev = [], GENESIS
    for i in range(n):
        e = {"idx": i, "ts": "2026-12-06T08:00:%02dZ" % i, "data": {"n": i}, "prev_hash": prev}
        if i == at:
            e.update(extra or {})
            for k in drop:
                e.pop(k, None)
        h = L._hash_entry(e)
        if not (i == at and "self_hash" in drop):
            e["self_hash"] = h
        prev = h
        out.append(e)
    return out


def text(entries, eol="\n"):
    return "".join(json.dumps(e) + eol for e in entries)


def reason(drop=(), wrong=()):
    parts = []
    if drop:
        parts.append("missing_field:" + ",".join(sorted(drop)))
    if wrong:
        parts.append("bad_type:" + ",".join(sorted(wrong)))
    return "; ".join(parts)


class TestCoreFields(unittest.TestCase):
    def test_positive_control_intact_and_the_spec_hash(self):
        self.assertEqual(L.verify_text(text(chain())), (True, []))
        self.assertEqual(L.verify_text(text(chain(), "\r\n")), (True, []))
        # entry 0 of the SPEC vectors (cryptovalid-opencore spec/vectors/missing_core_field_ts.jsonl) carries this self_hash:
        # the same construction gives the same bytes here
        self.assertEqual(chain()[0]["self_hash"], "09d00580175cd682dc377ed29461d9ec6d290f5f6ef332d74c21f05eb257a0ee")
        # one changed byte is still a broken chain with no core-field reason
        t = text(chain()).replace('"n": 1', '"n": 7', 1)
        self.assertEqual(L.verify_text_reason(t)[0::2], (False, ""))

    def test_every_subset_removed_at_every_position(self):
        count = 0
        for n in (1, 3):
            for at in range(n):
                for r in range(1, len(CORE) + 1):
                    for drop in itertools.combinations(CORE, r):
                        for eol in ("\n", "\r\n"):
                            ok, bad, why = L.verify_text_reason(text(chain(n, at, drop), eol))
                            self.assertFalse(ok, (n, at, drop))
                            self.assertEqual(bad[0], at, (n, at, drop))
                            self.assertEqual(why, reason(drop), (n, at, drop))
                            count += 1
        self.assertEqual(count, 2 * (1 + 3) * 31)

    def test_the_seven_spec_shapes(self):
        for k in CORE:
            self.assertEqual(L.verify_text_reason(text(chain(drop=(k,))))[2], "missing_field:" + k)
        self.assertEqual(L.verify_text_reason(text(chain(extra={"ts": 1765008000})))[2], "bad_type:ts")
        self.assertEqual(L.verify_text_reason(text(chain(extra={"data": ["n", 1]})))[2], "bad_type:data")

    def test_every_wrong_type(self):
        wrong_values = [None, 0, -1, 2 ** 53 - 1, True, False, "x", "", [], [1], {}]   # beyond 2**53-1 the strict parser refuses the line (not JSON here)
        for key, good in (("ts", str), ("data", dict)):
            for v in wrong_values:
                ok, _, why = L.verify_text_reason(text(chain(extra={key: v})))
                if isinstance(v, good):
                    self.assertTrue(ok, (key, v))   # "" and {} have the right types: the CONTENT of ts is not checked
                else:
                    self.assertFalse(ok, (key, v)); self.assertEqual(why, "bad_type:" + key, (key, v))
        # both at once, and with a missing field: missing_field first, then bad_type
        self.assertEqual(L.verify_text_reason(text(chain(extra={"ts": 1, "data": None})))[2], "bad_type:data,ts")
        self.assertEqual(L.verify_text_reason(text(chain(drop=("ts",), extra={"data": []})))[2], "missing_field:ts; bad_type:data")

    def test_null_is_present_not_missing(self):
        for k in ("idx", "prev_hash", "self_hash"):
            e = chain()
            e[1][k] = None
            ok, _, why = L.verify_text_reason(text(e))
            self.assertFalse(ok, k)            # broken by the idx / link / hash checks, as before
            self.assertNotIn("missing_field", why, k)

    def test_duplicate_escaped_reordered_unknown_keys(self):
        es = chain()
        line = json.dumps(es[1])
        dup = text(es).replace(line, line[:-1] + ', "ts": "2026-12-06T08:00:01Z"}', 1)
        self.assertEqual(L.verify_text_reason(dup)[0::2], (False, ""))   # strict parser: a duplicate key is not JSON here
        esc = text(es).replace('"ts": "2026-12-06T08:00:01Z"', '"\\u0074s": "2026-12-06T08:00:01Z"', 1)
        self.assertTrue(L.verify_text(esc)[0])                            # the escaped name IS ts
        rev = "".join(json.dumps(dict(reversed(list(e.items())))) + "\n" for e in es)
        self.assertTrue(L.verify_text(rev)[0])
        unk = chain(drop=("ts",), extra={"x_unknown": 1})
        self.assertEqual(L.verify_text_reason(text(unk))[2], "missing_field:ts")
        near = chain(drop=("ts",), extra={"TS": "2026-12-06T08:00:01Z", "ts ": "x"})   # look-alike names are not ts
        self.assertEqual(L.verify_text_reason(text(near))[2], "missing_field:ts")

    def test_first_breaking_entry_is_named(self):
        es = chain(3, 2, ("ts",))
        es[0]["data"]["n"] = 9   # entry 0 now breaks the chain first, by its hash
        ok, bad, why = L.verify_text_reason(text(es))
        self.assertFalse(ok); self.assertEqual(bad[0], 0); self.assertEqual(why, "")

    def test_ledger_reader_trust_store_and_writer(self):
        d = tempfile.mkdtemp(prefix="oe-core-"); self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        p = os.path.join(d, "l.jsonl")
        with open(p, "w", encoding="utf-8") as f:
            f.write(text(chain(drop=("ts",))))
        with self.assertRaisesRegex(RuntimeError, "missing_field:ts"):
            L.Ledger(p)                       # never continued: an append would link to a chain the verifier refuses
        with self.assertRaisesRegex(ValueError, "trust store broken"):
            T.TrustRegistry.replay(text(chain(drop=("data",))).encode())
        good = os.path.join(d, "g.jsonl"); lg = L.Ledger(good)
        for bad_data in ([1], "x", None, 1):
            with self.assertRaises(ValueError):
                lg.append(bad_data)
        lg.append({"ok": 1}); self.assertEqual(lg.verify(), (True, []))

    def test_a_key_outside_the_closed_entry_breaks_the_chain_in_the_library_and_the_reader(self):
        """NEMESIS 07/12/2026: the pack verifier named a foreign top-level key, but verify_text — Ledger.verify,
        agent.verify, the trust store — said True, and Ledger() opened the file and appended after it (measured on 45c6d9a)."""
        d = tempfile.mkdtemp(prefix="oe-core-"); self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        p = os.path.join(d, "l.jsonl")
        for extra in ({"x": 1}, {"tsa_token": "AAAA"}, {"signature": "AA", "signer": "00"}, {"signature_pq": "A", "signer_pq": "B"},
                      {"": None}, {"Data": {}}, {"z": 1, "b": 2}):
            want = "unknown_field:" + ",".join(sorted(extra))
            t = text(chain(extra=extra))
            self.assertEqual(L.verify_text(t), (False, [1]), extra)
            self.assertEqual(L.verify_text_reason(t, closed=True), (False, [1], want), extra)
            self.assertEqual(L.verify_text_reason(t), (True, [], ""), extra)   # the pack verifier's call: it names the key itself
            with open(p, "w", encoding="utf-8") as f:
                f.write(t)
            size = os.path.getsize(p)
            with self.assertRaisesRegex(RuntimeError, "unknown_field:"):
                L.Ledger(p)
            self.assertEqual(os.path.getsize(p), size)
            with self.assertRaisesRegex(ValueError, "trust store broken"):
                T.TrustRegistry.replay(t.encode())
        self.assertEqual(L.verify_text_reason(text(chain(drop=("ts",), extra={"x": 1})), closed=True)[2],
                         "unknown_field:x; missing_field:ts")     # cryptovalid's order
        for ok_extra in ({"anchored_pack_sha3": "ab" * 32}, {"anchored_utc": "2026-12-07T00:00:00+00:00"}):   # the anchor fields
            self.assertEqual(L.verify_text(text(chain(extra=ok_extra))), (True, []), ok_extra)

    def test_pack_verifier_names_the_reason(self):
        d = tempfile.mkdtemp(prefix="oe-core-"); self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        for drop, extra, want in ((("ts",), {}, "missing_field:ts"), (("data",), {}, "missing_field:data"),
                                  ((), {"data": [1]}, "bad_type:data"), ((), {"ts": 5}, "bad_type:ts"), ((), {}, None)):
            pk = os.path.join(d, "p.json"); led = os.path.join(d, "p.ledger.jsonl")
            if os.path.exists(led):
                os.remove(led)
            P.write_pack(pk, P.build_pack("probe", {"subject": "probe"}, SCOPE)); P.anchor_pack(pk, led)
            anchor = json.loads(open(led, encoding="utf-8").read().splitlines()[0])
            e0 = {"idx": 0, "ts": "2026-12-06T08:00:00Z", "data": {"n": 0}, "prev_hash": GENESIS}
            for k in drop:
                e0.pop(k)
            e0.update(extra); e0["self_hash"] = L._hash_entry(e0)
            a = {k: v for k, v in anchor.items() if k != "self_hash"}; a.update(idx=1, prev_hash=e0["self_hash"]); a["self_hash"] = L._hash_entry(a)
            with open(led, "w", encoding="utf-8") as f:
                f.write(text([e0, a]))
            r = VF.verify_pack(pk, led)
            lc = [x for x in r["layers"] if x["layer"] == "ledger-chain"][0]
            if want is None:
                self.assertTrue(r["valid"]); self.assertEqual(lc["status"], "PASS")   # positive control
            else:
                self.assertFalse(r["valid"]); self.assertEqual(lc["status"], "FAIL")
                self.assertTrue(lc["detail"].endswith(": broken chain (" + want + ")"), lc["detail"])


if __name__ == "__main__":
    unittest.main()
