"""Agent Audit Trail, draft-sharif-agent-audit-trail -05 ... -12 (2026-12-18): what each revision adds, judged by ONE
revision per chain, and the -04 form still written and read as 0.16.0 did.

The rule is in README.md ("Agent Audit Trail interop"). The cases are generated: every rule is tried at each of the
nine revisions, and names the draft does not define are tried at every level of a record. Positive control: on
v0.16.0 (35f902f), in a detached worktree, this file fails (from_omega has no `revision`, verify_chain no `revision`).
The corpus of the draft's author (182 normative vectors, written for -09) is run when OE_AAT_CONFORMANCE names a clone
of https://github.com/razashariff/aat-conformance at commit CORPUS_COMMIT; with OE_REQUIRE_AAT_CONFORMANCE=1 (the CI)
its absence is a failure, not a skip."""
import copy
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from omega_evidence import agent, signing  # noqa: E402
from omega_evidence.interop import aat  # noqa: E402

try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False


class _NoCrypto:
    """Without cryptography (the CI cells "cryptography: no"): a test that touches the ES256 key is skipped, the rest runs."""

    def __get__(self, obj, owner):
        raise unittest.SkipTest("cryptography absent: an ES256 key cannot be made here")

CORPUS_COMMIT = "c8e3d94741148cc662d4c3e86088fe968b33e3f4"
REVS = aat.AAT_REVISIONS
HUMAN = {"principal_type": "human", "principal_id": "urn:user:alice", "authority_ref": "urn:authz:approval-1"}
NAMES = ("zz", "Principal", "sequence", "x-y", "authority", "bound", "scope2", "")


def _entries(tmp, n=3):
    log = agent.AgentEvidenceLog(os.path.join(tmp, "a.jsonl"), runtime_id="rt-1")
    for k in range(n):
        log.record("bot", "sess-a", "tool_call", "res%d" % k, "rule-1", agent.Decision.ALLOW, agent.Outcome.EXECUTED)
    return list(log._ledger.entries())


def _rehash(recs):
    """prev_hash of every record from the one before it, and the session_hash of a close record (section 8.3)."""
    import hashlib
    for k in range(1, len(recs)):
        recs[k]["prev_hash"] = aat.record_hash(recs[k - 1], strict=False)
    last = recs[-1].get("action_detail") if recs else None
    if isinstance(last, dict) and last.get("event") == "session_end" and "session_hash" in last:
        last["session_hash"] = hashlib.sha256(b"".join(bytes.fromhex(r["prev_hash"]) for r in recs[1:])).hexdigest()
    return recs


def _why(res, kind="problems"):
    return " | ".join(p["why"] for p in res[kind])


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.entries = _entries(cls._tmp.name)
        if HAVE_CRYPTO:
            cls.priv, cls.pub = aat.generate_p256_keypair()
        else:
            cls.priv = cls.pub = _NoCrypto()

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def chain(self, close=True, **kw):
        kw.setdefault("principal", HUMAN)
        return copy.deepcopy(next(iter(aat.from_omega(self.entries, "1.2.3", close=close, **kw).values())))

    def since(self, recs, first, needle, **kw):
        """`needle` is in a problem exactly from revision `first` on; before it the chain has no such problem."""
        seen = []
        for rev in REVS:
            res = aat.verify_chain(copy.deepcopy(recs), revision=rev, **kw)
            hit = needle in _why(res)
            seen.append(rev if hit else None)
            self.assertEqual(hit, int(rev) >= first, f"-{rev}: {needle!r} in {_why(res)!r}")
            if hit:
                self.assertFalse(res["ok"])
        self.assertIn(None if first > 4 else REVS[0], seen)      # the bench saw both sides (or -04 itself refuses)


class TestExport(Base):
    def test_current_form_declares_itself_and_verifies(self):
        recs = self.chain()
        self.assertEqual(recs[0]["action_detail"]["draft_revision"], aat.DRAFT_PREFIX + "12")
        self.assertEqual([r["sequence_number"] for r in recs], list(range(len(recs))))
        self.assertTrue(all(r["principal"] == HUMAN for r in recs))
        res = aat.verify_chain(recs)
        self.assertTrue(res["ok"], _why(res))
        self.assertEqual((res["revision"], res["completeness"], res["principal_not_recorded"]), ("12", "complete", 0))
        self.assertIn("declared", res["revision_basis"])
        self.assertEqual(aat.verify_chain(aat.from_jsonl(aat.to_jsonl(recs)))["ok"], True)

    def test_current_form_is_refused_without_what_it_needs(self):
        for kw, needle in (({"principal": None}, "principal"), ({"principal": dict(HUMAN, extra=1)}, "principal"),
                           ({"principal": dict(HUMAN, principal_type="robot")}, "principal_type"),
                           ({"principal": dict(HUMAN, principal_id="not a uri")}, "principal_id"),
                           ({"principal": dict(HUMAN, authority_ref=None), "trust_level": "L2", "private_key_pem": self.priv,
                             "recording_component": "urn:rec:1"}, "authority_ref"),
                           ({"principal": HUMAN, "trust_level": "L2"}, "recording_component")):
            with self.assertRaises(ValueError, msg=str(kw)) as cm:
                aat.from_omega(self.entries, "1.2.3", **kw)
            self.assertIn(needle, str(cm.exception))
        for version in ("1.0", "1", "v1.2.3", "1.2.3.4", "01.2.3", "1.2.3-", ""):
            with self.assertRaises(ValueError, msg=version):
                aat.from_omega(self.entries, version, principal=HUMAN)
        for rev in ("05", "11", "13", 12, None, ""):
            with self.assertRaises(ValueError, msg=repr(rev)):
                aat.from_omega(self.entries, "1.2.3", principal=HUMAN, revision=rev)
        ok = aat.from_omega(self.entries, "1.2.3", principal=HUMAN, trust_level="L2", private_key_pem=self.priv,
                            recording_component="urn:rec:1")     # control: the same call with everything it needs
        self.assertTrue(aat.verify_chain(next(iter(ok.values())), pubkey_pem=self.pub)["ok"])

    def test_form_of_0_16_0_is_still_written_and_read(self):
        recs = next(iter(aat.from_omega(self.entries, "1.0", close=True, revision="04").values()))
        for r in recs:
            self.assertFalse({"principal", "sequence_number"} & set(r))
        self.assertNotIn("draft_revision", recs[0]["action_detail"])
        with self.assertRaises(ValueError):
            aat.from_omega(self.entries, "1.0", revision="04", principal=HUMAN)
        res = aat.verify_chain(recs)
        self.assertTrue(res["ok"], _why(res))
        self.assertEqual((res["revision"], res["principal_not_recorded"]), ("06", len(recs)))
        self.assertIn("inferred", res["revision_basis"])
        self.assertIn("principal not recorded", _why(res, "warnings"))
        self.assertFalse(aat.verify_chain(recs, revision="12")["ok"])       # judged by -12 it owes a principal

    def test_revision_is_one_of_the_list(self):
        recs = self.chain()
        for rev in ("13", "03", "4", 12, "", "12 ", ["12"]):
            res = aat.verify_chain(recs, revision=rev)
            self.assertFalse(res["ok"], repr(rev))
        for bad in ("draft-sharif-agent-audit-trail-13", "draft-sharif-agent-audit-trail-4", "12", 12, None, ["x"]):
            r2 = copy.deepcopy(recs)
            r2[0]["action_detail"]["draft_revision"] = bad
            res = aat.verify_chain(_rehash(r2))
            self.assertFalse(res["ok"], repr(bad))
            self.assertIn("draft_revision", _why(res))
        r3 = copy.deepcopy(recs)
        r3[2]["action_detail"]["draft_revision"] = aat.DRAFT_PREFIX + "04"     # only the genesis declares
        self.assertEqual(aat.verify_chain(_rehash(r3))["revision"], "12")


class TestSince(Base):
    """Each rule starts at the revision that wrote it."""

    def test_principal_and_semver_since_07(self):
        recs = self.chain()
        for r in recs:
            del r["principal"]
        self.since(_rehash(recs), 7, "missing mandatory field principal")
        recs = self.chain()
        for r in recs:
            r["agent_version"] = "1.0"
        self.since(_rehash(recs), 7, "Semantic Version")

    def test_authority_and_self_recording_at_l2_since_10(self):
        recs = self.chain()
        for r in recs:
            r["trust_level"] = "L2"
        self.since(_rehash(copy.deepcopy(recs)), 10, "in a session recorded by the agent itself (")
        for r in recs:
            r["principal"]["authority_ref"] = None
        self.since(_rehash(recs), 10, "authority_ref is null")
        low = self.chain(principal=dict(HUMAN, authority_ref=None))       # control: below L2 a null reference is allowed
        self.assertTrue(aat.verify_chain(low)["ok"])

    def test_ed25519_since_09(self):
        idt = signing.Identity("aat12", seed=bytes(range(32)))
        recs = self.chain(close=False)
        for k, r in enumerate(recs):
            if k:
                r["prev_hash"] = aat.record_hash(recs[k - 1], strict=False)
            recs[k] = aat.sign_record(r, idt)
        self.assertEqual(recs[0]["sig_alg"], "Ed25519")
        import base64
        raw = base64.b64decode(idt.public_key_b64)
        keys = {aat.ed25519_thumbprint(raw): raw}
        self.assertEqual(recs[0]["signer_kid"], next(iter(keys)))
        for rev in REVS:                                                     # an algorithm of -09: before it, not in the list
            res = aat.verify_chain(copy.deepcopy(recs), revision=rev, keys=keys)
            self.assertEqual(res["ok"], int(rev) >= 9, f"{rev}: {_why(res)}")
            self.assertEqual("sig_alg" in _why(res), int(rev) < 9, rev)
        good = aat.verify_chain(recs, keys=keys)
        self.assertTrue(good["ok"], _why(good))
        self.assertEqual(good["signatures_verified"], len(recs))
        bad = copy.deepcopy(recs)
        bad[1]["outcome"] = "failure"
        self.assertFalse(aat.verify_chain(bad, keys=keys)["ok"])

    def test_events_since_05_and_11(self):
        recs = self.chain(close=False)
        recs[2]["action_type"], recs[2]["action_detail"] = "lifecycle", {"event": "heartbeat"}
        recs[2]["record_phase"] = "concurrent"
        _rehash(recs)
        for rev in REVS:
            hit = "not in vocabulary" in _why(aat.verify_chain(copy.deepcopy(recs), revision=rev))
            self.assertEqual(hit, int(rev) < 5, rev)
        recs = self.chain(close=False)
        recs.append(aat.completeness_statement(recs))
        for rev in REVS:
            res = aat.verify_chain(copy.deepcopy(recs), revision=rev)
            self.assertEqual("not in vocabulary" in _why(res), int(rev) < 11, rev)
            self.assertEqual(res["ok"], int(rev) >= 11, f"{rev}: {_why(res)}")

    def test_fields_before_their_revision_are_named(self):
        recs = self.chain()
        for rev in REVS:
            res = aat.verify_chain(recs, revision=rev)
            named = _why(res, "warnings") + _why(res)
            self.assertEqual("sequence_number" in named, int(rev) < 5, rev)
            self.assertEqual("principal" in named, int(rev) < 7, rev)

    def test_integer_beyond_the_profile_since_12(self):
        recs = self.chain()
        recs[1]["action_detail"]["n"] = 2 ** 53
        _rehash(recs)
        self.since(recs, 12, "numeric profile")
        res = aat.verify_chain(recs, revision="11")
        self.assertIn("2^53", _why(res, "warnings"))                      # before -12: the warning of 0.13.0
        recs = self.chain()
        recs[1]["action_detail"]["f"] = 0.5
        res = aat.verify_chain(_rehash(recs))
        self.assertTrue(res["ok"], _why(res))
        self.assertIn("/action_detail/f", _why(res, "warnings"))      # a non-integer: named, not refused

    def test_close_summary_since_12(self):
        recs = self.chain()
        for rev in REVS:
            res = aat.verify_chain(recs, revision=rev)
            self.assertEqual("NOT integrity-protected" in _why(res, "warnings"), int(rev) >= 12, rev)
        signed = self.chain(private_key_pem=self.priv)
        res = aat.verify_chain(signed, pubkey_pem=self.pub)
        self.assertTrue(res["ok"], _why(res))
        self.assertIs(res["close_summary_protected"], True)
        self.assertNotIn("NOT integrity-protected", _why(res, "warnings"))


class TestClosed(Base):
    """A name the draft does not define is never passed over in silence: at the top level and in `principal` it is
    named in a warning (hashed and chained, not checked: other writers extend records, and the draft does not forbid
    it); in the objects whose members the draft lists as a closed set it is a problem; the export writes none."""

    def test_unknown_names_at_every_level(self):
        rnd = random.Random(20261218)
        for _ in range(60):
            name = rnd.choice(NAMES) + rnd.choice(("", "_", "1"))
            value = rnd.choice((None, 1, "x", [], {}, True))
            recs = self.chain()
            i = rnd.randrange(len(recs))
            if name in aat.TOP_LEVEL_FIELDS:
                continue
            recs[i][name] = value
            res = aat.verify_chain(_rehash(recs))
            self.assertIn(name, res["unknown_fields"], name)
            self.assertIn("does not define: " + name, _why(res, "warnings"))
            recs = self.chain()
            recs[i]["principal"][name] = value
            res = aat.verify_chain(_rehash(recs))
            self.assertTrue(res["ok"], f"principal.{name}")                  # named, as at the top level; the export refuses it
            self.assertIn("principal carries members the draft does not define (" + name, _why(res, "warnings"))
        self.assertEqual(aat.verify_chain(self.chain())["unknown_fields"], [])

    def test_principal_shapes(self):
        rnd = random.Random(7)
        junk = (None, 1, 1.5, True, "", "x", [], {}, ["human"], {"a": 1}, "Human", "urn:x y", " urn:x", "urn:x\n")
        for key in ("principal_type", "principal_id"):
            for v in junk:
                recs = self.chain()
                recs[rnd.randrange(len(recs))]["principal"][key] = v
                self.assertFalse(aat.verify_chain(_rehash(recs))["ok"], f"{key}={v!r}")
        for v in (1, 1.5, True, [], {}, ""):
            recs = self.chain()
            recs[0]["principal"]["authority_ref"] = v
            self.assertFalse(aat.verify_chain(_rehash(recs))["ok"], f"authority_ref={v!r}")
        for v in junk[:10]:
            recs = self.chain()
            recs[1]["principal"] = v
            self.assertFalse(aat.verify_chain(_rehash(recs))["ok"], repr(v))
        for key in HUMAN:
            recs = self.chain()
            del recs[1]["principal"][key]
            self.assertFalse(aat.verify_chain(_rehash(recs))["ok"], key)
        for t in aat.PRINCIPAL_TYPES:                                       # control: the four types of the draft
            recs = self.chain(principal=dict(HUMAN, principal_type=t))
            self.assertTrue(aat.verify_chain(recs)["ok"], t)

    def test_sequence_numbers(self):
        base = self.chain()
        n = len(base)
        for label, edit in (("gap", lambda r: r[2].__setitem__("sequence_number", 3)),
                            ("repeat", lambda r: r[2].__setitem__("sequence_number", 1)),
                            ("genesis", lambda r: [x.__setitem__("sequence_number", x["sequence_number"] + 1) for x in r]),
                            ("some", lambda r: r[1].pop("sequence_number")),
                            ("bool", lambda r: r[1].__setitem__("sequence_number", True)),
                            ("float", lambda r: r[1].__setitem__("sequence_number", 1.0)),
                            ("text", lambda r: r[1].__setitem__("sequence_number", "1")),
                            ("negative", lambda r: r[0].__setitem__("sequence_number", -1)),
                            ("null", lambda r: r[n - 1].__setitem__("sequence_number", None))):
            recs = copy.deepcopy(base)
            edit(recs)
            res = aat.verify_chain(_rehash(recs))
            self.assertFalse(res["ok"], label)
            self.assertIn("sequence_number", _why(res), label)
        none = copy.deepcopy(base)
        for r in none:
            del r["sequence_number"]
        self.assertTrue(aat.verify_chain(_rehash(none))["ok"])              # OPTIONAL: all or none
        dropped = copy.deepcopy(base)
        del dropped[2]
        res = aat.verify_chain(_rehash(dropped))                            # re-chained after a deletion: the numbers say it
        self.assertFalse(res["ok"])
        self.assertIn("sequence_number", _why(res))

    def test_prior_generation_tail(self):
        tail = {"prev_generation_id": "urn:gen:1", "tail_record_hash": "ab" * 32}
        recs = self.chain()
        recs[0]["prior_generation_tail"] = dict(tail)
        _rehash(recs)
        res = aat.verify_chain(recs)
        self.assertTrue(res["ok"], _why(res))
        self.assertIn("prior_generation_tail recorded, NOT verified", _why(res, "warnings"))
        self.assertTrue(aat.verify_chain(recs, prior_tail_hash="ab" * 32)["ok"])
        self.assertFalse(aat.verify_chain(recs, prior_tail_hash="cd" * 32)["ok"])
        r4 = self.chain()
        r4[0]["prior_generation_tail"] = dict(tail, extra=1)
        self.assertIn("prior_generation_tail carries members the draft does not define (extra", _why(aat.verify_chain(_rehash(r4)), "warnings"))
        for bad in (dict(tail, tail_record_hash="AB" * 32), dict(tail, tail_record_hash="ab"),
                    {"tail_record_hash": "ab" * 32}, dict(tail, prev_generation_id=7), dict(tail, tail_signer_kid=5),
                    dict(tail, tail_signature=5), [], "x", None):
            r2 = self.chain()
            r2[0]["prior_generation_tail"] = bad
            self.assertFalse(aat.verify_chain(_rehash(r2))["ok"], repr(bad))
        r3 = self.chain()
        r3[1]["prior_generation_tail"] = dict(tail)
        self.assertIn("not the genesis", _why(aat.verify_chain(_rehash(r3))))


class TestCompleteness(Base):
    def test_tail(self):
        open_ = self.chain(close=False)
        res = aat.verify_chain(open_)
        self.assertTrue(res["ok"])
        self.assertEqual(res["completeness"], "inconclusive")
        res = aat.verify_chain(open_, require_complete=True)
        self.assertFalse(res["ok"])
        self.assertIn("complete", _why(res))
        closed = aat.verify_chain(self.chain(), require_complete=True)
        self.assertTrue(closed["ok"], _why(closed))
        self.assertEqual(closed["completeness"], "complete")

    def test_anchored_head(self):
        recs = self.chain()
        n = len(recs)
        for count in range(1, n + 1):
            head = {"record_hash": aat.record_hash(recs[count - 1], strict=False), "record_count": count}
            res = aat.verify_chain(recs, anchored_head=head)
            self.assertTrue(res["ok"], f"{count}: {_why(res)}")
            if count > 1:
                short = aat.verify_chain(recs[:count - 1], anchored_head=head)
                self.assertFalse(short["ok"], count)
                draft = aat.verify_chain(recs[:count - 1], anchored_head=head, strict=False)
                self.assertEqual(draft["completeness"], "gaps", count)
                self.assertFalse(aat.verify_chain(recs[:count - 1], anchored_head=head, strict=False, require_complete=True)["ok"])
            wrong = aat.verify_chain(recs, anchored_head=dict(head, record_hash="00" * 32))
            self.assertFalse(wrong["ok"], count)
        for bad in ({}, {"record_hash": "00" * 32}, {"record_count": 1}, {"record_hash": "00" * 32, "record_count": 0},
                    {"record_hash": "00" * 32, "record_count": True}, {"record_hash": "x", "record_count": 1},
                    {"record_hash": "00" * 32, "record_count": 1, "extra": 1}, [], "x"):
            self.assertFalse(aat.verify_chain(recs, anchored_head=bad)["ok"], repr(bad))

    def _with_heartbeats(self, seconds):
        recs = self.chain(close=False)
        recs[0]["action_detail"]["heartbeat_interval_s"] = 10
        for k, s in enumerate(seconds, 1):
            recs[k]["timestamp"] = "2026-12-18T10:%02d:%02d.000Z" % divmod(s, 60)
            recs[k]["action_type"], recs[k]["record_phase"] = "lifecycle", "concurrent"
            recs[k]["action_detail"] = {"event": "heartbeat"}
        recs[0]["timestamp"] = "2026-12-18T10:00:00.000Z"
        return _rehash(recs[:len(seconds) + 1])

    def test_heartbeat_silence(self):
        res = aat.verify_chain(self._with_heartbeats((10, 20, 30)))
        self.assertTrue(res["ok"], _why(res))
        self.assertEqual((res["completeness"], res["gaps"]), ("inconclusive", []))
        for seconds, gaps in (((10, 31, 40), 1), ((21, 42, 63), 3), ((10, 30, 40), 0), ((20, 40, 60), 0)):
            res = aat.verify_chain(self._with_heartbeats(seconds))
            self.assertEqual(len(res["gaps"]), gaps, seconds)                # 2 x the cadence is not yet a silence
            self.assertEqual(res["completeness"], "gaps" if gaps else "inconclusive", seconds)
            self.assertTrue(res["ok"])                                      # evidence of absence, not a broken chain
            self.assertEqual(aat.verify_chain(self._with_heartbeats(seconds), require_complete=True)["ok"], False)
        tight = aat.verify_chain(self._with_heartbeats((10, 30, 40)), heartbeat_tolerance=1.5)
        self.assertEqual(len(tight["gaps"]), 1)
        for bad in (0, -1, True, "10", 1.5, None, []):
            recs = self._with_heartbeats((10, 20, 30))
            recs[0]["action_detail"]["heartbeat_interval_s"] = bad
            self.assertFalse(aat.verify_chain(_rehash(recs))["ok"], repr(bad))

    def test_completeness_statement(self):
        recs = self.chain(close=False)
        st = aat.completeness_statement(recs)
        full = recs + [st]
        res = aat.verify_chain(full)
        self.assertTrue(res["ok"], _why(res))
        self.assertEqual(len(res["completeness_statements"]), 1)
        self.assertEqual(st["action_detail"]["record_count"], len(recs))
        self.assertEqual(aat.completeness_set(st, recs), (len(recs), st["action_detail"]["set_digest"]))
        for label, edit in (("count", lambda d: d.__setitem__("record_count", d["record_count"] - 1)),
                            ("digest", lambda d: d.__setitem__("set_digest", "00" * 32)),
                            ("alg", lambda d: d.__setitem__("set_digest_alg", "md5")),
                            ("scope key", lambda d: d["scope"].__setitem__("zz", 1)),
                            ("scope empty", lambda d: d.__setitem__("scope", {})),
                            ("as_of", lambda d: d.__setitem__("as_of", "yesterday")),
                            ("no count", lambda d: d.pop("record_count")),
                            ("count type", lambda d: d.__setitem__("record_count", "4")),
                            ("count bool", lambda d: d.__setitem__("record_count", True))):
            bad = copy.deepcopy(full)
            edit(bad[-1]["action_detail"])
            res = aat.verify_chain(bad)
            self.assertFalse(res["ok"], label)
        removed = copy.deepcopy(full)                                       # a record of the scope removed, chain rebuilt
        del removed[2]
        for k, r in enumerate(removed):
            r["sequence_number"] = k
        removed[3]["parent_record_id"] = removed[2]["record_id"] if removed[3].get("parent_record_id") else None
        res = aat.verify_chain(_rehash(removed))
        self.assertFalse(res["ok"])
        self.assertIn("completeness statement", _why(res))
        closed = full + [aat.close_record(full)]                            # a record of the same millisecond, chained after it
        res = aat.verify_chain(closed)
        self.assertTrue(res["ok"], _why(res))
        self.assertEqual(closed[-1]["timestamp"], st["action_detail"]["as_of"])
        other = copy.deepcopy(full)                                         # a scope this chain cannot answer: typed, not recomputed
        other[-1]["action_detail"]["scope"] = {"agent_ids": ["urn:agent:x"]}
        res = aat.verify_chain(other)
        self.assertTrue(res["ok"], _why(res))
        self.assertIn("NOT checked here", _why(res, "warnings"))


class TestAttestation(Base):
    def _attested(self, k=2):
        recs = self.chain(close=False)
        recs[k]["platform_attestation"] = {"format": "ear", "result": "eyJhbGciOiJFUzI1NiJ9.e30.c2ln",
                                           "bound_value": recs[k]["prev_hash"]}
        return _rehash(recs), k

    def test_bound_to_the_chain_head(self):
        recs, k = self._attested()
        res = aat.verify_chain(recs)
        self.assertTrue(res["ok"], _why(res))
        self.assertIn("its result is recorded, NOT verified here", _why(res, "warnings"))   # the result itself is not judged here
        for rev in REVS:
            self.assertEqual("platform_attestation" in aat.verify_chain(recs, revision=rev)["unknown_fields"], int(rev) < 8, rev)
        rnd = random.Random(8)
        for bad in ("00" * 32, recs[k - 1]["prev_hash"] or "11" * 32, recs[k]["prev_hash"].upper(), recs[k]["prev_hash"][:-2], None, 5):
            r2 = copy.deepcopy(recs)
            r2[k]["platform_attestation"]["bound_value"] = bad
            res = aat.verify_chain(_rehash(r2))
            self.assertFalse(res["ok"], repr(bad))
            self.assertIn("bound_value", _why(res))
        for key, values in (("format", ("EAR", "tpm", None, 1)), ("result", ("", None, 1, "a b", "a.b", "a.b.c.d")),
                            ("status", ("ok", 1, None)), ("attested_at", ("yesterday", 1, None))):
            for v in values:
                r2 = copy.deepcopy(recs)
                r2[k]["platform_attestation"][key] = v
                self.assertFalse(aat.verify_chain(_rehash(r2))["ok"], f"{key}={v!r}")
        for _ in range(10):                                                  # a name the draft does not define: said, never silent
            name = rnd.choice(NAMES) + "q"
            r2 = copy.deepcopy(recs)
            r2[k]["platform_attestation"][name] = rnd.choice((1, None, "x"))
            self.assertIn("platform_attestation carries members the draft does not define (" + name,
                          _why(aat.verify_chain(_rehash(r2)), "warnings"))
        for s in aat.ATTESTATION_STATUS:
            r2 = copy.deepcopy(recs)
            r2[k]["platform_attestation"].update(status=s, attested_at="2026-12-18T10:00:00.000Z", format="ar4si")
            self.assertTrue(aat.verify_chain(_rehash(r2))["ok"], s)
        for bad in ([], "x", None, 1):
            r2 = copy.deepcopy(recs)
            r2[k]["platform_attestation"] = bad
            self.assertFalse(aat.verify_chain(_rehash(r2))["ok"], repr(bad))


class TestFiles(Base):
    def test_jsonl(self):
        recs = self.chain()
        text = aat.to_jsonl(recs)
        self.assertEqual(aat.from_jsonl(chr(0xFEFF) + text), recs)             # a leading BOM is read over (section 10.1)
        lines = text.split("\n")
        for bad in ("\n" + text, text + "\n", lines[0] + "\n\n" + "\n".join(lines[1:]), text.replace("\n", "\r\n\r\n", 1),
                    lines[0] + "\n \n" + "\n".join(lines[1:])):
            with self.assertRaises(ValueError, msg=repr(bad[:20])):
                aat.from_jsonl(bad)

    def test_csv_action_detail_is_jcs(self):
        import csv
        import io
        recs = self.chain()
        recs[1]["action_detail"]["z"] = chr(0x2192)
        recs[1]["action_detail"]["a"] = 1.0
        rows = list(csv.DictReader(io.StringIO(aat.to_csv(recs))))
        for r, row in zip(recs, rows):
            self.assertEqual(row["action_detail"].encode("utf-8"), aat.jcs(r["action_detail"], strict=False))

    def test_cli_revision(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "c.jsonl")
            old = next(iter(aat.from_omega(self.entries, "1.0", close=True, revision="04").values()))
            with open(p, "w", encoding="utf-8") as f:
                f.write(aat.to_jsonl(old))
            env = dict(os.environ, PYTHONIOENCODING="utf-8")

            def run(*extra):
                r = subprocess.run([sys.executable, "-m", "omega_evidence.interop.aat", "verify", p, *extra],
                                   capture_output=True, cwd=ROOT, env=env, timeout=120)
                return r.returncode, json.loads(r.stdout.decode("utf-8"))
            rc, out = run()
            self.assertEqual((rc, out["ok"], out["revision"]), (0, True, "06"))
            rc, out = run("--revision", "12")
            self.assertEqual((rc == 0, out["ok"], out["revision"]), (False, False, "12"))
            rc, out = run("--require-complete")
            self.assertEqual((rc, out["completeness"]), (0, "complete"))
            head = aat.record_hash(old[-1], strict=False)
            self.assertEqual(run("--anchored-head", "%s:%d" % (head, len(old)))[0], 0)
            self.assertNotEqual(run("--anchored-head", "%s:%d" % (head, len(old) + 1))[0], 0)
            self.assertNotEqual(run("--anchored-head", "%s:%d" % ("00" * 32, len(old)))[0], 0)


class TestEdges(Base):
    """The exact edge of each rule (written from the mutants that survived the first bench)."""

    def test_revision_messages(self):
        recs = self.chain()
        res = aat.verify_chain(recs, revision="x" * 50)
        self.assertEqual(res["problems"][0], {"i": -1, "why": "revision %r is not one of %s" % ("x" * 20, aat.AAT_REVISIONS)})
        for declared, given, said in (("12", "12", False), ("12", "09", True), ("09", "12", True), ("09", "09", False)):
            r2 = copy.deepcopy(recs)
            r2[0]["action_detail"]["draft_revision"] = aat.DRAFT_PREFIX + declared
            res = aat.verify_chain(_rehash(r2), revision=given)
            want = {"i": 0, "why": f"the genesis declares -{declared}; judged by -{given}, as the caller asked"}
            self.assertEqual(want in res["warnings"], said, (declared, given))
            self.assertEqual(res["revision"], given)
        for declared in aat.AAT_REVISIONS:
            r2 = copy.deepcopy(recs)
            r2[0]["action_detail"]["draft_revision"] = aat.DRAFT_PREFIX + declared
            res = aat.verify_chain(_rehash(r2))
            self.assertEqual(res["revision"], declared)
            told = [w for w in res["warnings"] if w["why"].startswith(f"judged by -{declared}, the revision the genesis declares")]
            self.assertEqual(told, [{"i": 0, "why": told[0]["why"]}] if declared != "12" else [], declared)
        bad = copy.deepcopy(recs)
        bad[0]["action_detail"]["draft_revision"] = "y" * 200
        res = aat.verify_chain(_rehash(bad))
        hit = [p for p in res["problems"] if "draft_revision" in p["why"]]
        self.assertEqual([p["i"] for p in hit], [0])
        self.assertIn(repr("y" * 80) + ":", hit[0]["why"])
        self.assertIn(aat.DRAFT_PREFIX + "04 ... -12", hit[0]["why"])
        old = next(iter(aat.from_omega(self.entries, "1.0", close=True, revision="04").values()))
        inferred = [w for w in aat.verify_chain(old)["warnings"] if "no record carries principal" in w["why"]]
        self.assertEqual([w["i"] for w in inferred], [-1])

    def test_not_a_chain(self):
        for bad in ([], [1], ["x", {}], [None], [[]], [{}], {}, None, "x", 5):
            res = aat.verify_chain(bad)
            self.assertFalse(res["ok"], repr(bad))
            self.assertTrue(res["problems"], repr(bad))
        res = aat.verify_chain("x")
        self.assertEqual([res[k] for k in ("records", "signatures_verified", "hybrid_verified", "tombstones", "principal_not_recorded")], [0] * 5)
        self.assertEqual((res["revision"], res["completeness"], res["merkle"]), (None, "inconclusive", "absent"))

    def test_numbers_at_the_edge_of_the_profile(self):
        lim = 2 ** 53 - 1
        for value, problem, named in ((lim, False, False), (-lim, False, False), (lim + 1, True, False), (-lim - 1, True, False),
                                      (1.0, False, False), (0.0, False, False), (float(lim), False, False), (-2.0, False, False),
                                      (0.5, False, True), (-0.0, False, True), (1e300, False, True), (float(lim + 1), False, True),
                                      (True, False, False), (1e-7, False, True)):
            recs = self.chain()
            recs[1]["action_detail"]["v"] = value
            try:
                _rehash(recs)
            except ValueError:
                pass
            res = aat.verify_chain(recs)
            why, warn = _why(res), _why(res, "warnings")
            self.assertEqual("numeric profile" in why, problem, repr(value))
            self.assertEqual("number(s) outside the JCS numeric profile" in warn and "/action_detail/v" in warn, named, repr(value))

    def test_sig_alg_is_of_the_list(self):
        for alg in ("RS256", "es256", "", "EdDSA", "ML-DSA-44", 5, None, ["ES256"]):
            recs = self.chain()
            recs[1]["sig_alg"] = alg
            res = aat.verify_chain(_rehash(recs))
            self.assertFalse(res["ok"], repr(alg))
            self.assertIn("sig_alg", _why(res), repr(alg))

    def test_fields_start_at_their_revision(self):
        tail = {"prev_generation_id": "urn:gen:1", "tail_record_hash": "ab" * 32}
        recs = self.chain()
        recs[1]["prior_generation_tail"] = tail
        self.since(_rehash(recs), 5, "prior_generation_tail on a record that is not the genesis")
        recs = self.chain()
        recs[2]["sequence_number"] = 7
        self.since(_rehash(recs), 5, "sequence_number is not 2")
        recs = self.chain(close=False)
        recs[2]["platform_attestation"] = {"format": "ear", "result": "abc", "bound_value": "00" * 32}
        self.since(_rehash(recs), 8, "platform_attestation.bound_value is not")
        recs = self.chain()
        recs[0]["action_detail"]["recording_mode"] = "hardware-attested"
        _rehash(recs)
        for rev in REVS:
            why = _why(aat.verify_chain(copy.deepcopy(recs), revision=rev))       # before -08 no such mode, from -08 it needs an attestation
            self.assertEqual("genesis recording_mode must be" in why, int(rev) < 8, rev)
            self.assertEqual("hardware-attested without any platform_attestation" in why, int(rev) >= 8, rev)

    def test_a_tombstone_keeps_what_the_revision_requires(self):
        recs = self.chain(private_key_pem=self.priv)
        t = aat.tombstone(recs[2], "erasure request", "2026-12-18T12:00:00.000Z", key=self.priv)
        self.assertEqual((t["principal"], t["sequence_number"]), (recs[2]["principal"], 2))
        recs[2] = t
        res = aat.verify_chain(recs, pubkey_pem=self.pub)
        self.assertEqual(res["tombstones"], 1)
        self.assertNotIn("principal", _why(res))
        self.assertNotIn("sequence_number", _why(res))


class TestCustodian(Base):
    """completeness_set: what a custodian's records say for a scope, against a recomputation written here."""

    def _records(self):
        out = []
        for a in ("urn:agent:a", "urn:agent:b"):
            for sid in ("s1", "s2"):
                prev = None
                for k in range(4):
                    r = {"record_id": f"{a}-{sid}-{k}", "agent_id": a, "session_id": sid, "n": k,
                         "timestamp": "2026-12-18T10:00:%02d.000Z" % (k * 10), "prev_hash": prev}
                    prev = aat.record_hash(r, strict=False)
                    out.append(r)
        return out

    def _expected(self, recs, keep):
        inside = sorted((r for r in recs if keep(r)), key=lambda r: (r["timestamp"], r["prev_hash"] or "", aat.leaf_hash(r, strict=False)))
        leaves = [aat.leaf_hash(r, strict=False) for r in inside]
        import hashlib
        return len(inside), (aat.merkle_root(leaves).hex() if leaves else hashlib.sha256(b"").hexdigest())

    def test_scopes(self):
        recs = self._records()
        rnd = random.Random(85)
        T = "2026-12-18T10:00:%02d.000Z"
        for _ in range(200):
            scope, tests = {}, []
            if rnd.random() < 0.5:
                ids = rnd.sample(["urn:agent:a", "urn:agent:b", "urn:agent:c"], rnd.randint(1, 2))
                scope["agent_ids"] = ids
                tests.append(lambda r, ids=ids: r["agent_id"] in ids)
            if rnd.random() < 0.5:
                sids = rnd.sample(["s1", "s2", "s3"], rnd.randint(1, 2))
                scope["session_ids"] = sids
                tests.append(lambda r, sids=sids: r["session_id"] in sids)
            if rnd.random() < 0.5 or not scope:
                lo = T % rnd.choice((0, 5, 10, 20))
                scope["from"] = lo
                tests.append(lambda r, lo=lo: r["timestamp"] >= lo)
            if rnd.random() < 0.5:
                hi = T % rnd.choice((0, 10, 15, 30))
                scope["to"] = hi
                tests.append(lambda r, hi=hi: r["timestamp"] <= hi)
            as_of = T % rnd.choice((0, 10, 19, 20, 30, 40))
            st = {"record_id": "st", "agent_id": "urn:agent:a", "session_id": "s1", "timestamp": T % 50,
                  "action_detail": {"event": "completeness_statement", "scope": scope, "as_of": as_of, "record_count": 0,
                                    "set_digest": "0" * 64}}
            shuffled = recs + [st]
            rnd.shuffle(shuffled)
            want = self._expected(recs, lambda r: r["timestamp"] <= as_of and all(t(r) for t in tests))
            self.assertEqual(aat.completeness_set(st, shuffled), want, (scope, as_of))
            twin = dict(recs[0])                                              # a record with the statement's own id is the statement
            twin["record_id"] = "st"
            self.assertEqual(aat.completeness_set(st, shuffled + [twin, 5, None]), want)
        counts = {aat.completeness_set({"record_id": "st", "action_detail": {"scope": {"from": T % 0}, "as_of": T % s, "record_count": 0,
                                                                              "set_digest": "0" * 64}}, recs)[0] for s in (0, 10, 30)}
        self.assertEqual(counts, {4, 8, 16})                                  # the bench saw different sets

    def test_a_statement_that_is_not_well_formed(self):
        good = {"scope": {"session_ids": ["s1"]}, "as_of": "2026-12-18T10:00:00.000Z", "record_count": 0, "set_digest": "0" * 64}
        self.assertEqual(aat.completeness_set({"action_detail": good}, [])[0], 0)
        for edit in ({"scope": {"session_ids": []}}, {"scope": {"session_ids": [""]}}, {"scope": {"session_ids": ["s", 1]}},
                     {"scope": {"session_ids": "s1"}}, {"scope": {"agent_ids": []}}, {"scope": {"agent_ids": [None]}},
                     {"scope": {"from": "x"}}, {"scope": {"from": 5}}, {"scope": {"to": "2026-13-45T10:00:00Z"}}, {"scope": {"to": None}},
                     {"scope": {"y" * 60: 1}}, {"scope": []}, {"scope": {}}, {"as_of": 5}, {"as_of": "x"}, {"as_of": None},
                     {"record_count": -1}, {"record_count": 1.0}, {"set_digest": "0" * 63}, {"set_digest_alg": "sha-512-merkle"}):
            with self.assertRaises(ValueError, msg=str(edit)) as cm:
                aat.completeness_set({"action_detail": dict(good, **edit)}, [])
            if "y" * 60 in str(edit):
                self.assertIn(repr("y" * 40) + " is not one the draft defines", str(cm.exception))
        for bad in (None, 5, {}, {"action_detail": 5}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                aat.completeness_set(bad, [])
        self.assertEqual(aat.completeness_set({"action_detail": dict(good, set_digest_alg="sha-256-merkle")}, [])[0], 0)

    def test_the_statement_is_not_backdated(self):
        recs = self.chain(close=False)
        last = recs[-1]["timestamp"]
        later = "2027-01-01T00:00:00.000Z"
        for kw in ({"timestamp": "2020-01-01T00:00:00.000Z"}, {"as_of": later}, {"as_of": later, "timestamp": last}):
            with self.assertRaises(ValueError, msg=str(kw)):
                aat.completeness_statement(recs, **kw)
        ok = aat.completeness_statement(recs, as_of=last, timestamp=later)
        self.assertEqual((ok["timestamp"], ok["action_detail"]["as_of"], ok["action_detail"]["record_count"]), (later, last, len(recs)))
        self.assertEqual(ok["sequence_number"], len(recs))
        self.assertEqual(ok["principal"], recs[-1]["principal"])
        for bad in ([], [5], [{"timestamp": 5, "record_id": "x"}], [{"timestamp": last}], recs + [None]):
            with self.assertRaises(ValueError, msg=repr(bad)[:60]):
                aat.completeness_statement(bad)

    def test_parameters_of_the_check(self):
        recs = self.chain()
        for bad in (True, 0.5, 0, float("inf"), float("nan"), "2", None, -3):
            res = aat.verify_chain(recs, heartbeat_tolerance=bad)
            self.assertIn({"i": -1, "why": "heartbeat_tolerance must be a finite number >= 1"}, res["problems"], repr(bad))
        for good in (1, 1.0, 2, 100.5):
            self.assertTrue(aat.verify_chain(recs, heartbeat_tolerance=good)["ok"], good)
        for bad in ("AB" * 32, "ab" * 31, 5, b"x", ""):
            res = aat.verify_chain(recs, prior_tail_hash=bad)
            self.assertIn({"i": -1, "why": "prior_tail_hash must be a 64-character lowercase hex string"}, res["problems"], repr(bad))

    def test_tail_and_names_in_the_messages(self):
        tail = {"prev_generation_id": "urn:gen:1", "tail_record_hash": "ab" * 32}
        for kid, ok in (("A" * 43, True), ("A" * 42, False), ("A" * 44, False), ("=" * 43, False)):
            recs = self.chain()
            recs[0]["prior_generation_tail"] = dict(tail, tail_signer_kid=kid)
            self.assertEqual(aat.verify_chain(_rehash(recs))["ok"], ok, kid)
        for sig, said in ((None, False), ("c2ln", True)):
            recs = self.chain()
            recs[0]["prior_generation_tail"] = dict(tail) if sig is None else dict(tail, tail_signature=sig)
            warn = _why(aat.verify_chain(_rehash(recs)), "warnings")
            self.assertEqual("tail_signature recorded, NOT verified" in warn, said)
        names = ["m%02d" % k for k in range(8)]
        for field, base in (("principal", HUMAN), ("prior_generation_tail", tail)):
            recs = self.chain()
            recs[0][field] = dict(base, **{n: 1 for n in names})
            warn = _why(aat.verify_chain(_rehash(recs)), "warnings")
            self.assertIn(f"{field} carries members the draft does not define (m00, m01, m02, m03, m04):", warn)
        recs = self.chain()
        long = "z" * 100
        recs[1][long] = 1
        self.assertEqual(aat.verify_chain(_rehash(recs))["unknown_fields"], ["z" * 60])
        recs = self.chain()
        for k in range(7):
            recs[1]["action_detail"]["f%d" % k] = k + 0.5
        warn = _why(aat.verify_chain(_rehash(recs)), "warnings")
        self.assertIn("/action_detail/f4 (+2 more)", warn)
        recs = self.chain()
        for k in range(5):
            recs[1]["action_detail"]["f%d" % k] = k + 0.5
        warn = _why(aat.verify_chain(_rehash(recs)), "warnings")
        self.assertIn("/action_detail/f4", warn)
        self.assertNotIn("more)", warn)


class TestBatches(Base):
    """check_batches (section 6.3 step 8 without an anchor): an epoch whole in the records, one root, every proof."""

    def _batched(self, n=None, proofs=True):
        recs = self.chain(close=False)
        n = len(recs) if n is None else n
        leaves = [aat.leaf_hash(r) for r in recs[:n]]
        root, paths = aat.merkle_root(leaves).hex(), aat.audit_paths(leaves)
        for k in range(n):
            recs[k]["batch"] = {"epoch_id": "8f5ad8b4-6a3e-4c43-9a51-5b8a2b1f6c11", "merkle_root": root, "leaf_index": k}
            if proofs:
                recs[k]["batch"]["inclusion_proof"] = paths[k]
        return recs

    def test_states(self):
        self.assertEqual(aat.check_batches(self.chain()), {"state": "absent", "problems": []})
        for n in (1, 2, 3, 4):
            for proofs in (True, False):
                recs = self._batched(n, proofs)
                self.assertEqual(aat.check_batches(recs), {"state": "pass", "problems": []}, (n, proofs))
                res = aat.verify_chain(recs)
                self.assertEqual((res["ok"], res["merkle"]), (True, "pass"), _why(res))
        self.assertEqual(aat.verify_chain(self.chain())["merkle"], "absent")

    def test_what_fails(self):
        step = {"hash": "00" * 32, "side": "left"}
        cases = (
            ("another root on one record", lambda r: r[1]["batch"].__setitem__("merkle_root", "11" * 32), 1, "two merkle_root values for one epoch_id"),
            ("an index twice", lambda r: r[2]["batch"].__setitem__("leaf_index", 1), 2, "leaf_index 1 twice in one epoch"),
            ("a leaf missing", lambda r: r[1].pop("batch"), 0, "epoch not whole in these records (leaf_index values are not 0 ... 2)"),
            ("a record altered after the batch", lambda r: r[1].__setitem__("outcome", "failure"), 0, "do not rebuild its merkle_root"),
            ("the proof of another leaf", lambda r: r[1]["batch"].__setitem__("inclusion_proof", r[2]["batch"]["inclusion_proof"]), 1, "batch: inclusion proof"),
            ("a proof with a wrong hash", lambda r: r[2]["batch"]["inclusion_proof"][0].__setitem__("hash", "22" * 32), 2, "does not lead to merkle_root"),
            ("a proof of 65 steps", lambda r: r[0]["batch"].__setitem__("inclusion_proof", [dict(step)] * 65), 0, "inclusion_proof malformed"),
            ("a proof that is not a list", lambda r: r[0]["batch"].__setitem__("inclusion_proof", "x"), 0, "inclusion_proof malformed"),
            ("a step that is not an object", lambda r: r[0]["batch"].__setitem__("inclusion_proof", ["x"]), 0, "inclusion_proof malformed"),
            ("a step without a side", lambda r: r[0]["batch"].__setitem__("inclusion_proof", [{"hash": "00" * 32}]), 0, "inclusion_proof malformed"),
            ("a step with another side", lambda r: r[0]["batch"].__setitem__("inclusion_proof", [{"hash": "00" * 32, "side": "up"}]), 0, "inclusion_proof malformed"),
            ("a step with a short hash", lambda r: r[0]["batch"].__setitem__("inclusion_proof", [{"hash": "00", "side": "left"}]), 0, "inclusion_proof malformed"),
            ("a batch that is not an object", lambda r: r[3].__setitem__("batch", "x"), 3, "batch malformed"),
            ("no epoch_id", lambda r: r[3]["batch"].pop("epoch_id"), 3, "batch malformed"),
            ("an epoch_id that is not a string", lambda r: r[3]["batch"].__setitem__("epoch_id", 5), 3, "batch malformed"),
            ("a root that is not hex", lambda r: r[3]["batch"].__setitem__("merkle_root", "x"), 3, "batch malformed"),
            ("an index that is true", lambda r: r[1]["batch"].__setitem__("leaf_index", True), 1, "batch malformed"),
            ("an index below zero", lambda r: r[1]["batch"].__setitem__("leaf_index", -1), 1, "batch malformed"),
            ("an index that is text", lambda r: r[1]["batch"].__setitem__("leaf_index", "1"), 1, "batch malformed"),
        )
        for label, edit, where, needle in cases:
            recs = self._batched()
            edit(recs)
            out = aat.check_batches(recs)
            self.assertEqual(out["state"], "fail", label)
            self.assertTrue(any(p["i"] == where and needle in p["why"] for p in out["problems"]), (label, out["problems"]))
        recs = self._batched()                                               # a proof of 64 steps is read (and does not lead to the root)
        recs[0]["batch"]["inclusion_proof"] = [dict(step)] * 64
        self.assertIn("does not lead to merkle_root", aat.check_batches(recs)["problems"][0]["why"])
        two = self._batched(2)                                               # a second epoch, whole: both are checked
        rest = [aat.leaf_hash(r) for r in two[2:]]
        for k, r in enumerate(two[2:]):
            r["batch"] = {"epoch_id": "9f5ad8b4-6a3e-4c43-9a51-5b8a2b1f6c12", "merkle_root": aat.merkle_root(rest).hex(), "leaf_index": k}
        self.assertEqual(aat.check_batches(two)["state"], "pass")
        two[3]["batch"]["merkle_root"] = "33" * 32
        self.assertEqual(aat.check_batches(two)["state"], "fail")
        self.assertEqual(aat.check_batches([5, None, {"batch": None}]), {"state": "absent", "problems": []})


class TestVerdict(Base):
    """Where a problem is put (the index of the record) and what the verdict says, branch by branch."""

    def _at(self, res, needle, kind="problems"):
        return [p["i"] for p in res[kind] if needle in p["why"]]

    def test_anchored_head_index_and_tail(self):
        recs = self.chain()
        n = len(recs)
        hashes = [aat.record_hash(r, strict=False) for r in recs]
        for count in range(1, n + 1):
            res = aat.verify_chain(recs, anchored_head={"record_hash": hashes[count - 1], "record_count": count})
            self.assertEqual(res["close_summary_protected"], count == n, count)      # protected only when the head IS the close record
            self.assertEqual(bool(self._at(res, "summary fields are NOT integrity-protected", "warnings")), count != n, count)
            wrong = aat.verify_chain(recs, anchored_head={"record_hash": hashes[count - 1][::-1], "record_count": count})
            self.assertEqual(self._at(wrong, "does not hash to the anchored head"), [count - 1])
            self.assertFalse(wrong["close_summary_protected"])
            if count < n:                                                         # the head of another position is not this one
                other = aat.verify_chain(recs, anchored_head={"record_hash": hashes[count], "record_count": count})
                self.assertEqual(self._at(other, "does not hash to the anchored head"), [count - 1])
        short = aat.verify_chain(recs[:2], anchored_head={"record_hash": hashes[3], "record_count": 4})
        self.assertEqual(self._at(short, "the chain has 2 records, the anchored head fixed 4"), [-1])
        self.assertEqual(self._at(aat.verify_chain(recs, anchored_head={}), "anchored_head must be"), [-1])
        junk = recs[:1] + [5] + recs[2:]
        self.assertEqual(self._at(aat.verify_chain(junk, anchored_head={"record_hash": hashes[1], "record_count": 2}), "does not hash to the anchored head"), [1])

    def test_where_the_tail_problems_are_put(self):
        recs = self.chain(close=False)
        res = aat.verify_chain(recs, require_complete=True)
        self.assertEqual(self._at(res, "completeness is inconclusive, and a complete session was required"), [len(recs) - 1])
        closed = self.chain()
        self.assertEqual(self._at(aat.verify_chain(closed), "summary fields are NOT integrity-protected", "warnings"), [len(closed) - 1])
        self.assertEqual(self._at(aat.verify_chain(closed, pubkey_pem=b"not a key"), "keys rejected"), [-1])
        recs = self.chain()
        recs[0]["action_detail"]["recording_mode"] = "hardware-attested"
        res = aat.verify_chain(_rehash(recs))
        self.assertEqual(self._at(res, "hardware-attested without any platform_attestation"), [0])
        recs = self.chain()
        recs[0]["action_detail"]["heartbeat_interval_s"] = 0
        self.assertEqual(self._at(aat.verify_chain(_rehash(recs)), "heartbeat_interval_s must be a positive integer"), [0])
        recs = self.chain()
        recs[0]["action_detail"]["heartbeat_interval_s"] = 1
        self.assertEqual(self._at(aat.verify_chain(_rehash(recs)), "heartbeat_interval_s must be a positive integer"), [])

    def test_recording_mode_names_what_the_revision_allows(self):
        for mode in ("hardware-attested", "elsewhere"):
            recs = self.chain()
            recs[0]["action_detail"]["recording_mode"] = mode
            _rehash(recs)
            for rev in REVS:
                why = _why(aat.verify_chain(copy.deepcopy(recs), revision=rev))
                self.assertEqual("genesis recording_mode must be self or independent" in why, mode == "elsewhere" or int(rev) < 8, (mode, rev))
                if mode == "elsewhere":
                    self.assertEqual("or hardware-attested (§5.4)" in why, int(rev) >= 8, rev)

    def test_heartbeat_without_a_declared_interval(self):
        recs = self.chain(close=False)
        recs[2]["action_type"], recs[2]["record_phase"], recs[2]["action_detail"] = "lifecycle", "concurrent", {"event": "heartbeat"}
        _rehash(recs)
        for rev in REVS:
            res = aat.verify_chain(copy.deepcopy(recs), revision=rev)
            self.assertEqual(self._at(res, "declares no heartbeat_interval_s", "warnings"), [2] if int(rev) >= 5 else [], rev)
        recs[0]["action_detail"]["heartbeat_interval_s"] = 3600
        self.assertEqual(self._at(aat.verify_chain(_rehash(recs)), "declares no heartbeat_interval_s", "warnings"), [])
        plain = self.chain(close=False)                                       # no heartbeat record: nothing to say
        self.assertEqual(self._at(aat.verify_chain(plain), "declares no heartbeat_interval_s", "warnings"), [])

    def test_statement_verdict(self):
        recs = self.chain(close=False)
        st = aat.completeness_statement(recs)
        good = aat.verify_chain(recs + [st])
        self.assertEqual(good["completeness_statements"], [{"i": len(recs), "checked": True, "ok": True, "record_count": len(recs)}])
        self.assertTrue(good["ok"], _why(good))
        for rev in REVS:                                                      # before -11 the event is not one of the revision
            res = aat.verify_chain(copy.deepcopy(recs + [st]), revision=rev)
            self.assertEqual(bool(res["completeness_statements"]), int(rev) >= 11, rev)
        less = copy.deepcopy(st)
        less["action_detail"]["record_count"] -= 1
        res = aat.verify_chain(recs + [less])
        self.assertEqual(res["completeness_statements"][0]["ok"], False)
        why = _why(res)
        self.assertIn(f"{len(recs)} in scope at as_of, it claims {len(recs) - 1} (§8.5", why)
        self.assertNotIn("the set digest differs", why)
        other = copy.deepcopy(st)
        other["action_detail"]["set_digest"] = "44" * 32
        why = _why(aat.verify_chain(recs + [other]))
        self.assertIn(f"it claims {len(recs)}, and the set digest differs (§8.5", why)
        wide = copy.deepcopy(st)
        wide["action_detail"]["scope"] = {"agent_ids": [recs[0]["agent_id"]]}
        res = aat.verify_chain(recs + [wide])
        self.assertEqual(res["completeness_statements"], [{"i": len(recs), "checked": False, "ok": None}])

    def test_l2_recorded_by_the_agent_itself(self):
        with self.assertRaises(ValueError):                                   # the export does not write one
            self.chain(trust_level="L2")
        recs = self.chain()
        for r in recs:
            r["trust_level"] = "L2"
        _rehash(recs)
        for rev in REVS:
            res = aat.verify_chain(copy.deepcopy(recs), revision=rev)
            self.assertEqual(self._at(res, "§5.2 MUST since -10"), [0] if int(rev) >= 10 else [], rev)        # once, on the first
            self.assertEqual(self._at(res, "§5.2 SHOULD: independent recording", "warnings"), [] if int(rev) >= 10 else [0], rev)
        low = self.chain()
        res = aat.verify_chain(low, revision="09")
        self.assertEqual(self._at(res, "§5.2 SHOULD", "warnings") + self._at(res, "§5.2 MUST"), [])
        mixed = self.chain()                                                  # L0 genesis, one L2 record later: named where it is
        mixed[2]["trust_level"] = "L2"
        _rehash(mixed)
        self.assertEqual(self._at(aat.verify_chain(mixed), "§5.2 MUST since -10"), [2])
        self.assertEqual(self._at(aat.verify_chain(copy.deepcopy(mixed), revision="09"), "§5.2 SHOULD", "warnings"), [])
        ind = self.chain(trust_level="L2", recording_component="urn:recorder:1", private_key_pem=self.priv)
        res = aat.verify_chain(ind, pubkey_pem=self.pub)
        self.assertTrue(res["ok"], _why(res))
        self.assertEqual(self._at(res, "§5.2 MUST") + self._at(res, "§5.2 SHOULD", "warnings"), [], _why(res))

    def test_downgraded_at_l2(self):
        recs = self.chain()
        for r in recs:
            r["trust_level"] = "L2"
        recs[1]["trust_assignment"] = dict(recs[1].get("trust_assignment") or {"assigned_by": "urn:policy:1", "assigned_at": recs[1]["timestamp"]}, downgraded=True)
        _rehash(recs)
        needle = "downgraded true on an L2+ record"
        for rev in REVS:
            res = aat.verify_chain(copy.deepcopy(recs), revision=rev)
            self.assertEqual(self._at(res, needle), [1] if int(rev) >= 7 else [], (rev, _why(res)))
            self.assertEqual(self._at(res, needle, "warnings"), [] if int(rev) >= 7 else [1], rev)

    def test_own_key_tombstone(self):
        recs = self.chain(private_key_pem=self.priv)
        kid = recs[1]["signature"]["kid"] if isinstance(recs[1].get("signature"), dict) else recs[1].get("kid")
        recs[2] = aat.tombstone(recs[2], "erasure request", "2026-12-18T12:00:00.000Z", key=self.priv)
        needle = "tombstone signed by the agent's own key"
        for rev in REVS:
            if int(rev) < 7:
                continue                                                      # the -12 export has a principal: judged from -07 on
            res = aat.verify_chain(copy.deepcopy(recs), pubkey_pem=self.pub, agent_kid=kid, revision=rev)
            self.assertEqual(self._at(res, needle, "warnings"), [2], (rev, _why(res, "warnings")))
        old = next(iter(aat.from_omega(self.entries, "1.2.3", close=True, private_key_pem=self.priv, revision="04").values()))
        old = copy.deepcopy(old)
        old[2] = aat.tombstone(old[2], "erasure request", "2026-12-18T12:00:00.000Z", key=self.priv)
        for rev, said in (("04", False), ("05", False), ("06", True)):
            res = aat.verify_chain(copy.deepcopy(old), pubkey_pem=self.pub, agent_kid=kid, revision=rev)
            self.assertEqual(bool(self._at(res, needle, "warnings")), said, (rev, _why(res, "warnings")))


class TestSignatures(Base):
    """A signature that is not one is refused whatever the reading; the hybrid's classical half by the reading declared."""

    def _ed(self):
        import base64
        idt = signing.Identity("aat12", seed=bytes(range(32)))
        recs = self.chain(close=False)
        for k, r in enumerate(recs):
            if k:
                r["prev_hash"] = aat.record_hash(recs[k - 1], strict=False)
            recs[k] = aat.sign_record(r, idt)
        raw = base64.b64decode(idt.public_key_b64)
        return recs, {aat.ed25519_thumbprint(raw): raw}

    def test_ed25519_signature_that_is_not_one(self):
        recs, keys = self._ed()
        last = recs[-1]["signature"]
        raw = aat._b64u_dec(last)
        import base64
        enc = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()      # noqa: E731
        for bad, needle in ((enc(raw[:63]), "not 64 bytes"), (enc(raw + b"\0"), "not 64 bytes"), (enc(b""), ""), ("!!", ""),
                            (enc(bytes(64)), "verification failed"), (enc(raw[:-1] + bytes([raw[-1] ^ 1])), "verification failed"),
                            (5, "signature is not a string"), (None, "signature is not a string")):
            r2 = copy.deepcopy(recs)
            r2[-1]["signature"] = bad
            for strict in (True, False):
                res = aat.verify_chain(copy.deepcopy(r2), keys=keys, strict=strict)
                self.assertFalse(res["ok"], repr(bad))
                self.assertEqual(res["signatures_verified"], len(recs) - 1, repr(bad))
                self.assertIn(needle, _why(res))

    def test_keys_that_are_not_keys(self):
        recs, keys = self._ed()
        kid, raw = next(iter(keys.items()))
        for bad in (raw[:31], raw + b"\0", b"", 5, None, [raw], raw[:16]):
            res = aat.verify_chain(copy.deepcopy(recs), keys={kid: bad})
            self.assertEqual((res["ok"], res["keys_rejected"], res["signatures_verified"]), (False, [kid], 0), repr(bad))
        res = aat.verify_chain(copy.deepcopy(recs), keys={"A" * 43: raw})       # a key under another name is not that key
        self.assertEqual((res["ok"], res["keys_rejected"]), (False, ["A" * 43]))
        for alg in ("EdDSA", "ed25519", "", None, 5, ["Ed25519"]):
            r2 = copy.deepcopy(recs)
            r2[1]["sig_alg"] = alg
            res = aat.verify_chain(r2, keys=keys)
            self.assertFalse(res["ok"], repr(alg))
            self.assertIn("sig_alg", _why(res))

    def test_hybrid_classical_half(self):
        from omega_evidence.pqbackends import mldsa
        if not mldsa.available():
            if os.environ.get("OE_REQUIRE_MLDSA") == "1":
                self.fail("ML-DSA-65 is required here and is not available")
            self.skipTest("ML-DSA-65 not available (cryptography >= 48)")
        import base64
        with tempfile.TemporaryDirectory() as tmp:
            kp = mldsa.MlDsaFileSigner.keygen(os.path.join(tmp, "pq.key"))
            signer = mldsa.MlDsaFileSigner(os.path.join(tmp, "pq.key"))
            pq_raw = base64.b64decode(kp["public_key_b64"])
            keys = {aat.mldsa65_thumbprint(pq_raw): pq_raw, aat.p256_thumbprint(self.pub): self.pub}
            hy = self.chain(private_key_pem=self.priv, pq_signer=signer)
        n = len(hy)
        good = aat.verify_chain(copy.deepcopy(hy), keys=keys)
        self.assertEqual((good["ok"], good["signatures_verified"], good["hybrid_verified"]), (True, n, n), _why(good))
        for bad in (hy[2]["signature_classical"], 5, None, "", "!!"):          # another record's, and things that are not signatures
            r2 = copy.deepcopy(hy)
            r2[-1]["signature_classical"] = bad                              # the last record: no prev_hash depends on it
            strict = aat.verify_chain(copy.deepcopy(r2), keys=keys)
            self.assertEqual((strict["ok"], strict["signatures_verified"], strict["hybrid_verified"]), (False, n - 1, n - 1), repr(bad))
            self.assertIn("hybrid: ", _why(strict))
            draft = aat.verify_chain(copy.deepcopy(r2), keys=keys, strict=False)   # the draft's MAY: said, counted as not hybrid
            self.assertEqual((draft["ok"], draft["signatures_verified"], draft["hybrid_verified"]), (True, n, n - 1), repr(bad) + _why(draft))
            self.assertIn("signature_classical NOT valid", _why(draft, "warnings"))
        r2 = copy.deepcopy(hy)                                                # the post-quantum half fails in both readings
        r2[1]["outcome"] = "failure"
        for strict in (True, False):
            self.assertFalse(aat.verify_chain(copy.deepcopy(r2), keys=keys, strict=strict)["ok"])
        only_pq = {k: v for k, v in keys.items() if v is pq_raw}
        self.assertFalse(aat.verify_chain(copy.deepcopy(hy), keys=only_pq)["ok"])
        res = aat.verify_chain(copy.deepcopy(hy), keys=only_pq, strict=False)
        self.assertEqual((res["ok"], res["hybrid_verified"]), (True, 0), _why(res))


class TestMessages(Base):
    """What the verdict says in its warnings, and what the command says of the file."""

    def test_unknown_top_level_names_are_listed_ten_at_most(self):
        for count in (1, 10, 11, 14):
            recs = self.chain()
            for k in range(count):
                recs[1]["zz%02d" % k] = 1
            res = aat.verify_chain(_rehash(recs))
            w = [x for x in res["warnings"] if "top-level member(s) this revision of the draft (-12) does not define" in x["why"]]
            self.assertEqual([x["i"] for x in w], [-1], count)
            self.assertIn(", ".join("zz%02d" % k for k in range(min(count, 10))), w[0]["why"])
            self.assertEqual("zz10" in w[0]["why"], False)
            self.assertEqual(f"(+{count - 10} more)" in w[0]["why"], count > 10, count)
            self.assertEqual("more)" in w[0]["why"], count > 10, count)

    def test_principal_not_recorded_is_said_once(self):
        old = next(iter(aat.from_omega(self.entries, "1.2.3", close=True, revision="04").values()))
        needle = "principal not recorded on"
        for rev, said in (("04", True), ("06", True), ("07", False)):
            res = aat.verify_chain(copy.deepcopy(old), revision=rev)
            w = [x for x in res["warnings"] if needle in x["why"]]
            self.assertEqual([x["i"] for x in w], [-1] if said else [], rev)
            if said:
                self.assertIn(f"on {len(old)} record(s)", w[0]["why"])
        inferred = aat.verify_chain(copy.deepcopy(old))                       # inferred -06: the basis already says it
        self.assertEqual([x for x in inferred["warnings"] if needle in x["why"]], [])
        self.assertIn("06 (inferred", inferred["revision_basis"])
        new = self.chain()
        self.assertEqual([x for x in aat.verify_chain(new, revision="06")["warnings"] if needle in x["why"]], [])

    def test_hardware_attested_with_its_attestation(self):
        recs = self.chain(close=False)
        recs[0]["action_detail"]["recording_mode"] = "hardware-attested"
        _rehash(recs)
        recs[2]["platform_attestation"] = {"format": "ear", "result": "eyJhbGciOiJFUzI1NiJ9.e30.c2ln", "bound_value": recs[2]["prev_hash"]}
        _rehash(recs)
        for rev in REVS:
            why = _why(aat.verify_chain(copy.deepcopy(recs), revision=rev))
            self.assertNotIn("without any platform_attestation", why, rev)
            self.assertEqual("genesis recording_mode must be" in why, int(rev) < 8, rev)
        for r in recs:                                                        # at L2: the mode satisfies independent recording from -08
            r["trust_level"] = "L2"
        _rehash(recs)
        recs[2]["platform_attestation"]["bound_value"] = recs[2]["prev_hash"]
        _rehash(recs)
        for rev in ("08", "09"):
            res = aat.verify_chain(copy.deepcopy(recs), revision=rev)
            self.assertNotIn("§5.2 SHOULD", _why(res, "warnings"), rev)

    def test_heartbeat_fields_start_at_05(self):
        recs = self.chain(close=False)
        recs[0]["action_detail"]["heartbeat_interval_s"] = "soon"
        _rehash(recs)
        for rev in REVS:
            why = _why(aat.verify_chain(copy.deepcopy(recs), revision=rev))
            self.assertEqual("heartbeat_interval_s must be a positive integer" in why, int(rev) >= 5, rev)

    def test_batch_problems_are_five_at_most_in_the_verdict(self):
        recs = self.chain()
        for k, r in enumerate(recs):
            r["batch"] = {"epoch_id": "8f5ad8b4-6a3e-4c43-9a51-5b8a2b1f6c11", "merkle_root": "%064x" % k, "leaf_index": 0}
        res = aat.verify_chain(recs, strict=False)
        self.assertGreater(len(aat.check_batches(recs)["problems"]), 5)
        self.assertEqual(len([w for w in res["warnings"] if "batch objects, checked without an anchor" in w["why"]]), 5)

    def test_command_says_what_the_file_is(self):
        with tempfile.TemporaryDirectory() as tmp:
            recs = self.chain()
            text = aat.to_jsonl(recs)
            env = dict(os.environ, PYTHONIOENCODING="utf-8")

            def run(body, *extra):
                p = os.path.join(tmp, "c.jsonl")
                with open(p, "w", encoding="utf-8", newline="") as f:
                    f.write(body)
                r = subprocess.run([sys.executable, "-m", "omega_evidence.interop.aat", "verify", p, *extra],
                                   capture_output=True, cwd=ROOT, env=env, timeout=120)
                return r.returncode, r.stdout.decode("utf-8"), r.stderr.decode("utf-8")
            bom = "starts with a byte order mark"
            rc, out, _ = run(text)
            self.assertEqual((rc, bom in out), (0, False))
            rc, out, _ = run(chr(0xFEFF) + text)
            self.assertEqual(rc, 0)
            self.assertEqual([w["i"] for w in json.loads(out)["warnings"] if bom in w["why"]], [-1])
            head = aat.record_hash(recs[-1], strict=False)
            for arg in (head + ":x", head + ":", head, head + ":" + chr(0x0663), ":5"):   # not a count: a problem of the verdict, never a crash
                rc, out, err = run(text, "--anchored-head", arg)
                self.assertNotEqual(rc, 0, arg)
                self.assertNotIn("Traceback", err, arg)
                self.assertIn("anchored_head must be", out, arg)
            lines = text.split(chr(10))
            with self.assertRaises(ValueError) as cm:
                aat.from_jsonl(lines[0] + chr(10) + chr(10) + chr(10).join(lines[1:]))
            self.assertIn("JSONL line 2: empty line", str(cm.exception))
            with self.assertRaises(ValueError) as cm:
                aat.from_jsonl(chr(10) + text)
            self.assertIn("JSONL line 1: empty line", str(cm.exception))
            self.assertEqual(aat.from_jsonl(""), [])


class TestLenientHash(Base):
    """A record with an integer beyond 2^53-1 (a warning before -12) is still hashed where a hash of it is needed."""

    def _big(self):
        recs = self.chain(close=False)
        recs[1]["action_detail"]["n"] = 2 ** 60
        return _rehash(recs)

    def test_head_statement_batch_and_attestation(self):
        recs = self._big()
        with self.assertRaises(ValueError):
            aat.record_hash(recs[1])                                          # the strict hash refuses it: the bench has the case
        self.assertIn("1152921504606847000", aat.to_csv(recs))                 # the CSV is written (the number as ECMAScript prints it)
        self.assertEqual([p["why"][:70] for p in aat.verify_chain(copy.deepcopy(recs))["problems"]],
                         ["integer(s) outside +/-(2^53-1) at /action_detail/n: outside the JCS nu"])
        head = {"record_hash": aat.record_hash(recs[1], strict=False), "record_count": 2}
        res = aat.verify_chain(copy.deepcopy(recs), revision="11", anchored_head=head)
        self.assertTrue(res["ok"], _why(res))
        st = aat.completeness_statement(recs)
        self.assertEqual(st["action_detail"]["record_count"], len(recs))
        st2 = aat.completeness_statement(recs[:2])                            # the last record is the one with the integer
        self.assertEqual(st2["prev_hash"], head["record_hash"])
        res = aat.verify_chain(copy.deepcopy(recs[:2] + [st2]), revision="11")
        self.assertTrue(res["ok"], _why(res))
        leaves = [aat.leaf_hash(r, strict=False) for r in recs]
        for k, r in enumerate(recs):
            r["batch"] = {"epoch_id": "8f5ad8b4-6a3e-4c43-9a51-5b8a2b1f6c11", "merkle_root": aat.merkle_root(leaves).hex(), "leaf_index": k}
        self.assertEqual(aat.check_batches(recs), {"state": "pass", "problems": []})
        recs = self._big()
        recs[2]["platform_attestation"] = {"format": "ear", "result": "eyJhbGciOiJFUzI1NiJ9.e30.c2ln", "bound_value": recs[2]["prev_hash"]}
        res = aat.verify_chain(_rehash(recs), revision="11")
        self.assertTrue(res["ok"], _why(res))

    def test_a_head_that_cannot_be_hashed_is_not_the_head(self):
        recs = self.chain()
        recs[1]["action_detail"]["x"] = float("nan")
        res = aat.verify_chain(recs, anchored_head={"record_hash": "ab" * 32, "record_count": 2})
        self.assertEqual([p["i"] for p in res["problems"] if "does not hash to the anchored head" in p["why"]], [1])

    def test_last_line_without_a_newline_and_silence_at_05(self):
        recs = self.chain()
        text = aat.to_jsonl(recs)
        self.assertTrue(text.endswith(chr(10)))
        self.assertEqual(aat.from_jsonl(text[:-1]), recs)                     # a file may end without a newline (section 10.1)
        self.assertEqual(len(aat.from_jsonl(text.split(chr(10))[0])), 1)
        old = next(iter(aat.from_omega(self.entries, "1.2.3", revision="04").values()))
        old = copy.deepcopy(old)
        old[0]["action_detail"]["heartbeat_interval_s"] = 10
        old[0]["timestamp"] = "2026-12-18T10:00:00.000Z"
        for k, sec in ((1, 10), (2, 45), (3, 50)):
            old[k]["timestamp"] = "2026-12-18T10:00:%02d.000Z" % sec
        _rehash(old)
        for rev, gaps in (("04", 0), ("05", 1), ("06", 1)):
            self.assertEqual(len(aat.verify_chain(copy.deepcopy(old), revision=rev)["gaps"]), gaps, rev)


class TestNeverRaises(Base):
    """Any value at any place of a record of any revision: a verdict, never an exception."""

    JUNK = (None, True, False, 0, -1, 1, 2 ** 53, 2 ** 70, 1.5, 1e300, "", "x", "L9", "heartbeat", "completeness_statement",
            "session_end", "00" * 32, "2026-12-18T10:00:00.000Z", [], {}, [1], [[]], {"a": {}}, ["x", None],
            {"session_ids": []}, {"session_ids": [1]}, {"record_hash": 1}, "\ud800")

    def _places(self, obj, path=()):
        if isinstance(obj, dict):
            for k in list(obj):
                yield obj, k
                yield from self._places(obj[k], path + (k,))
        elif isinstance(obj, list):
            for k in range(len(obj)):
                yield obj, k
                yield from self._places(obj[k], path + (k,))

    def test_generated(self):
        rnd = random.Random(1218)
        idt = signing.Identity("aat12", seed=bytes(range(32)))
        seeds = []
        base = self.chain(close=False)
        base[0]["action_detail"]["heartbeat_interval_s"] = 10
        base[0]["prior_generation_tail"] = {"prev_generation_id": "urn:gen:1", "tail_record_hash": "ab" * 32}
        _rehash(base)
        base[2]["platform_attestation"] = {"format": "ear", "result": "abc", "bound_value": base[2]["prev_hash"], "status": "affirming"}
        _rehash(base)
        base.append(aat.completeness_statement(base))
        seeds.append(base + [aat.close_record(base)])
        seeds.append(self.chain(private_key_pem=self.priv))
        seeds.append(next(iter(aat.from_omega(self.entries, "1.0", close=True, revision="04").values())))
        signed = self.chain(close=False)
        for k in range(len(signed)):
            if k:
                signed[k]["prev_hash"] = aat.record_hash(signed[k - 1], strict=False)
            signed[k] = aat.sign_record(signed[k], idt)
        seeds.append(signed)
        for s in seeds[:1]:
            res = aat.verify_chain(copy.deepcopy(s))
            self.assertTrue(res["ok"], _why(res))                               # the rich seed is a valid chain
        n = 0
        for _ in range(1500):
            recs = copy.deepcopy(rnd.choice(seeds))
            for _ in range(rnd.randint(1, 3)):
                holder, key = rnd.choice(list(self._places(recs)))
                op = rnd.random()
                if op < 0.6:
                    holder[key] = copy.deepcopy(rnd.choice(self.JUNK))
                elif op < 0.8 and isinstance(holder, dict):
                    del holder[key]
                elif isinstance(holder, dict):
                    holder[rnd.choice(NAMES) + "k"] = copy.deepcopy(rnd.choice(self.JUNK))
                else:
                    holder.append(copy.deepcopy(holder[key]))
            if rnd.random() < 0.5:
                try:
                    _rehash(recs)
                except Exception:
                    pass
            kw = {"revision": rnd.choice(REVS + (None,)), "strict": rnd.random() < 0.5, "require_complete": rnd.random() < 0.3}
            if rnd.random() < 0.3:
                kw["anchored_head"] = rnd.choice(self.JUNK)
            if rnd.random() < 0.3:
                kw["pubkey_pem"] = self.pub
            res = aat.verify_chain(recs, **kw)
            self.assertIs(type(res["ok"]), bool)
            self.assertEqual(res["ok"], not res["problems"])
            self.assertIn(res["completeness"], ("complete", "inconclusive", "gaps"))
            json.dumps(res)                                                     # the receipt can be written
            n += res["ok"]
        self.assertLess(n, 1500)


class TestAuthorCorpus(unittest.TestCase):
    """The conformance corpus of the draft's author, as a black box: `python run.py --cmd <our adapter>`."""

    def setUp(self):
        self.corpus = os.environ.get("OE_AAT_CONFORMANCE", "")
        if not self.corpus:
            if os.environ.get("OE_REQUIRE_AAT_CONFORMANCE") == "1":
                self.fail("OE_REQUIRE_AAT_CONFORMANCE=1 and OE_AAT_CONFORMANCE is not set")
            self.skipTest("OE_AAT_CONFORMANCE not set: the author's corpus is not in this repository")
        head = subprocess.run(["git", "-C", self.corpus, "rev-parse", "HEAD"], capture_output=True, text=True, timeout=60)
        self.assertEqual(head.stdout.strip(), CORPUS_COMMIT, "the corpus is not at the commit this test was measured on")

    def _run(self, *adapter_args):
        """(normative vectors, conforming, ids of the failed ones) as run.py of the corpus prints them."""
        import re
        adapter = os.path.join(ROOT, "tools", "aat_conformance.py")
        # run.py cuts the command with shlex (POSIX rules): forward slashes, so that a Windows path keeps its separators
        cmd = " ".join(['"%s"' % sys.executable.replace(os.sep, "/"), '"%s"' % adapter.replace(os.sep, "/"), *adapter_args])
        r = subprocess.run([sys.executable, "run.py", "--cmd", cmd], capture_output=True, text=True, encoding="utf-8",
                           errors="replace", cwd=self.corpus, timeout=1800)
        m = re.search(r"^normative vectors: (\d+) +conform: (\d+) +fail: (\d+)$", r.stdout, re.M)
        self.assertIsNotNone(m, r.stdout[-400:] + r.stderr[-400:])
        failed = sorted(x[:3] for x in re.findall(r"^FAIL (\S+)", r.stdout, re.M))
        self.assertEqual(len(failed), int(m.group(3)))
        return int(m.group(1)), int(m.group(2)), failed

    def test_every_normative_vector_at_the_corpus_revision(self):
        self.assertEqual(self._run("--revision", "09"), (182, 182, []))

    def test_the_stricter_readings_are_the_four_declared(self):
        self.assertEqual(self._run("--revision", "09", "--strict"), (182, 178, ["010", "012", "167", "184"]))

    def test_at_minus_12_the_thirteen_null_authority_vectors_are_refused(self):
        self.assertEqual(self._run("--revision", "12"), (182, 169, ["180", "182", "183", "184", "210", "211", "212", "213",
                                                                    "214", "215", "216", "217", "221"]))


if __name__ == "__main__":
    unittest.main()
