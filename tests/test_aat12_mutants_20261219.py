"""2026-12-19, port of the Agent Audit Trail -12 support: the mechanical mutants (~/mutanti_diff.py) of the lines added to
omega_evidence/interop/aat.py that lived against tests/test_aat12_20261218.py, tests/test_nemesis_aat12_20261219.py and
the AAT classes of tests/test_toolkit.py, and are not equivalent: the RFC 3339 grammar of a completeness statement's
times, the early Semantic Version refusal of the export, the two forms it writes, the length of an Ed25519 signature it
writes, the length of an Ed25519 key, a signature that is not base64url; and in tools/aat_conformance.py the byte
order mark, the exit code, a trail of one record or none, and base64url of every length. Positive control: with each of those mutants applied, a test of this file fails (19 December 2026)."""
import base64
import os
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

HUMAN = {"principal_type": "human", "principal_id": "urn:user:alice", "authority_ref": "urn:authz:approval-1"}
GOOD = {"scope": {"session_ids": ["s"]}, "as_of": "2026-12-19T10:00:00Z", "record_count": 0, "set_digest": "0" * 64}


class TestStatementTimes(unittest.TestCase):
    """_scope_of: a time that Python parses but RFC 3339 does not allow (no offset, a space) is refused, by the grammar"""

    def test_control_a_good_statement_passes(self):
        self.assertIsNone(aat._scope_of(dict(GOOD)))

    def test_scope_from_and_to_need_the_rfc3339_grammar(self):
        for k in ("from", "to"):
            for bad in ("2026-12-19T10:00:00", "2026-12-19 10:00:00Z", "x", 20261219):
                d = dict(GOOD, scope={"session_ids": ["s"], k: bad})
                self.assertEqual(aat._scope_of(d), "scope.%s is not an RFC 3339 timestamp" % k, bad)

    def test_as_of_needs_the_rfc3339_grammar(self):
        for bad in ("2026-12-19T10:00:00", "2026-12-19 10:00:00Z", "x", None):
            self.assertEqual(aat._scope_of(dict(GOOD, as_of=bad)), "as_of is not an RFC 3339 timestamp", bad)


class TestExportAndKeys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        log = agent.AgentEvidenceLog(os.path.join(cls._tmp.name, "a.jsonl"), runtime_id="rt-1")
        log.record("bot", "sess-a", "tool_call", "res", "rule-1", agent.Decision.ALLOW, agent.Outcome.EXECUTED)
        cls.entries = list(log._ledger.entries())

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_the_minus_12_export_wants_a_semantic_version(self):
        aat.from_omega(self.entries, "1.2.3", principal=HUMAN)                      # control
        for bad in ("1.0", "v1.2.3", "01.2.3"):
            # refused before anything is built, by name (without this check the export's self-check refuses later)
            with self.assertRaisesRegex(ValueError, "^agent_version must be a Semantic Version"):
                aat.from_omega(self.entries, bad, principal=HUMAN)
        aat.from_omega(self.entries, "1.0", revision="04")                          # the -04 form never asked for it

    def test_the_export_writes_two_forms_and_no_other(self):
        for rev in ("05", "07", "11", "13", "4", ""):
            with self.assertRaisesRegex(ValueError, "^revision must be one of"):
                aat.from_omega(self.entries, "1.2.3", revision=rev)

    def test_an_ed25519_signer_that_returns_a_short_signature_is_refused(self):
        idt = signing.Identity("mutants", seed=bytes(range(32)))
        rec = next(iter(aat.from_omega(self.entries, "1.2.3", principal=HUMAN).values()))[0]

        class Short:
            public_key_b64 = idt.public_key_b64

            def sign(self, msg):
                return base64.b64encode(base64.b64decode(idt.sign(msg))[:63]).decode()

        self.assertEqual(len(aat.sign_record(dict(rec), idt)["signature"]), 86)        # control: 64 bytes, base64url
        with self.assertRaisesRegex(ValueError, "Ed25519 signature is 64 bytes"):
            aat.sign_record(dict(rec), Short())

    def test_an_ed25519_thumbprint_wants_32_bytes(self):
        self.assertEqual(len(aat.ed25519_thumbprint(bytes(32))), 43)                # control
        for bad in (bytes(31), bytes(33), b""):
            with self.assertRaisesRegex(ValueError, "32 bytes"):
                aat.ed25519_thumbprint(bad)

    def test_an_ed25519_signature_that_is_not_base64url_is_a_refusal_not_a_crash(self):
        idt = signing.Identity("mutants", seed=bytes(range(32)))
        raw = base64.b64decode(idt.public_key_b64)
        kid = aat.ed25519_thumbprint(raw)
        rec = aat.sign_record(next(iter(aat.from_omega(self.entries, "1.2.3", principal=HUMAN).values()))[0], idt)
        good = aat.verify_chain([rec], keys={kid: raw})
        self.assertNotIn("signature", " ".join(p["why"] for p in good["problems"]))   # control: the signature holds
        res = aat.verify_chain([dict(rec, signature="@@not base64url@@")], keys={kid: raw})
        self.assertIs(res["ok"], False)
        self.assertTrue(any("base64url" in p["why"] for p in res["problems"]), res["problems"])     # the reason, not a crash caught later
        self.assertEqual(aat._ed25519_verify("@@not base64url@@", raw, bytes(32))[0], False)

    def test_every_refusal_of_the_12_form_names_the_04_form(self):
        """a 0.16.0 caller refused by the -12 form is told how to keep the old one, whichever rule refused it"""
        for kw in ({}, {"principal": HUMAN, "agent_version": "1.0"},
                   {"principal": HUMAN, "trust_level": "L2"}):
            kw = dict({"agent_version": "1.2.3"}, **kw)
            with self.assertRaisesRegex(ValueError, 'revision="04" for the form of 0.16.0', msg=kw):
                aat.from_omega(self.entries, **kw)
            old = {k: v for k, v in kw.items() if k != "principal"}
            self.assertTrue(aat.from_omega(self.entries, revision="04", **old))      # control: the 04 form is written

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography absent: an ES256 key cannot be made here")
    def test_an_es256_signature_that_is_not_base64url_is_a_refusal_not_a_crash(self):
        priv, pub = aat.generate_p256_keypair()
        rec = next(iter(aat.from_omega(self.entries, "1.2.3", principal=HUMAN, private_key_pem=priv).values()))[0]
        self.assertEqual(aat.verify_signature(rec, pub)[0], True)                   # control
        ok, why = aat.verify_signature(dict(rec, signature="@@not base64url@@"), pub)
        self.assertIs(ok, False)
        self.assertIsInstance(why, str)


class TestConformanceAdapter(unittest.TestCase):
    """tools/aat_conformance.py without the author's corpus: what no vector of the corpus exercises (a byte order mark;
    the exit code, which the corpus does not read)"""

    def test_a_byte_order_mark_is_said_and_the_adapter_exits_0(self):
        import json
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            log = agent.AgentEvidenceLog(os.path.join(d, "a.jsonl"), runtime_id="rt-1")
            log.record("bot", "sess-a", "tool_call", "res", "rule-1", agent.Decision.ALLOW, agent.Outcome.EXECUTED)
            chain = next(iter(aat.from_omega(list(log._ledger.entries()), "1.2.3", principal=HUMAN, close=True).values()))
            ctx = os.path.join(d, "context.json")
            with open(ctx, "w", encoding="utf-8") as f:
                json.dump({"keyset": "none.json"}, f)
            outs = {}
            for name, bom, recs in (("plain", "", chain), ("bom", "\ufeff", chain), ("one", "", chain[:1]), ("empty", "", [])):
                trail = os.path.join(d, name + ".jsonl")
                with open(trail, "w", encoding="utf-8", newline="") as f:
                    f.write(bom + aat.to_jsonl(recs))
                r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "aat_conformance.py"), trail, ctx],
                                   capture_output=True, text=True, encoding="utf-8", timeout=120)
                self.assertEqual(r.returncode, 0, r.stderr[-400:])
                outs[name] = json.loads(r.stdout)
        self.assertEqual(outs["plain"]["verdict"], "accept", outs["plain"])      # control
        self.assertNotIn("byte order mark", outs["plain"]["warnings"])
        self.assertIn("byte order mark", outs["bom"]["warnings"])
        self.assertEqual(outs["bom"]["verdict"], "accept")
        self.assertEqual(outs["one"]["verdict"], "accept", outs["one"])           # a trail of its genesis record alone
        self.assertEqual(outs["empty"]["verdict"], "reject", outs["empty"])       # an empty file: a verdict, not a crash

    def test_base64url_of_every_length_the_alphabet_allows(self):
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        import aat_conformance as A
        for n in range(0, 40):
            raw = bytes(range(n))
            self.assertEqual(A._b64u(base64.urlsafe_b64encode(raw).decode().rstrip("=")), raw, n)


if __name__ == "__main__":
    unittest.main()
