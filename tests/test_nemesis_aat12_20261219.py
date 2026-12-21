"""2026-12-19, review of the prototype 4b135fe (Agent Audit Trail -04 ... -12, renewal calendar); 0.17.0 ports the
renewal calendar too, on omega-nucleo-comune 0.7.0, with (3).

(1) A `batch` object is neither hashed nor signed: a platform_attestation whose bound_value is foreign passed as "bound
    to the chain head" as soon as a batch naming that value as merkle_root was attached to its record, while
    check_batches answered that the records do not rebuild that root. The root is a chain head only when rebuilt.
(2) `attested_at` was matched by an expression only (2026-13-45T99:99:99Z passed).
(3) renewal_calendar reads identifiers from a token it does not verify: the answer says so (`token_verified`).
(4) The five mutants of aat.py that lived because the bench had a hole: the default of _KeySet.hybrid_required (read by
    verify_signature), an Ed25519 key given as a list, the two `or` of the sig_alg refusal, and --tombstone-kid.
(5) CLI options that no test named: --draft-reading, --heartbeat-tolerance, --prior-tail-hash.
(6) A signed chain cannot be read as an older revision by removing `principal`: the signatures cover it.
Positive control: on 4b135fe the tests of (1), (2) and (3) fail; the others pass there and kill the mutants named."""
import base64
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
import uuid

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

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

HUMAN = {"principal_type": "human", "principal_id": "urn:user:alice", "authority_ref": "urn:authz:approval-1"}


def _why(res, kind="problems"):
    return " | ".join(p["why"] for p in res[kind])


def _resign(recs, key, bind=None):
    """every record chained to the one before it and signed again by `key` (the batch stays outside, as in the draft);
    the platform_attestation of record `bind` is bound to the record before it, as that record is once signed"""
    out = []
    for k, r in enumerate(recs):
        r = {a: b for a, b in r.items() if a != "signature"}
        batch = r.pop("batch", None)
        if k:
            r["prev_hash"] = aat.record_hash(out[-1], strict=False)
        if k == bind:
            r["platform_attestation"] = dict(r["platform_attestation"], bound_value=r["prev_hash"])
        d = r.get("action_detail")
        if isinstance(d, dict) and d.get("event") == "session_end" and "session_hash" in d:
            d["session_hash"] = hashlib.sha256(b"".join(bytes.fromhex(x["prev_hash"]) for x in out[1:] + [r])).hexdigest()
        r = aat.sign_record(r, key)
        if batch is not None:
            r["batch"] = batch
        out.append(r)
    return out


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        log = agent.AgentEvidenceLog(os.path.join(cls._tmp.name, "a.jsonl"), runtime_id="rt-1")
        for k in range(3):
            log.record("bot", "sess-a", "tool_call", "res%d" % k, "rule-1", agent.Decision.ALLOW, agent.Outcome.EXECUTED)
        cls.entries = list(log._ledger.entries())
        if HAVE_CRYPTO:
            cls.priv, cls.pub = aat.generate_p256_keypair()
            cls.kid = aat.p256_thumbprint(cls.pub)
        else:
            cls.priv = cls.pub = cls.kid = _NoCrypto()

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def chain(self, close=True, **kw):
        kw.setdefault("principal", HUMAN)
        return copy.deepcopy(next(iter(aat.from_omega(self.entries, "1.2.3", close=close, **kw).values())))

    def cli(self, recs, *extra):
        p = os.path.join(self._tmp.name, "c-%s.jsonl" % uuid.uuid4().hex)
        with open(p, "w", encoding="utf-8", newline="") as f:
            f.write(aat.to_jsonl(recs))
        r = subprocess.run([sys.executable, "-m", "omega_evidence.interop.aat", "verify", p, *extra], capture_output=True,
                           cwd=ROOT, env=dict(os.environ, PYTHONIOENCODING="utf-8"), timeout=120)
        try:
            return r.returncode, json.loads(r.stdout.decode("utf-8"))
        except ValueError:
            return r.returncode, {"stderr": r.stderr.decode("utf-8", "replace")}


class TestAttestationBinding(Base):
    FOREIGN = "ab" * 32

    def _attested(self, bound):
        recs = self.chain(recording_component="urn:rec:1", private_key_pem=self.priv, trust_level="L3")
        recs[0]["action_detail"]["recording_mode"] = "hardware-attested"
        recs[2]["platform_attestation"] = {"format": "ear", "result": "aGVsbG8", "bound_value": bound}
        return _resign(recs, self.priv)

    def verify(self, recs):
        return aat.verify_chain(copy.deepcopy(recs), keys={self.kid: self.pub}, recorder_kid=self.kid)

    def test_a_batch_that_only_names_the_bound_value_binds_nothing(self):
        recs = self._attested(self.FOREIGN)
        base = self.verify(recs)                                            # control: without a batch it is refused
        self.assertFalse(base["ok"])
        self.assertIn("bound_value is not the record_hash of the record before it", _why(base))
        for index in (0, 7):                                                # a "whole" epoch of one, and one that is not whole
            forged = copy.deepcopy(recs)
            forged[2]["batch"] = {"epoch_id": str(uuid.uuid4()), "merkle_root": self.FOREIGN, "leaf_index": index}
            res = self.verify(forged)
            self.assertEqual((res["ok"], res["merkle"]), (False, "fail"), index)
            self.assertIn("the binding to the epoch merkle_root is NOT verifiable", _why(res))
            self.assertNotIn("bound to the chain head", _why(res, "warnings"))
        # an epoch that DOES rebuild (the genesis alone), and the attested record naming that root at a taken leaf_index
        eid = str(uuid.uuid4())
        root = aat.merkle_root([aat.leaf_hash(recs[0], strict=False)]).hex()
        two = self._attested(root)
        root = aat.merkle_root([aat.leaf_hash(two[0], strict=False)]).hex()
        two[0]["batch"] = {"epoch_id": eid, "merkle_root": root, "leaf_index": 0}
        two[2]["batch"] = {"epoch_id": eid, "merkle_root": root, "leaf_index": 0}
        res = self.verify(two)
        self.assertFalse(res["ok"])
        self.assertIn("the binding to the epoch merkle_root is NOT verifiable", _why(res))
        for junk in (None, {}, [], "x", 0, False, {"merkle_root": self.FOREIGN}):       # any batch at all, well formed or not
            forged = copy.deepcopy(recs)
            forged[2]["batch"] = junk
            res = self.verify(forged)
            self.assertFalse(res["ok"], junk)
            self.assertIn("the binding to the epoch merkle_root is NOT verifiable", _why(res), junk)

    def test_the_binding_to_the_record_before_still_holds(self):
        res = self.verify(_resign(self._attested("00" * 32), self.priv, bind=2))
        self.assertTrue(res["ok"], _why(res))
        self.assertIn("bound to the chain head", _why(res, "warnings"))

    def test_attested_at_is_a_date_that_exists(self):
        for value, good in (("2026-12-19T10:00:00Z", True), ("2026-13-45T99:99:99Z", False), ("2026-02-30T00:00:00Z", False), ("2026-12-19T10:00:00", False), ("2026-12-19", False),
                            (5, False), (None, False), (["2026-12-19T10:00:00Z"], False)):
            recs = self._attested("00" * 32)
            recs[2]["platform_attestation"]["attested_at"] = value
            res = self.verify(_resign(recs, self.priv, bind=2))
            self.assertEqual(res["ok"], good, (value, _why(res)))
            self.assertEqual("platform_attestation needs format" in _why(res), not good, value)


class TestCompletenessStatementAndALaterDeletion(Base):
    def _stated(self):
        recs = self.chain(close=False)
        recs.append(aat.completeness_statement(recs))
        recs.append(aat.close_record(recs))
        return recs

    def test_a_tombstone_after_the_statement_is_not_a_false_claim(self):
        recs = self._stated()
        base = aat.verify_chain(copy.deepcopy(recs))                                   # control
        self.assertEqual((base["ok"], base["completeness_statements"]), (True, [{"i": 4, "checked": True, "ok": True, "record_count": 4}]))
        gone = copy.deepcopy(recs)
        gone[2] = aat.tombstone(gone[2], "gdpr_art17", "2099-01-01T00:00:00Z")
        res = aat.verify_chain(copy.deepcopy(gone))
        self.assertTrue(res["ok"], _why(res))
        self.assertEqual(res["completeness_statements"], [{"i": 4, "checked": False, "ok": None, "record_count": 4, "tombstones": 1}])
        self.assertIn("completeness statement NOT checkable: 1 of the 4 record(s)", _why(res, "warnings"))
        # the count is still compared: a tombstone does not excuse a statement that counts another number of records
        for count in (3, 5):
            lied = copy.deepcopy(gone)
            lied[4]["action_detail"]["record_count"] = count
            for k in range(5, len(lied)):
                lied[k]["prev_hash"] = aat.record_hash(lied[k - 1], strict=False)
            lied[-1]["action_detail"]["session_hash"] = hashlib.sha256(b"".join(bytes.fromhex(r["prev_hash"]) for r in lied[1:])).hexdigest()
            res = aat.verify_chain(lied)
            self.assertFalse(res["ok"], count)
            self.assertIn("completeness statement does not hold for the records presented: 4 in scope at as_of, it claims %d" % count, _why(res))
        # without a tombstone a digest that differs is still a problem
        wrong = copy.deepcopy(recs)
        wrong[4]["action_detail"]["set_digest"] = "ab" * 32
        wrong[2]["action_detail"]["event"] = "record_deleted"                # on a tool_call: a tombstone is a lifecycle record
        for k in range(3, len(wrong)):
            wrong[k]["prev_hash"] = aat.record_hash(wrong[k - 1], strict=False)
        wrong[-1]["action_detail"]["session_hash"] = hashlib.sha256(b"".join(bytes.fromhex(r["prev_hash"]) for r in wrong[1:])).hexdigest()
        res = aat.verify_chain(wrong)
        self.assertFalse(res["ok"])
        self.assertIn("and the set digest differs", _why(res))

    def test_a_statement_made_over_a_tombstone_is_recomputed(self):
        recs = self.chain(close=False)
        recs[2] = aat.tombstone(recs[2], "gdpr_art17", "2099-01-01T00:00:00Z")          # deleted first, stated afterwards
        recs.append(aat.completeness_statement(recs))
        res = aat.verify_chain(recs)
        self.assertTrue(res["ok"], _why(res))
        self.assertEqual(res["completeness_statements"], [{"i": 4, "checked": True, "ok": True, "record_count": 4}])



class TestRenewalCalendarSaysItDidNotVerify(unittest.TestCase):
    def test_token_verified_is_false_in_every_branch(self):
        import test_renewal_calendar_20261218 as T
        from omega_evidence import preservation as PR
        forged = PR.renewal_calendar(T.record(T.reply([T.MLDSA65])), 2046)    # a reply that only NAMES ML-DSA-65: nothing is signed
        self.assertEqual((forged["status"], forged["due"], forged["token_verified"]), ("acceptable", False, False))
        for rec in (T.record(T.reply([T.RSA256])), T.record(None), T.record(b"\x30\x00"), T.record(T.reply([T.SHA1RSA])),
                    T.record(T.reply([T.RSA256]), source="asserted")):
            self.assertIs(PR.renewal_calendar(rec, 2026)["token_verified"], False)

class TestMutantsThatLived(Base):
    def test_verify_signature_wants_both_signatures_of_a_hybrid(self):
        # _KeySet.hybrid_required: its default is what verify_signature() uses (verify_chain always sets it)
        rec = dict(self.chain(close=False)[0], sig_alg="ES256", signer_kid=self.kid, signer_kid_classical=self.kid)
        rec["signature"], _ = aat._es256_sign(aat._signing_input(rec), self.priv)       # signer_kid_classical is under the signature
        self.assertEqual(aat.verify_signature(dict(rec, signature_classical=rec["signature"]), self.pub)[0], True)      # control: both hold
        other, _ = aat._es256_sign(hashlib.sha256(b"another message").digest(), self.priv)
        ok, why = aat.verify_signature(dict(rec, signature_classical=other), self.pub)
        self.assertEqual((ok, why.startswith("hybrid: signature_classical invalid")), (False, True), why)

    def test_an_ed25519_key_is_bytes_not_a_list_of_numbers(self):
        idt = signing.Identity("nemesis", seed=bytes(range(32)))
        raw = base64.b64decode(idt.public_key_b64)
        kid = aat.ed25519_thumbprint(raw)
        recs = self.chain(close=False)
        for k, r in enumerate(recs):
            if k:
                r["prev_hash"] = aat.record_hash(recs[k - 1], strict=False)
            recs[k] = aat.sign_record(r, idt)
        good = aat.verify_chain(copy.deepcopy(recs), keys={kid: raw})
        self.assertEqual((good["ok"], good["signatures_verified"]), (True, len(recs)), _why(good))
        for shape in (list(raw), tuple(raw), {n: 0 for n in range(32)}, raw[:31], raw + b"\x00"):
            res = aat.verify_chain(copy.deepcopy(recs), keys={kid: shape})
            self.assertEqual((res["ok"], res["keys_rejected"], res["signatures_verified"]), (False, [kid], 0), type(shape))

    def test_a_signature_under_an_algorithm_outside_the_revision_is_not_verified(self):
        idt = signing.Identity("nemesis", seed=bytes(range(32)))
        raw = base64.b64decode(idt.public_key_b64)
        recs = self.chain(close=False)
        for k, r in enumerate(recs):
            if k:
                r["prev_hash"] = aat.record_hash(recs[k - 1], strict=False)
            recs[k] = aat.sign_record(r, idt)
        keys = {aat.ed25519_thumbprint(raw): raw}
        self.assertEqual(aat.verify_chain(copy.deepcopy(recs), keys=keys, revision="09")["signatures_verified"], len(recs))   # control
        old = aat.verify_chain(copy.deepcopy(recs), keys=keys, revision="08")       # Ed25519 is of -09: a valid signature, not counted
        self.assertEqual((old["ok"], old["signatures_verified"]), (False, 0))
        self.assertIn("signature invalid: sig_alg not in the registry", _why(old))
        # a name that is in no revision, on a record whose ES256 signature would otherwise be looked for
        rec = aat.sign_record(self.chain(close=False)[0], self.priv)
        self.assertEqual(aat.verify_signature(dict(rec, sig_alg="RS256"), self.pub), (False, "sig_alg not in the registry"))
        self.assertEqual(aat.verify_signature(dict(rec, sig_alg=["ES256"]), self.pub), (False, "sig_alg not in the registry"))

    def test_cli_tombstone_kid(self):
        recs = self.chain(close=False, revision="04", principal=None)
        recs[2] = aat.tombstone(recs[2], "gdpr_art17", "2099-01-01T00:00:00Z")
        rc, out = self.cli(recs)
        self.assertEqual((rc, out["ok"], out["tombstones"]), (0, True, 1), out)      # control: an unsigned tombstone in an unsigned chain
        rc, out = self.cli(recs, "--tombstone-kid", "c" * 43)
        self.assertEqual((rc, out["ok"]), (1, False), out)                            # a deleting authority is named: it must have signed


class TestCliOptionsNoTestNamed(Base):
    def test_draft_reading(self):
        recs = self.chain(close=False, revision="04", principal=None)
        recs[1].update(action_type="delegation", action_detail={"delegate_id": "urn:agent:b", "scope": "read", "delegate_trust_level": "L0"})
        for k in range(1, len(recs)):
            recs[k]["prev_hash"] = aat.record_hash(recs[k - 1], strict=False)
        lib_strict, lib_draft = aat.verify_chain(copy.deepcopy(recs)), aat.verify_chain(copy.deepcopy(recs), strict=False)
        needle = "consequential action below L2"
        self.assertEqual((needle in _why(lib_strict), needle in _why(lib_draft), needle in _why(lib_draft, "warnings")), (True, False, True),
                         _why(lib_strict) + " // " + _why(lib_draft))
        rc, out = self.cli(recs)
        self.assertEqual((rc, needle in _why(out)), (1, True))
        rc, out = self.cli(recs, "--draft-reading")
        self.assertEqual((needle in _why(out), needle in _why(out, "warnings"), out["ok"]), (False, True, lib_draft["ok"]))

    def test_heartbeat_tolerance(self):
        recs = self.chain(close=False, revision="04", principal=None)
        recs[0]["action_detail"]["heartbeat_interval_s"] = 10
        recs[2]["timestamp"] = recs[3]["timestamp"] = "2099-01-01T00:00:00.000Z"
        for k in range(1, len(recs)):
            recs[k]["prev_hash"] = aat.record_hash(recs[k - 1], strict=False)
        rc, out = self.cli(recs)
        self.assertEqual((rc, out["completeness"]), (0, "gaps"), out)
        rc, out = self.cli(recs, "--heartbeat-tolerance", "1e12")
        self.assertEqual((rc, out["completeness"]), (0, "inconclusive"), out)
        for bad in ("nan", "inf", "-inf", "0", "0.5", "-3"):
            rc, out = self.cli(recs, "--heartbeat-tolerance=" + bad)
            self.assertEqual((rc, out.get("ok")), (1, False), (bad, out))
            self.assertIn("heartbeat_tolerance must be a finite number >= 1", _why(out), bad)
        for bad in ("", "x", "1,5"):                                            # not a number at all: the parser refuses, exit 2
            self.assertEqual(self.cli(recs, "--heartbeat-tolerance=" + bad)[0], 2, bad)
        self.assertEqual(self.cli(recs, "--heartbeat-tolerance")[0], 2)         # the value is missing

    def test_prior_tail_hash(self):
        recs = self.chain(close=False)
        recs[0]["prior_generation_tail"] = {"prev_generation_id": "urn:gen:1", "tail_record_hash": "ab" * 32}
        for k in range(1, len(recs)):
            recs[k]["prev_hash"] = aat.record_hash(recs[k - 1], strict=False)
        rc, out = self.cli(recs)
        self.assertEqual(rc, 0)
        self.assertIn("recorded, NOT verified", _why(out, "warnings"))
        rc, out = self.cli(recs, "--prior-tail-hash", "ab" * 32)
        self.assertEqual(rc, 0)
        self.assertIn("matches prior_tail_hash", _why(out, "warnings"))
        rc, out = self.cli(recs, "--prior-tail-hash", "cd" * 32)
        self.assertEqual(rc, 1)
        self.assertIn("does not continue that generation", _why(out))
        for bad in ("AB" * 32, "ab" * 31, "", "zz"):
            rc, out = self.cli(recs, "--prior-tail-hash=" + bad)
            self.assertEqual(rc, 1, (bad, out))                                # an empty value is a value, and a bad one
            self.assertIn("prior_tail_hash must be a 64-character lowercase hex string", _why(out), bad)
        self.assertEqual(self.cli(recs, "--prior-tail-hash")[0], 2)


class TestRevisionCannotBeLoweredUnderASignature(Base):
    def test_removing_principal_from_a_signed_chain_is_refused(self):
        signed = self.chain(private_key_pem=self.priv)
        self.assertEqual(aat.verify_chain(copy.deepcopy(signed), keys={self.kid: self.pub})["revision"], "12")
        cut = copy.deepcopy(signed)
        for r in cut:
            r.pop("principal")
        cut[0]["action_detail"].pop("draft_revision")
        for k in range(1, len(cut)):
            cut[k]["prev_hash"] = aat.record_hash(cut[k - 1], strict=False)
        for kw in ({"keys": {self.kid: self.pub}}, {}, {"pubkey_pem": self.pub}):
            res = aat.verify_chain(copy.deepcopy(cut), **kw)
            self.assertEqual((res["ok"], res["revision"]), (False, "06"), kw)
            self.assertIn("signature invalid", _why(res))
        # without signatures a chain can be rewritten whole (declared limit): the verdict then names the revision it used
        bare = copy.deepcopy(cut)
        for r in bare:
            for k in ("signature", "sig_alg", "signer_kid"):
                r.pop(k, None)
        for k in range(1, len(bare)):
            bare[k]["prev_hash"] = aat.record_hash(bare[k - 1], strict=False)
        last = bare[-1]["action_detail"]
        last["session_hash"] = hashlib.sha256(b"".join(bytes.fromhex(r["prev_hash"]) for r in bare[1:])).hexdigest()
        res = aat.verify_chain(copy.deepcopy(bare))
        self.assertEqual((res["ok"], res["revision"], res["principal_not_recorded"]), (True, "06", len(bare)), _why(res))
        self.assertIn("NOT checked", _why(res, "warnings"))
        self.assertFalse(aat.verify_chain(copy.deepcopy(bare), revision="12")["ok"])
        self.assertFalse(aat.verify_chain(copy.deepcopy(bare), require_signatures=True)["ok"])


if __name__ == "__main__":
    unittest.main()
