#!/usr/bin/env python3
# Copyright 2026 Roberto Locatelli — Apache-2.0
"""0.18.0 (25/12/2026): what is looked for by its type and cannot be read is refused or counted, never passed over; and within the
bound of 512 levels an answer does not depend on how deep in its own calls the caller is. The trust registry records of
`verifiers/differential_oracle.py` ("trust-action-*") put the first rule to the four verifiers."""
import hashlib
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from omega_evidence import agent, chip_registry, cra, pack, signing, trust  # noqa: E402
from omega_evidence.canonical import canonical_json  # noqa: E402
from omega_evidence.interop import aat  # noqa: E402
from omega_evidence.ledger import Ledger, _hash_entry  # noqa: E402
from omega_evidence.verifier import verify_pack  # noqa: E402

UNREAD = ({}, {"kind": None}, {"kind": ["agent_governance_action"]}, {"kind": 5}, {"kind": ""})


def deep_call(fn, frames=800):
    return fn() if frames == 0 else deep_call(fn, frames - 1)


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = tmp.name

    def j(self, name):
        return os.path.join(self.d, name)

    def log(self, name, *records):
        log = agent.AgentEvidenceLog(self.j(name), runtime_id="rt")
        log.record("bot", "s", "tool_call", "r", "rule", agent.Decision.ALLOW, agent.Outcome.EXECUTED)
        for r in records:
            log._ledger.append(r)
        return log


class Trust(Base):
    def test_a_record_whose_action_is_not_read_breaks_the_store(self):
        idt = signing.Identity("acme")
        p = self.j("p.json")
        pack.write_pack(p, pack.build_pack("k", {"a": 1}, "scope: NOT a proof of anything else"))
        pack.sign_pack(p, idt)
        broken = "trust store broken: a record whose action is not trust, rotate or revoke"
        for n, (act, authenticated, says) in enumerate((
                (None, True, None), ({"action": "revoke"}, False, None), ({"action": ["revoke"]}, False, broken), ({}, False, broken),
                ({"action": None}, False, broken), ({"action": "Revoke"}, False, broken), ({"action": "revoke "}, False, broken))):
            store = self.j(f"t{n}.jsonl")
            trust.TrustRegistry(store).trust("acme", idt.public_key_b64)
            if act is not None:
                Ledger(store).append(dict(act, signer_id="acme"))
            r = verify_pack(p, trust_store=store)
            self.assertIs(r["authenticated"], authenticated, act)
            if says:
                self.assertEqual([x["status"] for x in r["layers"] if x["layer"] == "trusted-signer"], ["FAIL"])
                with self.assertRaisesRegex(ValueError, says):
                    trust.TrustRegistry(store)

    def test_a_revoke_of_a_signer_the_registry_does_not_know_breaks_the_store(self):
        """`TrustRegistry.revoke` raises on a signer it does not know, so such a record was written by something else: it revokes
        nothing, and "acme " may be meant for "acme". Until 0.17.0, and in the first 0.18.0 draft, the pack stayed trusted-signed."""
        idt = signing.Identity("acme")
        p = self.j("p.json")
        pack.write_pack(p, pack.build_pack("k", {"a": 1}, "scope: NOT a proof of anything else"))
        pack.sign_pack(p, idt)
        mine = {"action": "trust", "signer_id": "acme", "pubkey": idt.public_key_b64}
        broken = "trust store broken: a revoke record of a signer the registry does not know"
        for n, (records, authenticated, says) in enumerate((
                ([mine], True, None), ([mine, {"action": "revoke", "signer_id": "acme"}], False, None),
                ([mine, {"action": "revoke", "signer_id": "acme"}, {"action": "revoke", "signer_id": "acme"}], False, None),
                ([mine, {"action": "revoke", "signer_id": "acme "}], False, broken), ([mine, {"action": "revoke", "signer_id": " acme"}], False, broken),
                ([mine, {"action": "revoke", "signer_id": "Acme"}], False, broken), ([mine, {"action": "revoke", "signer_id": "bob"}], False, broken),
                ([{"action": "revoke", "signer_id": "acme"}, mine], False, broken))):
            store = self.j(f"u{n}.jsonl")
            for rec in records:
                Ledger(store).append(rec)
            r = verify_pack(p, trust_store=store)
            self.assertIs(r["authenticated"], authenticated, records[1:])
            self.assertEqual([x["status"] for x in r["layers"] if x["layer"] == "trusted-signer"], ["PASS" if authenticated else "FAIL"], records[1:])
            if says:
                with self.assertRaisesRegex(ValueError, says):
                    trust.TrustRegistry(store)
        with self.assertRaises(KeyError):                             # the writer never makes one
            trust.TrustRegistry(self.j("w.jsonl")).revoke("acme ")


class Governance(Base):
    def test_the_export_refuses_an_entry_whose_kind_is_not_read(self):
        log = self.log("ok.jsonl", {"kind": "note"}, {"anchored_pack_sha3": "0" * 64, "anchored_utc": "2026-12-25T00:00:00+00:00"})
        entries = list(log._ledger.entries())
        self.assertEqual(aat.from_omega(entries, "1.0", revision="04"), aat.from_omega(entries[:1], "1.0", revision="04"))
        for n, k in enumerate(UNREAD):
            entries = list(self.log(f"{n}.jsonl", dict(k, session_id="s"))._ledger.entries())
            with self.assertRaisesRegex(ValueError, "omega entry 1: its kind cannot be read"):
                aat.from_omega(entries, "1.0", revision="04")
        with self.assertRaisesRegex(ValueError, "omega entry 0: its kind cannot be read"):
            aat.from_omega(["x"], "1.0", revision="04")

    def test_stats(self):
        st = self.log("ok.jsonl", {"kind": "note"}, {"anchored_pack_sha3": "0" * 64}).stats()
        self.assertEqual((st["all_consistent"], "kind_unreadable" in st), (True, False))
        st = self.log("no.jsonl", *UNREAD).stats()
        self.assertEqual((st["all_consistent"], st["kind_unreadable"], st["total"]), (False, 5, 1))

    def test_a_completeness_statement(self):
        chain = list(aat.from_omega(list(self.log("ok.jsonl")._ledger.entries()), "1.0", revision="04").values())[0]
        other = dict(chain[0], session_id="another")
        self.assertEqual(aat.completeness_statement(chain, records=chain + [other])["action_detail"]["record_count"], len(chain))
        self.assertEqual(aat.completeness_statement(chain)["action_detail"]["record_count"], len(chain))
        for bad in ("junk", None, dict(chain[0], session_id=["s"]), dict(chain[0], agent_id=5), {"timestamp": chain[0]["timestamp"]}):
            with self.assertRaisesRegex(ValueError, "a record that is not an object, or whose session_id or agent_id cannot be read"):
                aat.completeness_statement(chain, records=chain + [bad])


class Registry(Base):
    def test_candidates(self):
        reg = chip_registry.ChipRegistry()
        r = reg.ingest_candidates([{"attestation_class": "new-tee", "vendor": "v"}], "src")
        self.assertEqual((r["discovered"], "unreadable" in r), (["new-tee"], False))
        known, untrusted = next(iter(reg._services)), next(iter(chip_registry.UNTRUSTED_CLASSES - {""}))
        self.assertEqual(reg.ingest_candidates([{"attestation_class": known}, {"attestation_class": untrusted}], "src")["discovered"], [])
        r = reg.ingest_candidates([{"class": "x"}, {"attestation_class": 5}, {"attestation_class": ["x"]}, {"attestation_class": ""}, "s", None,
                                   {"attestation_class": "newer-tee"}], "src")
        self.assertEqual((r["discovered"], r["unreadable"]), (["newer-tee"], 6))
        self.assertEqual(reg.ingest_candidates({"attestation_class": 1}, "src")["unreadable"], 1)
        for answer, n in ((b"[1, 2]", 2), (b"5", 1), (b'{"candidates": {"a": 1}}', 1), (b'{"candidates": null}', 1)):
            with mock.patch.object(chip_registry, "_http_get", lambda *a: answer):
                r = reg.discover_online("https://example.invalid/feed")
            self.assertEqual((r["discovered"], r["unreadable"]), ([], n), answer)


class Sbom(Base):
    def test_the_component_count_is_that_of_a_list(self):
        for text, fmt, count in (('{"bomFormat":"CycloneDX","components":[{},{}]}', "CycloneDX", 2), ('{"bomFormat":"CycloneDX"}', "CycloneDX", 0),
                                 ('{"spdxVersion":"SPDX-2.3","packages":[{}]}', "SPDX", 1), ('{"packages":[]}', "SPDX", 0), ('{"components":[1]}', "CycloneDX", 1),
                                 ('{"components":"abc"}', "CycloneDX", None), ('{"components":5}', "CycloneDX", None),
                                 ('{"spdxVersion":"x","packages":null}', "SPDX", None), ("[1]", "unknown", None), ("5", "unknown", None),
                                 ('"components"', "unknown", None), ("{}", "unknown", None), ("[" * 100000, "unknown", None),
                                 ('{"components":[],"k":' + "[" * 511 + "]" * 511 + "}", "CycloneDX", 0),
                                 ('{"components":[],"k":' + "[" * 512 + "]" * 512 + "}", "unknown", None)):
            with open(self.j("s.json"), "w", encoding="utf-8", newline="") as f:
                f.write(text)
            body = cra.sbom_evidence("p", "1", self.j("s.json"))
            self.assertEqual((body["sbom_format"], body["top_level_count"]), (fmt, count), text[:40])


class Nesting(Base):
    def test_a_pack_and_a_ledger_from_deep_in_the_calls_of_the_caller(self):
        for levels, ok in ((300, True), (512, True), (513, False)):
            text = '{"honest_scope":"does NOT prove x","k":' + '{"k":' * (levels - 1) + "1" + "}" * (levels - 1) + ',"kind":"d"}'
            digest = hashlib.sha3_256(text.encode()).hexdigest()
            p = self.j(f"{levels}.json")
            with open(p, "w", encoding="utf-8", newline="") as f:
                f.write(text[:-1] + ',"pack_sha3":"' + digest + '"}')
            for call in (lambda fn: fn(), deep_call):
                layers = {x["layer"]: x["status"] for x in call(lambda: verify_pack(p))["layers"]}
                self.assertEqual(layers.get("pack-sha3") == "PASS", ok, (levels, layers))
        x = 1
        for _ in range(400):
            x = [x]
        path = self.j("l.jsonl")
        Ledger(path).append({"x": x})
        for call in (lambda fn: fn(), deep_call):
            self.assertTrue(call(lambda: Ledger(path).verify())[0])
            self.assertEqual(call(lambda: list(Ledger(path).entries())), [{"x": x}])
            self.assertEqual(call(lambda: cra._detect_format_and_count(('{"components":[],"k":' + "[" * 511 + "]" * 511 + "}").encode())), ("CycloneDX", 0))

    def test_the_bytes_that_are_hashed_are_the_same_as_before(self):
        self.assertEqual(canonical_json({"b": "\u00e9", "a": [1, True, None]}), b'{"a":[1,true,null],"b":"\\u00e9"}')
        self.assertEqual(_hash_entry({"b": "\u00e9", "a": 1, "self_hash": "x"}), hashlib.sha256(b'{"a":1,"b":"\\u00e9"}').hexdigest())


if __name__ == "__main__":
    unittest.main()
