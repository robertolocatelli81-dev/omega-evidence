#!/usr/bin/env python3
# Copyright 2026 Roberto Locatelli — Apache-2.0
"""2026-12-18 — `preservation.renewal_calendar`: by which year an evidence record's last time-stamp must be renewed, on
the schedule of NIST IR 8547 held by the registry of the common core (`omega_evidence/_nucleo`, a copy made by
nucleo_sync and checked here file by file against its manifest). The signature algorithms are read from the token: a
real one made by openssl, and built replies for every identifier of the list and for identifiers outside it.
Positive control: on v0.16.0 (35f902f) there is no such function and no copy of the core; this file fails there."""
import base64
import hashlib
import json
import os
import random
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_tsa_signer_key_id_20261117 as K  # noqa: E402
from omega_evidence import _tsa_keyid as KI  # noqa: E402
from omega_evidence import preservation as PR  # noqa: E402
from omega_evidence._nucleo import registry  # noqa: E402

RSA256, MLDSA65, SHA1RSA = "1.2.840.113549.1.1.11", "2.16.840.1.101.3.4.3.18", "1.2.840.113549.1.1.5"


def oid_der(dotted):
    parts = [int(x) for x in dotted.split(".")]
    out = bytes([parts[0] * 40 + parts[1]])
    for n in parts[2:]:
        chunk = [n & 0x7F]
        while n > 0x7F:
            n >>= 7
            chunk.insert(0, (n & 0x7F) | 0x80)
        out += bytes(chunk)
    return KI._tlv(0x06, out)


def reply(token_oids, cert_oids=(), sid_tag=0x30, signed_attrs=True, content_tag=0xA0, sis_tag=0x31, si=None, cert=None):
    """a TimeStampResp with one SignerInfo per identifier of `token_oids` and one certificate per `cert_oids`; `si` and
    `cert` replace the content of every SignerInfo / certificate (what a malformed one holds)"""
    t = KI._tlv
    sis = b"".join(t(0x30, si if si is not None else
                     t(0x02, b"\x01") + t(sid_tag, b"\x01") + t(0x30, oid_der("2.16.840.1.101.3.4.2.1"))
                     + (t(0xA0, b"") if signed_attrs else b"") + t(0x30, oid_der(o)) + t(0x04, b"\x00"))
                   for o in token_oids)
    certs = b"".join(t(0x30, cert if cert is not None else t(0x30, b"") + t(0x30, oid_der(o)) + t(0x03, b"\x00")) for o in cert_oids)
    sd = t(0x30, t(0x02, b"\x03") + t(0x31, b"") + t(0x30, b"") + (t(0xA0, certs) if cert_oids else b"") + t(sis_tag, sis))
    return t(0x30, t(0x30, t(0x02, b"\x00")) + t(0x30, t(0x06, bytes.fromhex("2a864886f70d010702")) + t(content_tag, sd)))


def record(tsr, hash_alg="sha256", source="rfc3161"):
    ts = {"time_source": source}
    if tsr is not None:
        ts["tsr_b64"] = base64.b64encode(tsr).decode() if isinstance(tsr, bytes) else tsr
    old = {"time_source": "rfc3161", "tsr_b64": base64.b64encode(reply(["1.2.840.113549.1.1.11"])).decode()}
    return {"archive_timestamps": [{"seq": 0, "hash_alg": "sha256", "timestamp": {"time_source": "asserted"}},
                                   {"seq": 1, "hash_alg": "sha256", "timestamp": old},     # only the LAST entry is read
                                   {"seq": 2, "hash_alg": hash_alg, "timestamp": ts}]}


class TheCopyOfTheCore(unittest.TestCase):
    def test_every_file_is_the_one_of_the_manifest(self):
        d = os.path.dirname(registry.__file__)
        with open(os.path.join(d, "NUCLEO_MANIFEST.json"), encoding="utf-8") as f:
            man = json.load(f)
        self.assertEqual(man["format"], "omega-nucleo-manifest/1")
        self.assertIn("registry.py", man["files"])
        for name, want in man["files"].items():
            with open(os.path.join(d, name), "rb") as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), want, name)
        self.assertEqual(sorted(e for e in os.listdir(d) if e != "__pycache__"), sorted(list(man["files"]) + ["NUCLEO_MANIFEST.json"]))

    def test_every_name_of_the_list_is_in_the_registry(self):
        for oid, name in KI.SIGNATURE_NAMES.items():
            registry.DEFAULT.signature_status(name, 2026)          # raises for a name the registry does not have
        self.assertEqual(len(KI.SIGNATURE_NAMES), 25)
        self.assertEqual(KI.SIGNATURE_NAMES["2.16.840.1.101.3.4.3.20"], "SLH-DSA-SHA2-128s")     # RFC 9814 section 3
        self.assertEqual(KI.SIGNATURE_NAMES["2.16.840.1.101.3.4.3.31"], "SLH-DSA-SHAKE-256f")
        self.assertEqual(KI.SIGNATURE_NAMES["2.16.840.1.101.3.4.3.26"], "SLH-DSA-SHAKE-128s")


class Calendar(unittest.TestCase):
    def test_every_identifier_of_the_list(self):
        for oid, name in KI.SIGNATURE_NAMES.items():
            end = registry.DEFAULT.allowed_until(name)
            for year in (2026, 2030, 2031, 2035, 2036, 2046):
                c = PR.renewal_calendar(record(reply([oid])), year)
                want = registry.DEFAULT.signature_status(name, year)
                self.assertEqual((c["status"], c["due"], c["allowed_until"]), (want, want != "acceptable", end), (name, year))
                self.assertEqual(c["signatures"], [{"where": "token", "oid": oid, "name": name, "status": want}])
        post_quantum = PR.renewal_calendar(record(reply([MLDSA65])), 2046)
        self.assertEqual((post_quantum["status"], post_quantum["due"], post_quantum["allowed_until"]), ("acceptable", False, None))
        classical = PR.renewal_calendar(record(reply([RSA256])), 2036)
        self.assertEqual((classical["status"], classical["allowed_until"]), ("disallowed", 2035))
        self.assertEqual(PR.renewal_calendar(record(reply([RSA256])), 2031)["status"], "deprecated")
        self.assertFalse(PR.renewal_calendar(record(reply([RSA256])), 2030)["due"])

    def test_the_worst_signature_decides(self):
        rnd = random.Random(20261218)
        oids = sorted(KI.SIGNATURE_NAMES)
        order = ("acceptable", "deprecated", "disallowed", "unknown_algorithm")
        for _ in range(300):
            tok = [rnd.choice(oids + [SHA1RSA]) for _ in range(rnd.randint(1, 2))]
            certs = [rnd.choice(oids + [SHA1RSA, "1.2.3.4"]) for _ in range(rnd.randint(0, 3))]
            year = rnd.choice((2026, 2031, 2036, 2046))
            c = PR.renewal_calendar(record(reply(tok, certs, sid_tag=rnd.choice((0x30, 0x80)), signed_attrs=rnd.random() < 0.5)), year)
            each = [registry.DEFAULT.signature_status(KI.SIGNATURE_NAMES[o], year) if o in KI.SIGNATURE_NAMES else "unknown_algorithm"
                    for o in tok + certs]
            self.assertEqual(c["status"], max(each, key=order.index), (tok, certs, year))
            self.assertEqual([s["oid"] for s in c["signatures"]], tok + certs)
            self.assertEqual(c["due"], c["status"] != "acceptable")
        mixed = PR.renewal_calendar(record(reply([MLDSA65], [MLDSA65, RSA256])), 2036)   # a post-quantum token under an RSA authority
        self.assertEqual((mixed["status"], mixed["allowed_until"]), ("disallowed", 2035))

    def test_what_is_not_read_is_due(self):
        good = reply([MLDSA65])
        for label, rec in (("asserted", record(None, source="asserted")), ("asserted with a token", record(good, source="asserted")),
                           ("no token", record(None)), ("empty", record("")), ("not base64", record("@@@")),
                           ("not a string", record(None)), ("not DER", record(b"\x30\x03abc")), ("truncated", record(good[:-3])),
                           ("no SignerInfo", record(reply([]))), ("trailing", record(good + b"\x00")),
                           ("status only", record(KI._tlv(0x30, KI._tlv(0x30, KI._tlv(0x02, b"\x02")))))):
            c = PR.renewal_calendar(rec, 2026)
            self.assertEqual((c["status"], c["due"], c["signatures"]), ("no_trusted_time", True, []), label)
        t, o, d = KI._tlv, oid_der(MLDSA65), oid_der("2.16.840.1.101.3.4.2.1")
        head = t(0x02, b"\x01") + t(0x30, b"\x01") + t(0x30, d)
        for label, tsr in (("content not [0]", reply([MLDSA65], content_tag=0xA1)), ("signerInfos not a SET", reply([MLDSA65], sis_tag=0x30)),
                           ("no signature", reply([MLDSA65], si=head + t(0x30, o))),
                           ("signature not an OCTET STRING", reply([MLDSA65], si=head + t(0x30, o) + t(0x03, b"\x00"))),
                           ("algorithm not a SEQUENCE", reply([MLDSA65], si=head + t(0x31, o) + t(0x04, b"\x00"))),
                           ("algorithm empty", reply([MLDSA65], si=head + t(0x30, b"") + t(0x04, b"\x00"))),
                           ("algorithm without an identifier", reply([MLDSA65], si=head + t(0x30, t(0x05, b"")) + t(0x04, b"\x00"))),
                           ("certificate of two parts", reply([MLDSA65], [MLDSA65], cert=t(0x30, b"") + t(0x30, o))),
                           ("certificate of four parts", reply([MLDSA65], [MLDSA65], cert=t(0x30, b"") + t(0x30, o) + t(0x03, b"\x00") * 2)),
                           ("certificate algorithm not a SEQUENCE", reply([MLDSA65], [MLDSA65], cert=t(0x30, b"") + t(0x31, o) + t(0x03, b"\x00"))),
                           ("certificate algorithm empty", reply([MLDSA65], [MLDSA65], cert=t(0x30, b"") + t(0x30, b"") + t(0x03, b"\x00"))),
                           ("certificate algorithm without an identifier",
                            reply([MLDSA65], [MLDSA65], cert=t(0x30, b"") + t(0x30, t(0x05, b"")) + t(0x03, b"\x00")))):
            self.assertIsNone(KI.signature_algorithms(tsr), label)
            self.assertEqual(PR.renewal_calendar(record(tsr), 2026)["status"], "no_trusted_time", label)
        b64 = base64.b64encode(good).decode()
        for label, text in (("a character outside base64", b64[:8] + "!" + b64[8:]), ("a line end", b64[:8] + "\n" + b64[8:])):
            self.assertEqual(PR.renewal_calendar(record(text), 2026)["status"], "no_trusted_time", label)
        for oid in (SHA1RSA, "1.2.840.113549.1.1.14", "1.2.840.10045.4.1", "1.2.3", "2.16.840.1.101.3.4.3.32", "2.16.840.1.101.3.4.3.16"):
            c = PR.renewal_calendar(record(reply([oid])), 2026)
            self.assertEqual((c["status"], c["due"]), ("unknown_algorithm", True), oid)
        c = PR.renewal_calendar(record(reply([MLDSA65])), 2026)                             # control: the same call, read
        self.assertEqual((c["status"], c["due"]), ("acceptable", False))

    def test_year_and_hash(self):
        for bad in (1969, 10000, "2030", 2030.0, True, -1):
            with self.assertRaises(ValueError, msg=repr(bad)):
                PR.renewal_calendar(record(reply([MLDSA65])), bad)
        self.assertEqual(PR.renewal_calendar(record(reply([MLDSA65])))["year"] >= 2026, True)
        for alg, want in (("sha256", False), ("sha3_256", False), ("sha512", True), ("sha3_512", True), ("md5", False), (None, False), ("x", False)):
            self.assertIs(PR.renewal_calendar(record(reply([MLDSA65]), hash_alg=alg), 2026)["long_term_hash"], want, alg)

    def test_a_real_token(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        tsr = K.Lab(td.name, "lab").tsr()
        algs = KI.signature_algorithms(tsr)
        self.assertEqual(len(algs["token"]), 1)
        names = [KI.SIGNATURE_NAMES[o] for o in algs["token"] + algs["certificates"]]
        self.assertEqual(names, ["ES256"] * len(names))                                      # the lab signs with ECDSA P-256 over SHA-256
        self.assertGreaterEqual(len(algs["certificates"]), 1)
        for year, status in ((2026, "acceptable"), (2030, "acceptable"), (2031, "deprecated"), (2035, "deprecated"), (2036, "disallowed")):
            c = PR.renewal_calendar(record(tsr), year)
            self.assertEqual((c["status"], c["allowed_until"], c["registry"]), (status, 2035, "omega-registry/1"), year)


if __name__ == "__main__":
    unittest.main()
