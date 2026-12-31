#!/usr/bin/env python3
# Copyright 2026 Roberto Locatelli — Apache-2.0
"""0.19.0: what a good signature and a good path do not say of a time-stamp token, rule 10 of the common core
(omega-nucleo-comune, README): the form of genTime, a critical extension, the certificates the token
names. 0.20.0: a certificate the check does not need, malformed or not. Tokens signed here with the key of a test TSA by `openssl dgst`, in both forms of `sid`; every fault alone and with
each of the others."""
import base64
import hashlib
import itertools
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from omega_evidence import _tsa_keyid as KI  # noqa: E402
from omega_evidence import timestamp as T  # noqa: E402

EXE = shutil.which("openssl")
DIGEST = hashlib.sha256(b"an evidence pack manifest").digest()
tlv = KI._tlv
SHA256 = tlv(0x30, bytes.fromhex("0609608648016503040201"))
CNF = ("[ req ]\ndistinguished_name = dn\n[ dn ]\n[ ca ]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign\n"
       "subjectKeyIdentifier = hash\n[ tsa ]\nextendedKeyUsage = critical,timeStamping\nsubjectKeyIdentifier = hash\n")


def oid(hexed):
    return tlv(0x06, bytes.fromhex(hexed))


def extension(kind, critical=b"\x01\x01\xff"):
    return tlv(0xA1, tlv(0x30, oid(kind) + critical + tlv(0x04, b"\x05\x00")))


@unittest.skipUnless(EXE, "openssl not on PATH")
class Rule10(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.d, True)
        with open(cls.p("c.cnf"), "w", encoding="ascii") as f:
            f.write(CNF)
        cls.der = {}
        for name, cn, kind, by, key in (("root", "root", "ca", None, "root"), ("sub", "sub", "ca", "root", "sub"),
                                        ("twin", "sub", "ca", "root", "sub"), ("tsa", "tsa", "tsa", "sub", "tsa"),
                                        ("root2", "root2", "ca", None, "root2"), ("cross", "root", "ca", "root2", "root"),
                                        ("stranger", "stranger", "ca", "root2", "stranger")):
            if not os.path.exists(cls.p(key + ".key")):
                cls.run_("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", cls.p(key + ".key"))
            cls.run_("req", "-new", "-key", cls.p(key + ".key"), "-subj", "/CN=" + cn, "-config", cls.p("c.cnf"), "-out", cls.p("r.csr"))
            signer = ["-CA", cls.p(by + ".crt"), "-CAkey", cls.p(by + ".key")] if by else ["-signkey", cls.p(key + ".key")]
            cls.run_("x509", "-req", "-in", cls.p("r.csr"), *signer, "-set_serial", str(10 + len(cls.der)), "-days", "2", "-sha256",
                     "-extfile", cls.p("c.cnf"), "-extensions", kind, "-out", cls.p(name + ".crt"))
            with open(cls.p(name + ".crt"), "rb") as f:
                cls.der[name] = KI._first_pem_der(f.read())
        cls.now = time.strftime("%Y%m%d%H%M%SZ", time.gmtime()).encode()   # after the certificates: they are valid at it

    @classmethod
    def p(cls, name):
        return os.path.join(cls.d, name)

    @staticmethod
    def run_(*a, **k):
        return subprocess.run([EXE, *a], check=True, capture_output=True, timeout=60, **k).stdout

    def token(self, when=None, ext=b"", names=("tsa",), certs=("tsa", "sub"), key_id=False, more=b""):
        tst = tlv(0x30, b"\x02\x01\x01" + oid("2a0304") + tlv(0x30, SHA256 + tlv(0x04, DIGEST)) + b"\x02\x01\x07"
                  + tlv(0x18, self.now if when is None else when) + ext)
        ids = b"".join(tlv(0x30, tlv(0x04, hashlib.sha256(self.der[n]).digest())) for n in names)
        attrs = b"".join(sorted(tlv(0x30, oid(k) + tlv(0x31, v)) for k, v in (
            ("2a864886f70d010903", oid("2a864886f70d0109100104")), ("2a864886f70d010904", tlv(0x04, hashlib.sha256(tst).digest())),
            ("2a864886f70d010910022f", tlv(0x30, tlv(0x30, ids))))))
        signature = self.run_("dgst", "-sha256", "-sign", self.p("tsa.key"), input=tlv(0x31, attrs))
        tbs = KI._items(KI._items(KI._one(self.der["tsa"], "c", 0x30), "c")[0][1], "t")
        sid = (b"\x02\x01\x03" + tlv(0x80, hashlib.sha1(KI._items(tbs[6][1], "k")[1][1][1:]).digest()) if key_id else   # nosec B324 - RFC 5280 4.2.1.2 (1)
               b"\x02\x01\x01" + tlv(0x30, tlv(0x30, tbs[3][1]) + tlv(0x02, tbs[1][1])))
        signer = tlv(0x30, sid + SHA256 + tlv(0xA0, attrs) + tlv(0x30, oid("2a8648ce3d040302")) + tlv(0x04, signature))
        sd = tlv(0x30, b"\x02\x01\x03" + tlv(0x31, SHA256) + tlv(0x30, oid("2a864886f70d0109100104") + tlv(0xA0, tlv(0x04, tst)))
                 + tlv(0xA0, b"".join(self.der[c] for c in certs) + more) + tlv(0x31, signer))
        return tlv(0x30, b"\x30\x03\x02\x01\x00" + tlv(0x30, oid("2a864886f70d010702") + tlv(0xA0, sd)))

    def ask(self, anchors=("root",), **token):
        """(verified, the reasons) for the two forms of sid, now and at genTime: one answer, or the test fails"""
        with open(self.p("roots.pem"), "wb") as f:
            f.write(b"".join(KI._pem(self.der[a]) for a in anchors))
        got = [T.verify(base64.b64encode(self.token(key_id=k, **token)).decode(), DIGEST.hex(), ca_file=self.p("roots.pem"), **mode)
               for k in (False, True) for mode in ({}, {"at_gen_time": True})]
        self.assertEqual(len({r["verified"] for r in got}), 1, got)
        for r in got:
            self.assertEqual(r["verified"], "reason" not in r, r)
            self.assertIs(r["crypto_verified"], r["verified"], r)   # the imprint is always the one asked
        return got[0]["verified"], [r.get("reason") for r in got]

    QC = "2b06010505070103"   # qcStatements, ETSI EN 319 422 9.1

    def test_good_tokens(self):
        for token in ({}, {"when": self.now[:-1] + b".5Z"}, {"ext": extension("2a0305", b"")}, {"ext": extension(self.QC, b"")},
                      {"ext": extension("2a0305", b"\x01\x01\x00")}, {"ext": extension(self.QC, b"\x01\x01\x00")},
                      {"ext": b"\x01\x01\xff\x02\x02\x00\x80"}):   # ordering and nonce
            with self.subTest(token):
                self.assertIs(self.ask(**token)[0], True)

    def test_a_member_out_of_form_or_critical(self):
        for ext in [extension(kind, critical) for kind in ("2a0305", self.QC) for critical in (
                b"\x01\x01\xff", b"\x01\x01\x01", b"\x01\x00", b"\x01\x02\xff\xff", b"\x02\x01\xff", b"\x01\x01\x00" * 2)] + [
                b"\x01\x01\x01", b"\x01\x00", b"\x02\x00", b"\x02\x02\x00\x01", b"\x02\x02\xff\xff"]:   # ordering, nonce
            with self.subTest(ext):
                self.assertIs(self.ask(ext=ext)[0], False)

    def test_each_form_of_the_time(self):
        n = self.now
        for when in (n[:-3] + b"Z", n[:-5] + b"Z", n[:-1], n[:-1] + b"+0000", n[:-1] + b"+0100", n[:-1] + b",5Z", n[:-1] + b".Z",
                     n[:-1] + b".50Z", n[:4] + b"1301000000Z", n[:8] + b"240000Z", n[:-3] + b"60Z", n[:-1] + b"z", n + b" ", b"", b"now"):
            with self.subTest(when):
                self.assertIs(self.ask(when=when)[0], False)

    def test_the_certificates_named(self):
        both = ("tsa", "sub", "twin")
        for names, certs, anchors, want in (
                (("sub",), ("tsa", "sub"), ("root",), True), (("sub", "root"), ("tsa", "sub"), ("root",), True),
                (("root", "sub"), ("tsa", "sub", "root"), ("root",), True), (("sub",), both, ("root",), True),
                (("twin",), both, ("root",), True), (("sub", "twin"), both, ("root",), False),
                (("sub", "cross"), ("tsa", "sub", "cross"), ("root", "root2"), True),
                (("sub", "cross"), ("tsa", "sub", "cross"), ("root",), False),
                (("stranger",), ("tsa", "sub", "stranger"), ("root",), False), (("root",), ("tsa", "sub"), ("root",), False),
                (("sub", "stranger"), ("tsa", "sub"), ("root",), False),
                (("sub", "stranger"), ("tsa", "sub", "stranger"), ("root", "root2"), False)):
            for order in itertools.permutations(certs):   # openssl's answer can depend on it
                with self.subTest(names, certs=order, anchors=anchors):
                    self.assertIs(self.ask(names=("tsa",) + names, certs=order, anchors=anchors)[0], want)

    def test_each_fault_and_every_pair(self):
        faults = {"genTime": {"when": self.now[:-3] + b"Z"}, "critical extension": {"ext": extension("2a0305")},
                  "names": {"names": ("tsa", "sub", "stranger")}}
        for n in (1, 2, 3):
            for some in itertools.combinations(faults, n):
                with self.subTest(some):
                    ok, why = self.ask(**{k: v for f in some for k, v in faults[f].items()})
                    self.assertIs(ok, False)
                    if some == ("critical extension",):
                        self.assertEqual(set(why), {"the token has a critical extension"})

    def test_the_core_judges_at_the_instant_asked(self):
        """a token refused at `at_time`, when its certificates have ended, is not taken for what it is today"""
        for key_id in (False, True):
            for names in (("tsa",), ("tsa", "sub")):
                reply = base64.b64encode(self.token(key_id=key_id, names=names)).decode()
                with open(self.p("roots.pem"), "wb") as f:
                    f.write(KI._pem(self.der["root"]))
                got = [T.verify(reply, DIGEST.hex(), ca_file=self.p("roots.pem"), at_time=int(time.time()) + days * 86400)["verified"]
                       for days in (0, 30)]
                self.assertEqual(got, [True, False])

    def test_anchors_with_the_trust_settings_of_openssl(self):
        """a file of `TRUSTED CERTIFICATE`: a token openssl takes is judged by rule 10 with the anchors openssl loads; the core does
        not read such a file, so it is not asked to take a token refused so far: with the signer named by its key identifier, more
        than one certificate named is still refused, a valid list too"""
        with open(self.p("trusted.pem"), "wb") as f:
            f.write(self.run_("x509", "-in", self.p("root.crt"), "-trustout", "-addtrust", "timeStamping"))
        with open(self.p("trusted.pem"), "rb") as f:
            self.assertIn(b"-----BEGIN TRUSTED CERTIFICATE-----", f.read())

        def ask(key_id, **token):
            return T.verify(base64.b64encode(self.token(key_id=key_id, **token)).decode(), DIGEST.hex(), ca_file=self.p("trusted.pem"))["verified"]
        valid = {"names": ("tsa", "sub", "root"), "certs": ("tsa", "sub", "root")}
        self.assertEqual([ask(False), ask(True), ask(False, **valid), ask(True, **valid)], [True, True, True, False])
        for key_id in (False, True):
            self.assertIs(ask(key_id, when=self.now[:-3] + b"Z"), False)
            self.assertIs(ask(key_id, ext=extension("2a0305")), False)
            self.assertIs(ask(key_id, names=("tsa", "sub", "stranger")), False)

    def unneeded(self):
        """certificates of no path to the TSA, (well-formed, malformed): with a key admitted and with one that is not (openssl is
        then not given it, and until 0.19.0 nobody read it)"""
        if not os.path.exists(self.p("weak.der")):
            self.run_("req", "-x509", "-newkey", "rsa:1024", "-nodes", "-keyout", self.p("weak.key"), "-subj", "/CN=weak", "-days", "2",
                      "-config", self.p("c.cnf"), "-extensions", "ca", "-outform", "DER", "-out", self.p("weak.der"))
        with open(self.p("weak.der"), "rb") as f:
            weak = f.read()
        good, bad = {"admitted": self.der["stranger"], "weak": weak}, {}
        for name, cert in good.items():
            body, algorithm, signature = KI._items(KI._one(cert, "c", 0x30), "c")
            tbs = KI._items(body[1], "t")
            self.assertEqual([t for t, _ in tbs[:7]], [0xA0, 0x02, 0x30, 0x30, 0x30, 0x30, 0x30])

            def made(changed, tag=0x30, end=b""):
                fields = b"".join(tlv(*changed.get(i, f)) for i, f in enumerate(tbs))
                return tlv(0x30, tlv(tag, fields) + tlv(*algorithm) + tlv(*signature) + end)
            self.assertEqual(made({}), cert)
            bad.update({(name, "tbs is a SET"): made({}, 0x31), (name, "a member too many"): made({}, end=b"\x05\x00"),
                        (name, "no dates"): made({4: (0x30, b"")}), (name, "a serial number of no octets"): made({1: (2, b"")}),
                        (name, "a key without its bits"): made({6: (0x30, KI._items(tbs[6][1], "k")[0][1])}),
                        (name, "a SET"): b"\x31" + cert[1:], (name, "another choice"): b"\xa4" + cert[1:]})
        bad.update({"empty": b"\x30\x00", "NULL": b"\x05\x00"})
        # RFC 5652 10.2.2: an attribute certificate may be there; openssl cms takes it as a SEQUENCE, and does not read inside
        return {**good, "attribute certificate": tlv(0xA2, b"\x05\x00")}, bad

    MALFORMED = ("a certificate the token carries is malformed; the check does not need it and the signature of the TSA "
                 "does not cover it")

    def test_a_certificate_more_than_needed(self):
        for name, cert in self.unneeded()[0].items():
            for more in (cert, cert * 2, cert + self.unneeded()[0]["weak"]):
                with self.subTest(name):
                    self.assertIs(self.ask(more=more)[0], True)

    def test_a_malformed_certificate_not_needed(self):
        good, bad = self.unneeded()
        twice = [(n, bad[n]) for n in (("weak", "no dates"), ("admitted", "no dates"))]
        for (name, cert), (other, beside) in itertools.product(bad.items(), [("nothing", b""), *good.items(), *twice]):
            with self.subTest(name=name, beside=other):
                taken, why = self.ask(more=cert + beside)
                self.assertIs(taken, False)
                if name[0] == "weak" and other != ("admitted", "no dates"):   # else openssl was given one, and said its own words
                    self.assertEqual(why, [self.MALFORMED] * 4)

    def test_a_malformed_certificate_and_another_fault(self):
        """every fault with each of the others: none hides the other"""
        cert = self.unneeded()[1]["weak", "no dates"]
        self.assertEqual(self.ask(more=cert), (False, [self.MALFORMED] * 4))
        for fault in ({"when": self.now[:-1]}, {"ext": extension("2a0305")}, {"names": ("tsa", "sub", "stranger")}, {"certs": ("sub",)},
                      {"anchors": ("root2",)}):
            with self.subTest(fault):
                taken, why = self.ask(more=cert, **fault)
                self.assertIs(taken, False)
                self.assertNotIn(self.MALFORMED, why)   # the reason is of the fault found first: the token is read whole only when taken

    def test_a_malformed_certificate_and_another_imprint(self):
        """0.20.0: the signature of such a token is not taken either (`crypto_verified`) when the imprint is not the one asked. The
        control: with the signer named by its key identifier the good token is `crypto_verified` there"""
        with open(self.p("roots.pem"), "wb") as f:
            f.write(KI._pem(self.der["root"]))

        def ask(**token):
            return T.verify(base64.b64encode(self.token(**token)).decode(), "ab" * 32, ca_file=self.p("roots.pem"))
        self.assertEqual([ask(key_id=True)[k] for k in ("verified", "crypto_verified")], [False, True])
        for cert in self.unneeded()[1].values():
            for key_id in (False, True):
                with self.subTest(cert=cert[:8], key_id=key_id):
                    got = ask(key_id=key_id, more=cert)
                    self.assertEqual([got[k] for k in ("verified", "crypto_verified")], [False, False])

    def test_an_openssl_that_does_not_say_whether_it_read_the_token(self):
        """0.20.0: `cms -cmsout` ends with 2 also for a file it cannot open: without its words on the input there is no verdict"""
        with open(self.p("roots.pem"), "wb") as f:
            f.write(KI._pem(self.der["root"]))
        real = subprocess.run

        def run(argv, *a, **k):
            if "-cmsout" in argv:
                return subprocess.CompletedProcess(argv, 2, stdout=b"", stderr=b"Can't open \"whole.der\" for reading, No such file or directory\n"
                                                   b"409701E1E27F0000:error:80000002:system library:BIO_new_file:No such file or directory\n")
            return real(argv, *a, **k)
        for key_id in (False, True):
            reply = base64.b64encode(self.token(key_id=key_id)).decode()
            self.assertIs(T.verify(reply, DIGEST.hex(), ca_file=self.p("roots.pem"))["verified"], True)
            with mock.patch.object(T.subprocess, "run", run), self.assertRaises(T.CheckNotRun):
                T.verify(reply, DIGEST.hex(), ca_file=self.p("roots.pem"))

    def test_a_status_with_a_member_too_many(self):
        """0.20.0: the status is outside the token and under no signature, and `openssl ts` does not read one with a member that is
        not of RFC 3161 2.4.2: one answer for the two forms of sid (until 0.19.0 a signer named by its key identifier was taken)"""
        with open(self.p("roots.pem"), "wb") as f:
            f.write(KI._pem(self.der["root"]))
        for status in (b"\x02\x01\x00\x05\x00", b"\x02\x01\x00\x04\x03abc", b"\x02\x01\x00\x03\x02\x07\x80",
                       b"\x02\x01\x02", b"\x02\x01\x03"):   # the last two: a rejection and a wait, the same reason with a token inside
            got = []
            for key_id in (False, True):
                inner = KI._one(self.token(key_id=key_id), "TimeStampResp", 0x30)
                self.assertEqual(inner[:5], b"\x30\x03\x02\x01\x00")
                reply = tlv(0x30, tlv(0x30, status) + inner[5:])
                got.append(T.verify(base64.b64encode(reply).decode(), DIGEST.hex(), ca_file=self.p("roots.pem")))
            with self.subTest(status):
                self.assertEqual([(r["verified"], r.get("reason")) for r in got], [(False, "the TSA did not grant the request")] * 2)

    def test_a_core_without_an_answer_is_a_check_not_run(self):
        """for a token refused so far the core is asked: no answer from it is not a refusal"""
        with open(self.p("roots.pem"), "wb") as f:
            f.write(KI._pem(self.der["root2"]))
        reply = base64.b64encode(self.token()).decode()
        self.assertIs(T.verify(reply, DIGEST.hex(), ca_file=self.p("roots.pem"))["verified"], False)
        with mock.patch.object(T.rfc3161, "token_check", return_value=lambda *a: ("not_established", "not_run")):
            with self.assertRaises(T.CheckNotRun):
                T.verify(reply, DIGEST.hex(), ca_file=self.p("roots.pem"))


if __name__ == "__main__":
    unittest.main()
