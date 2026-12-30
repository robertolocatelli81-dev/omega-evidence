#!/usr/bin/env python3
# Copyright 2026 Roberto Locatelli — Apache-2.0
"""0.19.0: what a good signature and a good path do not say of a time-stamp token, rule 10 of the common core
(omega-nucleo-comune, README): the form of genTime, a critical extension, the certificates the token
names. Tokens signed here with the key of a test TSA by `openssl dgst`, in both forms of `sid`; every fault alone and with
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

    def token(self, when=None, ext=b"", names=("tsa",), certs=("tsa", "sub"), key_id=False):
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
                 + tlv(0xA0, b"".join(self.der[c] for c in certs)) + tlv(0x31, signer))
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
