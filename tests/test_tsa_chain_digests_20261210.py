#!/usr/bin/env python3
# Copyright 2026 Roberto Locatelli — Apache-2.0
"""0.16.0: no certificate of a TSA chain signed with MD5 or SHA-1, and the order of the certificates of `ca_file` decides
nothing; both forms of `sid`, and the signer's chain of extract_validation_material. Positive control, measured on
0.15.0: MD5 and SHA-1 were `verified: True`, and a valid token was `verified: False` when another CA of the same name
came first."""
import base64
import itertools
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_tsa_signer_key_id_20261117 as K  # noqa: E402
from omega_evidence import timestamp as T  # noqa: E402

EXT = ("[ x_ca ]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign\nsubjectKeyIdentifier = none\n"
       "authorityKeyIdentifier = none\n[ x_tsa ]\nextendedKeyUsage = critical,timeStamping\nbasicConstraints = CA:FALSE\n"
       "subjectKeyIdentifier = hash\nauthorityKeyIdentifier = none\n"
       "[ x_ca0 ]\nbasicConstraints = critical,CA:TRUE,pathlen:0\nkeyUsage = critical,keyCertSign\nsubjectKeyIdentifier = none\n"
       "authorityKeyIdentifier = none\n")


@unittest.skipUnless(K.EXE, "needs openssl")
class ChainDigestsAndOrder(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.d = td.name
        with open(self.p("ext.cnf"), "w", encoding="utf-8") as f:
            f.write(EXT)

    def p(self, n):
        return os.path.join(self.d, n)

    def cert(self, name, cn, ext, by=None, md="sha256"):
        """an RSA certificate (ECDSA has no MD5 identifier) with no authorityKeyIdentifier, signed by `by` or by itself"""
        K._run(K.EXE, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", self.p(name + ".key"))
        K._run(K.EXE, "req", "-new", "-key", self.p(name + ".key"), "-subj", "/CN=" + cn, "-out", self.p(name + ".csr"))
        signer = ["-CA", self.p(by + ".crt"), "-CAkey", self.p(by + ".key")] if by else ["-signkey", self.p(name + ".key")]
        K._run(K.EXE, "x509", "-req", "-in", self.p(name + ".csr"), *signer, "-set_serial", "9", "-" + md, "-days", "2",
               "-extfile", self.p("ext.cnf"), "-extensions", ext, "-out", self.p(name + ".crt"))

    def check(self, issuer, anchors, want, chain=2, key_id=True):
        """both forms of `sid`, every order of `anchors`; the token carries tsa.crt and `issuer`; `chain`: the certificates
        of the signer's chain, None when the token does not carry it whole"""
        lab = K.Lab(tempfile.mkdtemp(dir=self.d), "lab")
        for mine, theirs in (("tsa", "tsa"), (issuer, "ca")):
            for e in (".crt", ".key"):
                with open(self.p(mine + e), "rb") as f, open(lab.j(theirs + e), "wb") as g:
                    g.write(f.read())
        tsr = lab.tsr()
        for form in (tsr, K.reply(lab.resign(lab.tstinfo(tsr)))) if key_id else (tsr,):
            for order in itertools.permutations(anchors):
                with open(self.p("bundle.pem"), "wb") as out:
                    for n in order:
                        with open(self.p(n + ".crt"), "rb") as f:
                            out.write(f.read())
                b64 = base64.b64encode(form).decode()
                v = T.verify(b64, K.DIGEST, ca_file=self.p("bundle.pem"))
                self.assertIs(v["verified"], want, (order, v))
                if form is not tsr:
                    continue                # `openssl ts -reply` reads no token of the other form
                with mock.patch.object(T._crl_fetch, "fetch", side_effect=AssertionError("no URL here")):
                    m = T.extract_validation_material(b64, fetch_crl=True, ca_file=self.p("bundle.pem"), expected_digest_hex=K.DIGEST)
                self.assertEqual((m["token_verified"], m["crl_fetch"].get("chain_certificates")),
                                 (want, chain if want else None), (order, m["crl_fetch"]))

    def test_md5_and_sha1(self):
        self.cert("root", "r", "x_ca")
        for md, want in (("sha256", True), ("sha1", False), ("md5", False)):
            self.cert("sub", "s", "x_ca", "root", md)        # the intermediate
            self.cert("tsa", "t", "x_tsa", "sub")
            self.check("sub", ["root"], want)
            self.cert("sub", "s", "x_ca", md=md)             # a root given: its signature on itself is no link
            self.cert("tsa", "t", "x_tsa", "sub")
            self.check("sub", ["sub"], True)
            self.cert("tsa", "t", "x_tsa", "sub", md)        # the TSA certificate
            self.check("sub", ["sub"], want)

    def test_every_order_of_anchors_of_one_name(self):
        for n, cn, by in (("root", "r", None), ("root2", "r", None), ("sub", "s", "root"), ("sub2", "s", "root2")):
            self.cert(n, cn, "x_ca", by)
        self.cert("tsa", "t", "x_tsa", "sub")
        self.check("sub", ["root", "root2"], True)
        self.check("sub", ["root", "root2", "sub2"], True)
        self.check("sub", ["root2", "sub2"], False)
        self.check("sub", ["root2", "sub2", "sub"], False)   # no path to a root given
        self.cert("other", "o", "x_ca")                      # the token carries no CA of its chain: the intermediate is found
        self.check("other", ["sub", "root2", "root"], True, chain=1)                         # in the file, then its root
        self.check("other", ["sub", "root2"], False)

    def test_a_certificate_that_reaches_no_root_stays_out_of_the_signers_chain(self):
        """the token carries, beside its intermediate, a certificate of the same name and key issued by a CA of ca_file
        that has no root there: found by the search, refused by the check that follows, so its URLs are never asked"""
        for n, cn, by in (("root", "r", None), ("ghost", "g", None), ("mid", "m", "ghost"), ("sub", "s", "root")):
            self.cert(n, cn, "x_ca", by)
        self.cert("tsa", "t", "x_tsa", "sub")
        K._run(K.EXE, "req", "-new", "-key", self.p("sub.key"), "-subj", "/CN=s", "-out", self.p("twin.csr"))
        K._run(K.EXE, "x509", "-req", "-in", self.p("twin.csr"), "-CA", self.p("mid.crt"), "-CAkey", self.p("mid.key"), "-set_serial",
               "9", "-sha256", "-days", "2", "-extfile", self.p("ext.cnf"), "-extensions", "x_ca", "-out", self.p("twin.crt"))
        with open(self.p("both.crt"), "wb") as out, open(self.p("both.key"), "wb") as key:
            for n in ("sub", "twin"):
                with open(self.p(n + ".crt"), "rb") as f:
                    out.write(f.read())
            with open(self.p("sub.key"), "rb") as f:
                key.write(f.read())
        self.check("both", ["root", "mid"], True, chain=2, key_id=False)   # `openssl verify` (the other form) goes up the twin

    def test_a_certificate_the_file_rejects_stays_rejected(self):
        """a TRUSTED CERTIFICATE block with `-addreject`: no subset of ca_file is tried, in any order. Positive control,
        measured on 5b06dc1: verified True"""
        for n, cn, by in (("root", "r", None), ("sub", "s", "root"), ("other", "o", None)):
            self.cert(n, cn, "x_ca", by)
        self.cert("tsa", "t", "x_tsa", "sub")
        K._run(K.EXE, "x509", "-in", self.p("sub.crt"), "-addreject", "anyExtendedKeyUsage", "-trustout", "-out", self.p("no.crt"))
        self.check("sub", ["root", "other"], True)           # control: the same chain without the block
        self.check("sub", ["no", "root"], False)
        self.check("sub", ["no", "root", "other"], False)
        with open(self.p("bad.crt"), "wb") as f:             # a block openssl cannot load: the file is refused as before
            f.write(b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")
        self.check("sub", ["root", "bad", "other"], False)
        with open(self.p("root.crt"), "rb") as f, open(self.p("hid.crt"), "wb") as g:
            g.write(b"# " + f.read())                    # a BEGIN line that does not start its line: no block for openssl
        self.check("sub", ["hid", "other"], False)

    def test_two_certificates_of_one_ca(self):
        """one key, one name: the one that leads to no root of the file, or is signed with SHA-1, does not hide the other"""
        for n, cn, by in (("root", "r", None), ("gone", "g", None), ("sub", "s", "root"), ("other", "o", None)):
            self.cert(n, cn, "x_ca", by)
        self.cert("tsa", "t", "x_tsa", "sub")
        for twin, by, md in (("dead", "gone", "sha256"), ("weak", "root", "sha1")):
            K._run(K.EXE, "x509", "-req", "-in", self.p("sub.csr"), "-CA", self.p(by + ".crt"), "-CAkey", self.p(by + ".key"),
                   "-set_serial", "8", "-" + md, "-days", "2", "-extfile", self.p("ext.cnf"), "-extensions", "x_ca", "-out",
                   self.p(twin + ".crt"))
            self.check("other", ["sub", twin, "root"], True, chain=1)
        self.check("other", ["weak", "root"], False)

    def test_a_limit_of_one_of_two_certificates_of_one_ca(self):
        """the pathlen of one certificate of `sub` refuses a path that the other allows: no order of the file decides"""
        self.cert("root", "r", "x_ca")
        self.cert("sub", "s", "x_ca", "root")
        K._run(K.EXE, "x509", "-req", "-in", self.p("sub.csr"), "-CA", self.p("root.crt"), "-CAkey", self.p("root.key"), "-set_serial",
               "8", "-sha256", "-days", "2", "-extfile", self.p("ext.cnf"), "-extensions", "x_ca0", "-out", self.p("short.crt"))
        self.cert("low", "l", "x_ca", "sub")
        self.cert("tsa", "t", "x_tsa", "low")
        self.cert("other", "o", "x_ca")                       # the token does not carry `low`
        self.check("other", ["root", "short", "low"], False, key_id=False)
        self.check("other", ["root", "sub", "short", "low"], True, chain=1, key_id=False)

    def test_an_openssl_that_checks_nothing_gives_no_verdict(self):
        """exit 0 without a word, as LibreSSL 4.4.1 on a configuration of OpenSSL 3; a configuration or a library missing;
        for every command, and for `ts -verify` alone"""
        real = subprocess.run
        lab = K.Lab(self.d, "lab")
        tsr = lab.tsr()
        for form in (tsr, K.reply(lab.resign(lab.tstinfo(tsr)))):
            b64 = base64.b64encode(form).decode()
            self.assertTrue(T.verify(b64, K.DIGEST, ca_file=lab.j("ca.crt"))["verified"])
            for code, err in ((0, ""), (0, "Error configuring OpenSSL\n1:error\n"), (1, "usage: verify [-CAfile file]\n"),
                              (1, "WARNING: can't open config file: /x\nusage:\n"), (0, "Verification: \n")):
                for only in ("", "ts", "verify"):
                    def run(argv, *a, **k):
                        if argv[1] != only and only or only == "ts" and "-verify" not in argv:
                            return real(argv, *a, **k)
                        e = err if k.get("text") else err.encode()
                        return subprocess.CompletedProcess(argv, code, stdout=e[:0], stderr=e)
                    if only == ("verify" if form is tsr else "ts"):
                        continue                         # this form of `sid` does not use that command
                    with self.subTest(code=code, err=err, only=only), mock.patch.object(T.subprocess, "run", run), \
                            self.assertRaises(T.CheckNotRun):
                        T.verify(b64, K.DIGEST, ca_file=lab.j("ca.crt"))
        self.assertIn("exit 127", T._no_verdict(["ts", "-verify"], 127, "", "x") if os.name != "nt" else "exit 127")

    def test_openssl_1_1_1_gives_no_verdict(self):
        """as OpenSSL 1.1.1w, which accepts SHA-1 at -auth_level 1: no verdict on a valid token"""
        real = subprocess.run

        def old(argv, *a, **k):
            if "-propquery" in argv:
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr="ts: Unrecognized flag propquery\n")
            return real(argv, *a, **k)
        lab = K.Lab(self.d, "lab")
        b64 = base64.b64encode(lab.tsr()).decode()
        with mock.patch.object(T.subprocess, "run", old), self.assertRaises(T.CheckNotRun):
            T.verify(b64, K.DIGEST, ca_file=lab.j("ca.crt"))

    def test_an_openssl_that_crashes_gives_no_verdict(self):
        """up to 0.15.0 a valid token was `verified: False` when openssl was killed"""
        real = subprocess.run
        lab = K.Lab(self.d, "lab")
        b64 = base64.b64encode(lab.tsr()).decode()
        self.assertTrue(T.verify(b64, K.DIGEST, ca_file=lab.j("ca.crt"))["verified"])

        def dead(code):
            return lambda argv, *a, **k: (subprocess.CompletedProcess(argv, code, stdout="", stderr="") if "-verify" in argv
                                          else real(argv, *a, **k))
        with mock.patch.object(T.subprocess, "run", dead(-11)), self.assertRaises(T.CheckNotRun):
            T.verify(b64, K.DIGEST, ca_file=lab.j("ca.crt"))
        with mock.patch.object(T.subprocess, "run", dead(0xC0000005)), mock.patch.object(T.os, "name", "nt"), \
                self.assertRaises(T.CheckNotRun):
            T._run_openssl(["openssl", "ts", "-verify"])

    def test_an_openssl_without_the_option_gives_no_verdict(self):
        # LibreSSL (apps.c), OpenSSL 3 and 4, OpenSSL 1.1.1w (two forms, by command)
        for err in (b"unknown option '-auth_level'\n", b"ts: Unknown option: -auth_level\n", b"verify: Option unknown option -no-CAstore\n",
                    b"ts: Unrecognized flag propquery\n"):
            with self.assertRaises(T.CheckNotRun):
                T._run_openssl([sys.executable, "-c", "import sys; sys.stderr.buffer.write(%r); sys.exit(1)" % err],
                               capture_output=True)
        r = T._run_openssl([sys.executable, "-c", "import sys; sys.stderr.write('Status info: unknown option'); sys.exit(1)"],
                           capture_output=True)
        self.assertEqual(r.returncode, 1)                    # the same words inside another text are an answer

    TO_INSTALL = (": install OpenSSL 3.0 or later and put its folder first on PATH (macOS, whose own openssl is LibreSSL: `brew install "
                  "openssl@3`, then the folder bin of `brew --prefix openssl@3`)")

    def test_the_openssl_there_is_and_what_to_install(self):
        """0.20.0: a check not made for an openssl that is not OpenSSL 3 says which one it found, without its path"""
        real, lab = subprocess.run, K.Lab(self.d, "lab")
        b64 = base64.b64encode(lab.tsr()).decode()
        for says, found in (("LibreSSL 3.3.6\n", "LibreSSL 3.3.6"), ("LibreSSL 4.4.1\r\n", "LibreSSL 4.4.1"),
                            ("OpenSSL 1.1.1w  11 Sep 2023\n", "OpenSSL 1.1.1w"), ("OpenSSL 2.9.9\n", "OpenSSL 2.9.9"),
                            ("OpenSSL 3.0.22 25 Aug 2026\n", None), ("OpenSSL 10.0.0 1 Jan 2040\n", None), ("", None), ("BoringSSL\n", None),
                            ("x LibreSSL 3.3.6\n", None), (OSError(12, "x"), None), (subprocess.TimeoutExpired("openssl", 5), None)):
            def run(argv, *a, **k):
                if argv[1:] == ["version"]:
                    if isinstance(says, Exception):
                        raise says
                    return subprocess.CompletedProcess(argv, 0, stdout=says.encode(), stderr=b"")
                if "-auth_level" in argv:
                    err = "unknown option '-auth_level'\n"
                    return subprocess.CompletedProcess(argv, 1, stdout="", stderr=err if k.get("text") else err.encode())
                return real(argv, *a, **k)
            with self.subTest(says), mock.patch.object(T.subprocess, "run", run), self.assertRaises(T.CheckNotRun) as c:
                T.verify(b64, K.DIGEST, ca_file=lab.j("ca.crt"))
            self.assertEqual(str(c.exception), "openssl gave no verdict here: OSError: this openssl does not know an option of `ts` (OpenSSL 3.0 "
                             "or later is needed)" + ("; the openssl on PATH is " + found + self.TO_INSTALL if found else ""))
            if found:   # whole, where a text of an exception is cut
                with mock.patch.object(T.subprocess, "run", run):
                    m = T.extract_validation_material(b64, fetch_crl=True, ca_file=lab.j("ca.crt"), expected_digest_hex=K.DIGEST)
                self.assertIs(m["token_verified"], None)
                self.assertIn(found + self.TO_INSTALL, m["crl_fetch"]["reason"])
                with mock.patch.object(T, "_signer_chain", side_effect=T.CheckNotRun("x" * 110 + found + self.TO_INSTALL)):   # the other place
                    m = T.extract_validation_material(b64, fetch_crl=True, ca_file=lab.j("ca.crt"), expected_digest_hex=K.DIGEST)
                self.assertIs(m["token_verified"], True)
                self.assertIn(found + self.TO_INSTALL, m["crl_fetch"]["reason"])
        self.assertEqual(T.openssl_missing(None), "there is no openssl on PATH" + self.TO_INSTALL)


if __name__ == "__main__":
    unittest.main()
