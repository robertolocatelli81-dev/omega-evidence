#!/usr/bin/env python3
# Copyright 2026 Roberto Locatelli — Apache-2.0
"""interop.sdjwt.verify(x5c_trust_anchors=...) (0.16.0): the issuer key of an SD-JWT VC from its `x5c` header, under the
CA certificates the caller trusts (OpenID4VC HAIP 1.0 §6.1.1; draft-ietf-oauth-sd-jwt-vc-28 §2.5; RFC 7515 §4.1.6)."""
import base64
import datetime
import itertools
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from omega_evidence.interop import sdjwt  # noqa: E402
import test_sdjwt_es256_typ_20261117 as E  # noqa: E402

if E.HAVE:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519
    from cryptography.x509.oid import NameOID

NOW = 1_800_000_000
DAY = 86400
ISS = "https://issuer.example"


@unittest.skipUnless(E.HAVE and shutil.which("openssl"), "needs the cryptography package and openssl")
class X5c(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.d = td.name
        self.certs, self.keys = {}, {}
        self.cert("root", ca=True)
        self.cert("sub", "root", ca=True)
        self.cert("leaf", "sub", uri=ISS)

    def cert(self, name, by=None, cn=None, ca=False, uri=None, usage=True, start=-DAY, end=DAY, key=None, md=None, eku=None, ids=False):
        self.keys[name] = key = key or ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn or name)])
        when = [datetime.datetime.fromtimestamp(NOW + s, datetime.timezone.utc) for s in (start, end)]
        b = x509.CertificateBuilder(subject_name=subject, issuer_name=self.certs[by].subject if by else subject,
                                    public_key=key.public_key(), serial_number=x509.random_serial_number(),
                                    not_valid_before=when[0], not_valid_after=when[1])
        b = b.add_extension(x509.BasicConstraints(ca, None), True)
        b = b.add_extension(x509.KeyUsage(usage and not ca, False, False, False, not usage, ca, False, False, False), True)
        if uri:
            b = b.add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)]), False)
        if eku:
            b = b.add_extension(x509.ExtendedKeyUsage([eku]), True)
        signer = self.keys[by or name]
        if ids:   # RFC 5280 §4.2.1.1, §4.2.1.2
            b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), False)
        ed = isinstance(signer, ed25519.Ed25519PrivateKey)
        self.certs[name] = b.sign(signer, None if ed else md or hashes.SHA256())

    def b64(self, name):
        return base64.b64encode(self.certs[name].public_bytes(serialization.Encoding.DER)).decode()

    def anchors(self, *names):
        path = os.path.join(self.d, "anchors.pem")
        with open(path, "wb") as f:
            f.write(b"".join(self.certs[n].public_bytes(serialization.Encoding.PEM) for n in names))
        return path

    def check(self, chain=("leaf", "sub"), anchors=("root",), now=NOW, key="leaf", alg="ES256", x5c=None, **kw):
        header = {"alg": alg, "typ": "dc+sd-jwt", "x5c": [self.b64(n) for n in chain] if x5c is None else x5c}
        return sdjwt.verify(E.token(self.keys[key], header, **kw), now=now, x5c_trust_anchors=self.anchors(*anchors))

    def refused(self, why, **kw):
        r = self.check(**kw)
        self.assertIs(r["verified"], False, r)
        self.assertIn(why, r["error"])

    def test_the_chain_gives_the_key(self):
        r = self.check()
        self.assertIs(r["verified"], True, r)
        self.assertEqual(r["disclosed_claims"], {"given_name": "Ada", "age_over_18": True})
        c = r["issuer_certificate"]
        self.assertEqual((c["subject"], c["iss_in_san_uri"], c["trust_anchor_in_x5c"], c["revocation"]),
                         ("CN=leaf", True, False, "not checked"))
        self.assertEqual(c["sha256"], self.certs["leaf"].fingerprint(hashes.SHA256()).hex())
        self.assertIs(self.check(chain=("leaf",), anchors=("sub",))["verified"], True)            # an intermediate as anchor
        r = self.check(chain=("leaf", "sub", "root"))                                             # HAIP: not in x5c; reported
        self.assertEqual((r["verified"], r["issuer_certificate"]["trust_anchor_in_x5c"]), (True, True))
        for plain, want in (({"iss": "https://other.example"}, False), ({"vct": "urn:eudi:pid:1"}, None)):
            r = self.check(plain=plain)
            self.assertEqual((r["verified"], r["issuer_certificate"]["iss_in_san_uri"]), (True, want))
        self.cert("ed", "sub", key=ed25519.Ed25519PrivateKey.generate())
        self.assertIs(self.check(chain=("ed", "sub"), key="ed", alg="EdDSA")["verified"], True)

    def test_only_the_anchors_are_trusted(self):
        self.cert("root2", cn="root", ca=True)
        self.refused("trust anchor", anchors=("root2",))                                          # same name, another key
        self.refused("trust anchor", chain=("leaf", "sub", "root"), anchors=("root2",))           # the root in x5c is no anchor
        self.refused("trust anchor", chain=("leaf",))                                             # the intermediate is missing
        for order in itertools.permutations(("root2", "root")):
            self.assertIs(self.check(anchors=order)["verified"], True, order)
        self.refused("issuer signature invalid", key="sub")                                       # signed by another key

    def test_the_default_store_of_openssl_is_not_read(self):
        self.cert("other", ca=True)
        store = os.path.join(self.d, "store")
        os.mkdir(store)
        with open(os.path.join(store, "root.pem"), "wb") as f:
            f.write(self.certs["root"].public_bytes(serialization.Encoding.PEM))
        name = subprocess.run(["openssl", "x509", "-in", f.name, "-noout", "-subject_hash"], check=True, capture_output=True,
                              text=True).stdout.strip()
        shutil.copy(f.name, os.path.join(store, name + ".0"))
        with unittest.mock.patch.dict(os.environ, {"SSL_CERT_DIR": store, "SSL_CERT_FILE": f.name}):
            self.refused("trust anchor", anchors=("other",))
            self.assertIs(self.check()["verified"], True)

    def test_time(self):
        for when in (NOW - 2 * DAY, NOW + 2 * DAY):
            self.refused("trust anchor", now=when)
        self.cert("old", "root", cn="sub", ca=True, end=-60, key=self.keys["sub"])
        self.refused("trust anchor", chain=("leaf", "old"))

    def test_the_signing_certificate(self):
        self.cert("self", uri=ISS)
        self.refused("self-signed", chain=("self",), anchors=("self",), key="self")
        self.cert("noca", "leaf")
        self.refused("trust anchor", chain=("noca", "leaf", "sub"), key="noca")                   # issued by one that is no CA
        self.cert("agree", "sub", usage=False)
        self.refused("digitalSignature", chain=("agree", "sub"), key="agree")
        self.cert("p384", "sub", key=ec.generate_private_key(ec.SECP384R1()))
        self.refused("ES256 verifies with a P-256 key", chain=("p384", "sub"), key="p384")

    def test_the_extended_key_usage_is_reported(self):
        """RFC 5280 §4.2.1.12: no profile names the purpose of an issuer's certificate, so the caller judges it"""
        self.assertIsNone(self.check()["issuer_certificate"]["extended_key_usage"])
        self.cert("tls", "sub", eku=x509.oid.ExtendedKeyUsageOID.SERVER_AUTH)
        r = self.check(chain=("tls", "sub"), key="tls")
        self.assertEqual((r["verified"], r["issuer_certificate"]["extended_key_usage"]), (True, ["1.3.6.1.5.5.7.3.1"]))

    def test_sha1_link(self):
        """the intermediate signed with SHA-1 (by openssl: cryptography does not sign with it), and with SHA-256 as control"""
        def p(n):
            return os.path.join(self.d, n)
        now = int(time.time())                           # openssl dates its certificate by the clock of the machine
        with unittest.mock.patch.dict(globals(), NOW=now):
            self.cert("root", ca=True)
        for n in ("root", "sub"):
            with open(p(n + ".key"), "wb") as f:
                f.write(self.keys[n].private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()))
        with open(p("root.crt"), "wb") as f:
            f.write(self.certs["root"].public_bytes(serialization.Encoding.PEM))
        with open(p("ext"), "w", encoding="utf-8") as f:
            f.write("basicConstraints = critical,CA:TRUE\n")
        for md, want in (("sha256", True), ("sha1", False)):
            subprocess.run(["openssl", "req", "-new", "-key", p("sub.key"), "-subj", "/CN=sub", "-out", p("csr")], check=True,
                           capture_output=True)
            subprocess.run(["openssl", "x509", "-req", "-in", p("csr"), "-CA", p("root.crt"), "-CAkey", p("root.key"), "-set_serial",
                            "7", "-" + md, "-days", "2", "-extfile", p("ext"), "-out", p("sub.crt")], check=True, capture_output=True)
            with open(p("sub.crt"), "rb") as f:
                self.certs["sub"] = x509.load_pem_x509_certificate(f.read())
            with unittest.mock.patch.dict(globals(), NOW=now):
                self.cert("leaf", "sub", uri=ISS)
            r = self.check(now=now + 60)
            self.assertIs(r["verified"], want, (md, r))
            if not want:
                self.assertIn("trust anchor", r["error"])

    def test_shape_of_x5c(self):
        leaf, sub = self.b64("leaf"), self.b64("sub")
        self.refused("does not certify", chain=("leaf", "root", "sub"))
        self.refused("does not certify", chain=("leaf", "sub", "leaf"))
        for x5c in ([], leaf, None, {}, [1], [leaf, None], [leaf] * 11):
            with self.subTest(x5c=str(x5c)[:20]):
                r = sdjwt.verify(E.token(self.keys["leaf"], {"alg": "ES256", "typ": "dc+sd-jwt", "x5c": x5c}), now=NOW,
                                 x5c_trust_anchors=self.anchors("root"))
                self.assertEqual((r["verified"], "x5c: an array" in r["error"]), (False, True), r)
        url = base64.urlsafe_b64encode(b"\xff\xfe\xfd" + base64.b64decode(leaf)).decode()
        self.refused("does not certify", x5c=[leaf] * 10)                # ten are read
        for bad in (leaf[:-8], leaf + "\n", "", "AAAA", url, base64.b64encode(base64.b64decode(leaf) + b"\0").decode()):
            with self.subTest(bad=bad[-12:]):
                self.refused("not a list of X.509 certificates", x5c=[bad, sub])
        r = sdjwt.verify(E.token(self.keys["leaf"], {"alg": "ES256", "typ": "dc+sd-jwt"}), now=NOW, x5c_trust_anchors=self.anchors("root"))
        self.assertEqual((r["verified"], "no x5c" in r["error"]), (False, True))

    def test_a_folder_not_made_is_a_check_not_run(self):
        """0.18.0: the folder for openssl cannot be made (Windows: whoami not started): not checked here, as openssl not started"""
        import errno
        from omega_evidence import timestamp
        with unittest.mock.patch.object(timestamp, "private_tmpdir", side_effect=PermissionError(errno.EACCES, "x")):
            r = self.check()
        self.assertEqual((r["verified"], r["error"]), (None, "the x5c chain was not checked here: cannot write a temporary file "
                                                       "for openssl: PermissionError: " + os.strerror(errno.EACCES)))
        self.assertIs(self.check()["verified"], True)   # control

    def test_the_caller_picks_one_mechanism(self):
        tok = E.token(self.keys["leaf"], {"alg": "ES256", "typ": "dc+sd-jwt", "x5c": ["not read"]})
        pub = E.jwk(self.keys["leaf"].public_key())
        r = sdjwt.verify(tok, pub, now=NOW)                                  # a key given: the header's x5c decides nothing
        self.assertIs(r["verified"], True)
        self.assertNotIn("issuer_certificate", r)
        for kw in ({}, {"issuer_public_key_b64": pub, "x5c_trust_anchors": self.anchors("root")}):
            self.assertRaises(ValueError, sdjwt.verify, tok, **kw)
        self.assertRaises(OSError, sdjwt.verify, tok, x5c_trust_anchors=os.path.join(self.d, "absent"))
        with open(os.path.join(self.d, "empty"), "w"):
            pass
        self.assertRaises(ValueError, sdjwt.verify, tok, x5c_trust_anchors=os.path.join(self.d, "empty"))

    def test_without_openssl_it_is_not_checked(self):
        with unittest.mock.patch.object(shutil, "which", return_value=None):
            r = self.check()
        self.assertEqual((r["verified"], "not checked here" in r["error"]), (None, True))

    def test_without_cryptography_it_is_not_checked(self):
        header = {"alg": "EdDSA", "typ": "dc+sd-jwt", "x5c": [self.b64("leaf")]}
        tok, path = E.token(self.keys["leaf"], header), self.anchors("sub")
        with unittest.mock.patch.dict(sys.modules, {"cryptography": None}):
            r = sdjwt.verify(tok, now=NOW, x5c_trust_anchors=path)
        self.assertEqual((r["verified"], "cryptography" in r["error"]), (None, True), r)

    def test_the_clock_when_no_time_is_given(self):
        with unittest.mock.patch.object(sdjwt.time, "time", return_value=NOW):
            self.assertIs(self.check(now=None)["verified"], True)
        with unittest.mock.patch.object(sdjwt.time, "time", return_value=NOW + 2 * DAY):
            self.refused("trust anchor", now=None)


if __name__ == "__main__":
    unittest.main()
