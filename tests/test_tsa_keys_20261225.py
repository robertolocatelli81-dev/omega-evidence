#!/usr/bin/env python3
# Copyright 2026 Roberto Locatelli — Apache-2.0
"""0.18.0: every key of a certificate path checked by openssl is judged by rule 6 of the common core (omega-nucleo-comune,
`_nucleo/`): the path of a TSA (timestamp.verify, both forms of `sid`), of the signer's chain whose CRLs are asked, of an `x5c`
(sdjwt) and of a Fulcio certificate (sigstore). Positive control, measured on 0.17.0 with OpenSSL 3.0.22 (test
class names): the refused cases of TsaKeys, X5cKeys and SigstoreKeys were accepted. And the search for the anchors of a file, whose
time grew with the square of its BEGIN lines."""
import base64
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import test_ed25519_order_20261221 as E  # noqa: E402
import test_sdjwt_x5c_20261211 as X  # noqa: E402
import test_sigstore_root_20261211 as G  # noqa: E402
import test_tsa_signer_key_id_20261117 as K  # noqa: E402
from omega_evidence import _tsa_keyid as KI  # noqa: E402
from omega_evidence import preservation as PR  # noqa: E402
from omega_evidence import timestamp as T  # noqa: E402
from omega_evidence.interop import sigstore as S  # noqa: E402
from omega_evidence.pack import build_pack, write_pack  # noqa: E402

P256 = ("ec", "ec_paramgen_curve:P-256")
WEAK = {"RSA 1024": ("rsa", "rsa_keygen_bits:1024"), "secp256k1": ("ec", "ec_paramgen_curve:secp256k1"),
        "P-224": ("ec", "ec_paramgen_curve:secp224r1")}
GOOD = {"RSA 2048": ("rsa", "rsa_keygen_bits:2048"), "RSA 3072": ("rsa", "rsa_keygen_bits:3072"), "P-384": ("ec", "ec_paramgen_curve:P-384")}
R2048 = GOOD["RSA 2048"]


class Path:
    """a root, an intermediate and a TSA, each with a key of its kind; the token carries the intermediate"""

    def __init__(self, td, root=P256, sub=P256, tsa=P256):
        self.lab = K.Lab(tempfile.mkdtemp(dir=td), "x")   # its configuration files; its certificates are replaced here
        j = self.j = self.lab.j
        above = None
        for name, (alg, opt), ext in (("root", root, "v3_ca"), ("ca", sub, "v3_ca"), ("tsa", tsa, "v3_tsa")):
            K._run(K.EXE, "genpkey", "-algorithm", alg, "-pkeyopt", opt, *(["-pkeyopt", "ec_param_enc:named_curve"] if alg == "ec" else []),
                   "-out", j(name + ".key"))
            K._run(K.EXE, "req", "-new", "-key", j(name + ".key"), "-out", j(name + ".csr"), "-subj", "/CN=x-" + name, "-config", j("req.cnf"))
            by = ("-signkey", j("root.key")) if above is None else ("-CA", j(above + ".crt"), "-CAkey", j(above + ".key"))
            K._run(K.EXE, "x509", "-req", "-in", j(name + ".csr"), *by, "-set_serial", "9", "-sha256", "-days", "2",
                   "-extfile", j("ext.cnf"), "-extensions", ext, "-out", j(name + ".crt"))
            above = name

    def replies(self):
        tsr = self.lab.tsr()
        return {"serial": tsr, "key id": K.reply(self.lab.resign(self.lab.tstinfo(tsr)))}


def read(*paths):
    out = b""
    for p in paths:
        with open(p, "rb") as f:
            out += f.read()
    return out


def with_certificates(reply, ders):
    """the reply with these certificates and no other in its token: the field is under no signature (RFC 5652 §5.1)"""
    status, token = KI._items(KI._one(reply, "r", 0x30), "r")
    oid, ci = KI._items(token[1], "ci")
    sd = [(t, b"".join(ders) if t == 0xA0 else v) for t, v in KI._items(KI._one(ci[1], "sd", 0x30), "sd")]
    return KI._tlv(0x30, KI._tlv(*status) + KI._tlv(0x30, KI._tlv(*oid) + KI._tlv(0xA0, KI._tlv(0x30, b"".join(KI._tlv(t, v) for t, v in sd)))))


def certificates(reply):
    token = KI._items(KI._one(reply, "r", 0x30), "r")[1]
    sd = KI._items(KI._one(KI._items(token[1], "ci")[1][1], "sd", 0x30), "sd")
    return [KI._tlv(t, v) for tag, val in sd if tag == 0xA0 for t, v in KI._items(val, "c")]


class Base(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.td, ignore_errors=True)

    def file(self, name, data):
        os.makedirs(os.path.join(self.td, "f"), exist_ok=True)
        p = os.path.join(self.td, "f", name)
        with open(p, "wb") as f:
            f.write(data)
        return p


@unittest.skipUnless(K.EXE, "needs openssl")
class TsaKeys(Base):
    def check(self, path, ca, want, change=lambda t: t, says="", **kw):
        for form, reply in path.replies().items():
            v = T.verify(base64.b64encode(change(reply)).decode(), K.DIGEST, ca_file=self.file("ca.pem", ca), **kw)
            self.assertEqual((v["verified"], v["crypto_verified"]), (want, want), (form, v))
            self.assertIn(says, v.get("reason", ""), form)

    def test_admitted_keys(self):
        for name, kind in GOOD.items():
            with self.subTest(name):
                p = Path(self.td, kind, kind, kind)
                self.check(p, read(p.j("root.crt")), True)

    def test_a_key_not_admitted_anywhere_on_the_path(self):
        for name, kind in WEAK.items():
            for role in ("root", "sub", "tsa"):
                with self.subTest(name, role=role):
                    p = Path(self.td, **{role: kind})
                    self.check(p, read(p.j("root.crt")), False, says="weak_key")

    def test_a_weak_certificate_off_the_path_changes_nothing(self):
        p, other = Path(self.td), Path(self.td, WEAK["RSA 1024"], WEAK["RSA 1024"], WEAK["RSA 1024"])
        extra = [KI._first_pem_der(read(other.j(n))) for n in ("ca.crt", "root.crt")]     # the names of the ones on the path
        root, weak = read(p.j("root.crt")), read(other.j("root.crt"))
        self.check(p, root, True, change=lambda t: with_certificates(t, extra + certificates(t)))
        self.check(p, root, True, change=lambda t: with_certificates(t, certificates(t) + extra))
        for ca in (root + weak, weak + root):
            self.check(p, ca, True)

    def test_untrusted_certificates(self):
        """a file of untrusted certificates with the name of the ca_file, and a certificate to leave out in each: the file made of
        one does not take the place of the other"""
        p, weak = Path(self.td), Path(self.td, sub=WEAK["RSA 1024"])
        noise = read(weak.j("ca.crt"))
        os.makedirs(os.path.join(self.td, "u"))
        same = os.path.join(self.td, "u", "ca.pem")
        for held, ca, want in ((p, read(p.j("root.crt")) + noise, True), (p, read(weak.j("root.crt")) + noise, False),
                               (weak, read(weak.j("root.crt")), False)):
            with open(same, "wb") as f:
                f.write(noise + read(held.j("ca.crt"), held.j("root.crt")))
            self.check(held, ca, want, change=lambda t: with_certificates(t, [KI._first_pem_der(read(held.j("tsa.crt")))]),
                       untrusted=same)

    def test_a_key_anyone_signs_under(self):
        """a root with the Ed25519 key 01||0^31, of small order, "signs" the certificate of a TSA with the signature 01||0^63,
        made by one without a private key: openssl verifies it"""
        p = Path(self.td)
        j = p.j
        K._run(K.EXE, "genpkey", "-algorithm", "ed25519", "-out", j("ca.key"))
        K._run(K.EXE, "req", "-new", "-x509", "-key", j("ca.key"), "-out", j("ca.crt"), "-subj", "/CN=x-ca", "-days", "2",
               "-config", j("req.cnf"), "-extensions", "v3_ca")
        K._run(K.EXE, "x509", "-req", "-in", j("tsa.csr"), "-CA", j("ca.crt"), "-CAkey", j("ca.key"), "-set_serial", "9",
               "-days", "2", "-extfile", j("ext.cnf"), "-extensions", "v3_tsa", "-out", j("tsa.crt"))
        self.check(p, read(j("ca.crt")), True)                        # control: the same path with a real key and signature
        point, spki = bytes([1]) + bytes(31), bytes.fromhex("302a300506032b6570032100")
        ca, tsa = (KI._first_pem_der(read(j(n))) for n in ("ca.crt", "tsa.crt"))
        i = ca.index(spki) + len(spki)
        for name, der in (("ca.crt", ca[:i] + point + ca[i + 32:]), ("tsa.crt", tsa[:-64] + point + bytes(32))):
            with open(j(name), "wb") as f:
                f.write(KI._pem(der))
        r = subprocess.run([K.EXE, "verify", "-auth_level", "2", "-CAfile", j("ca.crt"), j("tsa.crt")], capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)                   # positive control: openssl accepts the forged link
        self.check(p, read(j("ca.crt")), False, says="eddsa_point")

    def test_files_that_are_not_certificates_alone(self):
        p, weak = Path(self.td), Path(self.td, root=WEAK["RSA 1024"])
        K._run(K.EXE, "x509", "-in", p.j("root.crt"), "-addtrust", "timeStamping", "-trustout", "-out", p.j("trusted.crt"))
        K._run(K.EXE, "x509", "-in", p.j("root.crt"), "-addreject", "timeStamping", "-trustout", "-out", p.j("no.crt"))
        root, bad, key = read(p.j("root.crt")), read(weak.j("root.crt")), read(p.j("ca.key"))
        for ca, want in ((root + key, True), (key + root + bad, True), (read(p.j("trusted.crt")), True), (b"text\n" + root, True),
                         (read(p.j("no.crt")) + bad, False), (read(p.j("trusted.crt")) + bad, False)):   # a subset would drop a refusal
            self.check(p, ca, want)
        self.check(weak, bad + key, False, says="weak_key")
        self.check(p, key, False, says="ca_file holds no certificate to trust")
        self.check(p, root.replace(b"\n", b"\r\n"), True)

    def test_the_day(self):
        """RSA of 2048 bits is admitted before 2029-01-01; the day is that of at_time, else today, and never the token's own genTime"""
        p, new = Path(self.td, R2048, R2048, R2048), Path(self.td)
        real = KI.day_of
        for today, kw, want in (("2028-12-31", {}, True), ("2029-01-01", {}, False), ("2029-01-01", {"at_time": int(time.time())}, True),
                                ("2029-01-01", {"at_gen_time": True}, False)):
            with self.subTest(today=today, kw=sorted(kw)), mock.patch.object(KI, "day_of", lambda t: today if t is None else real(t)):
                self.check(p, read(p.j("root.crt")), want, says="" if want else "left out, key not admitted on 2029-01-01: weak_key", **kw)
                self.check(new, read(new.j("root.crt")), True, **kw)

    def test_a_renewed_record(self):
        """RFC 4998 section 5.3: an archive timestamp is valid relative to the time of the following one, its keys too"""
        old, new = Path(self.td, R2048, R2048, R2048), Path(self.td)
        pack = os.path.join(self.td, "pack.json")
        write_pack(pack, build_pack("test", {}, "NOT a real pack"))
        ca, real = self.file("all.pem", read(old.j("root.crt"), new.j("root.crt"))), KI.day_of
        for tsas, today, want in (((old,), "2028-12-31", True), ((old,), "2029-01-01", False), ((old, new), "2029-01-01", True),
                                  ((new, old), "2029-01-01", False), ((old, old), "2029-01-01", False), ((old, old, new), "2029-01-01", True)):
            queue = list(tsas)

            def stamp(digest_hex, tsa_url, timeout=20):
                with mock.patch.object(K, "DIGEST", digest_hex):
                    return {"anchored": True, "tsa": "local", "tsr_b64": base64.b64encode(queue.pop(0).lab.tsr()).decode()}
            with self.subTest(tsas=[t is new for t in tsas], today=today), mock.patch.object(T, "stamp", stamp):
                rec = PR.build_evidence_record([pack], "https://tsa.example")
                for _ in tsas[1:]:
                    rec = PR.renew_timestamp(rec, "https://tsa.example")
                with mock.patch.object(KI, "day_of", lambda t: today if t is None else real(t)):
                    r = PR.verify_evidence_record(rec, [pack], tsa_ca_file=ca)
                self.assertIs(r["valid"], want, r)

    def test_the_chain_whose_crls_are_asked(self):
        """a certificate of the token takes no part in the signer's chain through a key not admitted: the intermediate has a second
        certificate, by a CA of RSA 1024 bits that the root has issued. With a P-256 key there, the chain has them all"""
        for kind, want in ((WEAK["RSA 1024"], 2), (P256, 4)):
            p = Path(self.td)
            j = p.j
            K._run(K.EXE, "genpkey", "-algorithm", kind[0], "-pkeyopt", kind[1], "-out", j("mid.key"))
            K._run(K.EXE, "req", "-new", "-key", j("mid.key"), "-out", j("mid.csr"), "-subj", "/CN=x-mid", "-config", j("req.cnf"))
            for csr, by, name in (("mid", "root", "mid"), ("ca", "mid", "ca2")):
                K._run(K.EXE, "x509", "-req", "-in", j(csr + ".csr"), "-CA", j(by + ".crt"), "-CAkey", j(by + ".key"), "-set_serial", "11",
                       "-sha256", "-days", "2", "-extfile", j("ext.cnf"), "-extensions", "v3_ca", "-out", j(name + ".crt"))
            reply = p.replies()["serial"]
            more = [KI._first_pem_der(read(j(n + ".crt"))) for n in ("ca2", "mid")]
            b64 = base64.b64encode(with_certificates(reply, certificates(reply) + more)).decode()
            with mock.patch.object(T._crl_fetch, "fetch", side_effect=AssertionError("no URL here")):
                m = T.extract_validation_material(b64, fetch_crl=True, ca_file=self.file("ca.pem", read(j("root.crt"))),
                                                  expected_digest_hex=K.DIGEST)
            self.assertEqual((m["token_verified"], m["crl_fetch"].get("chain_certificates")), (True, want), m["crl_fetch"])


class AnchorsOfAFile(Base):
    def test_begin_lines_without_an_end(self):
        """the time to look for the certificates of a file grows with its length: 0.17.0 took the square of the BEGIN lines"""
        def run(*a, **k):
            raise AssertionError("no openssl here")
        took = []
        for n in (4000, 16000):
            ca = self.file("ca.pem", b"-----BEGIN CERTIFICATE-----\n" * n)
            t = time.perf_counter()
            self.assertIsNone(KI.anchors_above("openssl", "x", ca, [], self.td, 5, run, None))
            took.append(time.perf_counter() - t)
        self.assertLess(took[1], 2, took)
        two = b"-----BEGIN X509 CERTIFICATE-----\nAA==\n-----END X509 CERTIFICATE-----\n" * 2
        with self.assertRaisesRegex(AssertionError, "no openssl here"):   # both found: openssl is asked
            KI.anchors_above("openssl", "x", self.file("ca.pem", two + b"-----BEGIN CERTIFICATE-----\n"), [], self.td, 5, run, None)


@unittest.skipUnless(X.E.HAVE and shutil.which("openssl"), "needs the cryptography package and openssl")
class X5cKeys(X.X5c):
    def test_keys_of_the_chain(self):
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        weak = (rsa.generate_private_key(65537, 1024), ec.generate_private_key(ec.SECP256K1()))
        self.cert("wleaf", "sub", uri=X.ISS, key=weak[1])
        self.refused("the signing certificate's key is refused; left out", chain=("wleaf", "sub"), key="wleaf")
        for key in weak:
            self.cert("wroot", ca=True, key=key)
            self.cert("under", "wroot", uri=X.ISS)
            self.cert("wsub", "root", ca=True, key=key)
            self.cert("below", "wsub", uri=X.ISS)
            self.refused("weak_key", chain=("under",), anchors=("wroot",), key="under")
            self.refused("weak_key", chain=("below", "wsub"), key="below")
            self.refused("weak_key", chain=("below",), anchors=("wsub",), key="below")
            self.assertIs(self.check(anchors=("wroot", "root"))["verified"], True)       # beside the path
            self.assertIs(self.check(anchors=("root", "wroot"))["verified"], True)
            self.cert("wtop", ca=True, key=key)       # above the anchor, in x5c: no part of the path
            self.cert("mid", "wtop", ca=True)
            self.cert("end", "mid", uri=X.ISS)
            self.assertIs(self.check(chain=("end", "mid", "wtop"), anchors=("mid",), key="end")["verified"], True)

    def test_the_day(self):
        from cryptography.hazmat.primitives.asymmetric import rsa
        self.cert("rroot", ca=True, key=rsa.generate_private_key(65537, 2048), end=X.DAY * 3650)
        self.cert("rleaf", "rroot", uri=X.ISS, end=X.DAY * 3650)
        day = 1861920000   # 2029-01-01T00:00:00Z
        for now, want in ((day - 1, True), (day, False)):
            self.assertIs(self.check(chain=("rleaf",), anchors=("rroot",), key="rleaf", now=now)["verified"], want, now)


for _n in [n for n in dir(X.X5c) if n.startswith("test_")]:   # its helpers, not its tests again
    setattr(X5cKeys, _n, None)


@unittest.skipUnless(G.HAVE and shutil.which("openssl"), "needs the cryptography package and openssl")
class SigstoreKeys(G.Base):
    def test_keys_of_a_certificate_authority(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        m = self.m
        self.ok(m.bundle())                                  # control
        try:
            for n in ("wroot", "wint"):
                m.keys[n] = ec.generate_private_key(ec.SECP256K1())
            m.keys["int2"] = ec.generate_private_key(ec.SECP256R1())
            m.cert("wroot", ca=True)
            m.cert("int2", "wroot", ca=True)
            m.cert("wint", "root", ca=True)
            for by, names in (("int2", ("int2", "wroot")), ("wint", ("wint", "root"))):
                m.leaf("leaf " + by, by=by, scts=({"issuer": by},))
                root = self.changed(lambda r: r.update(certificateAuthorities=[m.authority(*names)]))
                self.refused("weak_key", {G.CHAIN: False}, m.bundle(key="leaf " + by), root)
        finally:
            for n in ("wroot", "wint", "int2"):
                m.keys.pop(n, None)

    def test_an_ed25519_key_of_a_log(self):
        """a key of mixed order, and an R of small order: OpenSSL accepts each signature (checked first)"""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        b, t8 = E._h(b"oe log key"), E.T8
        good = E.o.encode(E.o.scalar_mul(b, E.B))
        mixed = E.o.encode(E.o.add(E.o.scalar_mul(b, E.B), t8))

        def log(pub, sig, data):
            k = Ed25519PublicKey.from_public_bytes(pub)
            k.verify(sig, data)                              # positive control
            return {"key": k, "details": "PKIX_ED25519"}
        data = next(b"note %d" % i for i in range(999) if E._h(E.o.encode(E.o.scalar_mul(7, E.B)), mixed, b"note %d" % i) % 8 == 0)
        ok = E._sign(b, good, data, r=7)
        S._signed_by_log(log(good, ok, data), ok, data, "x")
        for pub, sig in ((mixed, E._sign(b, mixed, data, r=7)), (good, E._sign(b, good, data, R=E.IDENTITY))):
            with self.assertRaisesRegex(S._Bad, "order"):
                S._signed_by_log(log(pub, sig, data), sig, data, "x")


if __name__ == "__main__":
    unittest.main()
