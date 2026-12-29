#!/usr/bin/env python3
# Copyright 2026 Roberto Locatelli — Apache-2.0
"""0.18.0: every key of a certificate path checked by openssl is judged by rule 6 of the common core (omega-nucleo-comune,
`_nucleo/`): the path of a TSA (timestamp.verify, both forms of `sid`), of the signer's chain whose CRLs are asked, of an `x5c`
(sdjwt) and of a Fulcio certificate (sigstore). Positive control, measured on 0.17.0 with OpenSSL 3.0.22 (test
class names): the refused cases of TsaKeys, X5cKeys and SigstoreKeys were accepted. And the search for the anchors of a file, whose
time grew with the square of its BEGIN lines."""
import base64
import os
import re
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

    def __init__(self, td, root=P256, sub=P256, tsa=P256, ids=True):
        self.lab = K.Lab(tempfile.mkdtemp(dir=td), "x")   # its configuration files; its certificates are replaced here
        j = self.j = self.lab.j
        if not ids:                                       # nothing but the name says which certificate is the issuer's
            ext = re.sub(r"(?m)^authorityKeyIdentifier.*\n", "", read(j("ext.cnf")).decode())
            with open(j("ext.cnf"), "w", encoding="utf-8", newline="\n") as f:
                f.write(re.sub(r"(?m)^(\[ v3_\w+ \])$", r"\1\nauthorityKeyIdentifier = none", ext))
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


def cross(path, by, name="cross", subject="x-ca", days="3"):
    """a certificate for the key of the intermediate of `path`, by the root of `by`, as DER"""
    j = path.j
    K._run(K.EXE, "req", "-new", "-key", j("ca.key"), "-out", j(name + ".csr"), "-subj", "/CN=" + subject, "-config", j("req.cnf"))
    K._run(K.EXE, "x509", "-req", "-in", j(name + ".csr"), "-CA", by.j("root.crt"), "-CAkey", by.j("root.key"), "-set_serial", "21",
           "-sha256", "-days", days, "-extfile", j("ext.cnf"), "-extensions", "v3_ca", "-out", j(name + ".crt"))
    return KI._first_pem_der(read(j(name + ".crt")))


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

    def test_two_certificates_of_one_intermediate(self):
        """a cross-certificate under a root that is not given, or whose key is not admitted, beside the valid one: each order, in the
        token, in the untrusted file, and with a third certificate that the two others certify in a circle. In 0.17.0 openssl
        followed the first alone (refused when the root was not given; with the weak root given it was the valid path)"""
        for ids in (True, False):
            with self.subTest(key_identifiers=ids):
                self.two_certificates(*(Path(self.td, root=r, ids=ids) for r in (P256, P256, WEAK["RSA 1024"])))

    def two_certificates(self, p, other, weak):
        root, another = read(p.j("root.crt")), read(Path(self.td).j("root.crt"))    # of one name
        for by, ca in ((other, root), (other, another + root), (other, root + another), (weak, root + read(weak.j("root.crt")))):
            c = cross(p, by)
            self.check(p, ca, True, change=lambda t: with_certificates(t, [c] + certificates(t)))
            self.check(p, ca, True, change=lambda t: with_certificates(t, certificates(t) + [c]))
            tsa, good = (KI._first_pem_der(read(p.j(n))) for n in ("tsa.crt", "ca.crt"))
            for held in ([tsa, c, good], [good, c, tsa], [c, good]):
                self.check(p, ca, True, change=lambda t: with_certificates(t, [tsa]), untrusted=self.file("u.pem", b"".join(map(KI._pem, held))))
            self.check(p, read(by.j("root.crt")), by is other, change=lambda t: with_certificates(t, [good] + certificates(t) + [c]))
            self.check(p, read(Path(self.td).j("root.crt")), False, change=lambda t: with_certificates(t, [c] + certificates(t)))
        K._run(K.EXE, "req", "-new", "-x509", "-key", p.j("ca.key"), "-out", p.j("ring0.crt"), "-subj", "/CN=x-ring", "-days", "2",
               "-config", p.j("req.cnf"), "-extensions", "v3_ca")
        ring = Path.__new__(Path)
        ring.j = lambda n: p.j({"root.crt": "ring0.crt", "root.key": "ca.key"}.get(n, n))
        a = cross(p, ring, "a")                                     # x-ca, by x-ring
        ring.j = lambda n: p.j({"root.crt": "a.crt", "root.key": "ca.key"}.get(n, n))
        b = cross(p, ring, "b", "x-ring")                           # x-ring, by x-ca
        self.check(p, root, True, change=lambda t: with_certificates(t, [a, b] + certificates(t)))

    def test_the_search_for_a_path_has_an_end(self):
        """as many certificates of one name as an attacker likes: the runs of openssl are counted, and the refusal stays"""
        p, other = Path(self.td), Path(self.td)
        many = [cross(p, other, days=str(3 + n)) for n in range(KI.SEARCH_CERTIFICATES)]
        good = KI._first_pem_der(read(p.j("ca.crt")))
        tsa = KI._first_pem_der(read(p.j("tsa.crt")))
        for pool, want in ((many[1:] + [good], True), (many + [good], False)):
            self.check(p, read(p.j("root.crt")), want, change=lambda t: with_certificates(t, [tsa] + pool))
        self.assertEqual((KI.SEARCH_CERTIFICATES, KI.SEARCH_CALLS), (32, 256))
        self.assertEqual(KI.reply_certificates(b"0\0"), [])
        runs = []

        def run(*a, **k):
            runs.append(a)
            return subprocess.run(*a, **k)

        def write(path, data):
            with open(path, "wb") as f:
                f.write(data)
        def no(path, run):  # noqa: E306
            run([K.EXE, "version"], capture_output=True)
            return False
        self.assertIs(KI.another_path(K.EXE, many[0], [good] + many, [], self.td, 15, run, write, no), False)
        few = len(runs)
        for issuer in (tsa, b"0\0"):                                  # of another name, or not read: openssl is not asked
            self.assertIs(KI.certified(K.EXE, issuer, good, [], self.td, 15, run, write), False)
        self.assertEqual(len(runs), few)
        with mock.patch.object(KI, "certified", return_value=True):   # each certifies each: the paths have no end
            self.assertIs(KI.another_path(K.EXE, tsa, many, [], self.td, 15, run, write, no), False)
        self.assertEqual((few < 100, len(runs) - few), (True, KI.SEARCH_CALLS))

    def test_a_long_file_of_anchors(self):
        """only the certificates a chain can hold are judged; a file openssl does not load is refused as before"""
        self.assertEqual(KI.FEW, 8)                                   # the number the README gives ("more than 8")
        p, noise = Path(self.td), Path(self.td)
        others = b"".join(KI._pem(cross(noise, noise, subject="other %d" % n)) for n in range(KI.FEW - 1))
        K._run(K.EXE, "req", "-new", "-x509", "-key", noise.j("ca.key"), "-out", noise.j("stranger.crt"), "-subj", "/CN=stranger", "-days", "2",
               "-config", noise.j("req.cnf"), "-extensions", "v3_ca")
        others += read(noise.j("stranger.crt"))                       # a root of a name no chain here holds
        root, seen, real = read(p.j("root.crt")), [], KI._nucleo_openssl.admitted_certificates

        def judged(pem, *, at):
            seen.append(pem.count(b"-----BEGIN"))
            return real(pem, at=at)
        with mock.patch.object(KI._nucleo_openssl, "admitted_certificates", judged):
            for ca, want in ((root + others, True), (others + root, True), (others + others, False), (others + read(noise.j("root.crt")), False)):
                seen.clear()
                self.check(p, ca, want)
                self.assertEqual(max(seen), KI.FEW if ca == others + others else 1 if want else 2)   # 2: the token's own, asked of the core
            self.check(p, others + root + b"-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n", False)
            u = self.file("u.pem", KI._pem(certificates(p.lab.tsr())[-1]) + b"-----BEGIN X509 CRL-----\nMAA=\n-----END X509 CRL-----\n")
            seen.clear()
            self.check(p, read(p.j("ca.crt")) + others + root, True,
                       change=lambda t: with_certificates(t, [KI._first_pem_der(read(p.j("tsa.crt")))]))
            self.assertEqual(max(seen), 2)                            # the intermediate, then the root above it
            seen.clear()
            T.verify(base64.b64encode(p.lab.tsr()).decode(), K.DIGEST, ca_file=self.file("ca.pem", root + others), untrusted=u)
            self.assertIn(KI.FEW + 1, seen)                           # a block not read in the untrusted file: the whole file is judged
            seen.clear()
            with mock.patch.object(KI, "_names_of", side_effect=ValueError):   # nor a name
                self.check(p, root + others, True)
            self.assertEqual(max(seen), KI.FEW + 1)
        K._run(K.EXE, "x509", "-in", p.j("root.crt"), "-addreject", "timeStamping", "-trustout", "-out", p.j("no.crt"))
        self.check(p, read(p.j("no.crt")) + others, False)            # openssl's trust settings are kept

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

    def test_one_bound_on_the_work_for_all_the_certificates(self):
        """the keys of the certificates beside the signer's are judged under one bound: each had its own, so their number set the time"""
        p = Path(self.td, root=R2048, sub=R2048, tsa=R2048)
        pems = [read(p.j(n + ".crt")).decode() for n in ("tsa", "ca", "root")]
        for work, want in ((8, 1), (16, 2), (24, 3), (8192, 3)):    # 8 for a key of 2048 bits
            with mock.patch.object(T._nucleo_openssl, "RSA_WORK", work), \
                    mock.patch.object(KI, "nearby", side_effect=lambda exe, ca, pool, *a: self.got.append(pool) or ca):
                self.got = []
                T._signer_chain(K.EXE, p.j("in.der"), pems + pems, p.j("root.crt"), None, self.td, 15)
            self.assertEqual(self.got, [[KI._first_pem_der(c.encode()) for c in pems[:want]]], work)
        with mock.patch.object(KI, "nearby", side_effect=lambda exe, ca, pool, *a: self.got.append(pool) or ca):
            self.got = []   # the certificates of the caller's untrusted file come after the token's
            T._signer_chain(K.EXE, p.j("in.der"), pems[:1], p.j("root.crt"), p.j("ca.crt"), self.td, 15)
        self.assertEqual(self.got, [[KI._first_pem_der(c.encode()) for c in pems[:2]]])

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
            weak = Path(self.td, *[WEAK["RSA 1024"]] * 3)           # the day changes between the two checks: nothing to trust
            with open(j("in.der"), "rb") as f:
                self.assertEqual((f.read()[:1], T._signer_chain(K.EXE, j("in.der"), [], weak.j("root.crt"), None, self.td, 15)[0]), (b"0", None))
            other, root = Path(self.td), read(j("root.crt"))
            c = cross(p, other)                                      # by a root not given: no part of the chain, in either order
            another = read(other.j("root.crt"))                      # of the name of the root
            for ders, ca in (([c] + certificates(reply), root), (certificates(reply) + [c], root), (certificates(reply), another + root),
                             (certificates(reply), root + another)):
                with mock.patch.object(T._crl_fetch, "fetch", side_effect=AssertionError("no URL here")):
                    m = T.extract_validation_material(base64.b64encode(with_certificates(reply, ders)).decode(), fetch_crl=True,
                                                      ca_file=self.file("ca.pem", ca), expected_digest_hex=K.DIGEST)
                self.assertEqual((m["token_verified"], m["crl_fetch"].get("chain_certificates")), (True, 2), m["crl_fetch"])


class Folders(unittest.TestCase):
    def test_the_folder_is_of_its_owner_alone(self):
        with T.private_folder() as d:
            self.assertTrue(os.path.isdir(d))
            if os.name != "nt":
                self.assertEqual(os.stat(d).st_mode & 0o077, 0)
        self.assertFalse(os.path.exists(d))
        for f in ("timestamp.py", "chip_registry.py", os.path.join("interop", "sdjwt.py"), os.path.join("interop", "sigstore.py")):
            with open(os.path.join(os.path.dirname(HERE), "omega_evidence", f), encoding="utf-8") as h:
                self.assertNotIn("tempfile", h.read().replace("one of tempfile takes", ""), f)


class Signatures(unittest.TestCase):
    def test_at_most_100(self):
        from omega_evidence.interop import dsse
        from omega_evidence.signing import Identity
        env = dsse.to_dsse(build_pack("s", {}, "NOT a certification of anything"), Identity("acme"))
        key = env["signatures"][0]["publicKeyB64"]
        for n, want in ((100, True), (101, False), (20000, False)):
            v = dsse.from_dsse(dict(env, signatures=env["signatures"] * n), public_key_b64=key)
            self.assertEqual(v["verified"], want, v.get("error"))
            self.assertEqual("more than 100 signatures (%d)" % n in str(v.get("error")), not want)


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

    def test_the_time_openssl_has(self):
        from omega_evidence.interop import sdjwt
        seen, real = set(), sdjwt._run_openssl
        self.cert("weak", ca=True, key=X.ec.generate_private_key(X.ec.SECP256K1()))
        with mock.patch.object(sdjwt, "_run_openssl", lambda *a, **k: (seen.add(k["timeout"]), real(*a, **k))[1]):
            self.assertIs(self.check(anchors=("root", "weak"))["verified"], True)
        self.assertEqual(seen, {15})

    def test_two_certificates_of_one_name(self):
        """the CA has changed its key: the new certificate is certified by the old one, of the same name (RFC 4210 §4.4). An x5c
        has one order. (Without key identifiers, which RFC 5280 §4.2.1.1 requires, openssl takes the new one for self-signed.)"""
        self.cert("old", "root", cn="S", ca=True, ids=True)
        self.cert("new", "old", cn="S", ca=True, ids=True)
        self.cert("roll", "new", uri=X.ISS, ids=True)
        self.assertIs(self.check(chain=("roll", "new", "old"), key="roll")["verified"], True)
        self.refused("does not certify", chain=("roll", "old", "new"), key="roll")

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
