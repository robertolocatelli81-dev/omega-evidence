#!/usr/bin/env python3
# Copyright 2026 Roberto Locatelli — Apache-2.0
"""0.16.0: a token whose own signature is made over anything but SHA-2 or SHA-3 (the SignerInfo's digestAlgorithm; MD2,
MD4, MD5 and SHA-1 are named) is not verified. `-auth_level 1` looks at the certificates of the chain, not at this signature. Positive control, measured on
e23b63d: a token of `openssl ts -reply` with `signer_digest = sha1` was `verified: True`, in both forms of `sid`."""
import base64
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_tsa_signer_key_id_20261117 as K  # noqa: E402
from omega_evidence import _tsa_keyid as KI  # noqa: E402
from omega_evidence import timestamp as T  # noqa: E402

OIDS = {"MD2": "2a864886f70d0202", "MD4": "2a864886f70d0204", "MD5": "2a864886f70d0205", "SHA-1": "2b0e03021a",
        "sha256": "608648016503040201"}


def reply_with_digest(oid_hex, sid_tag=0x30, sis=1, si_tag=0x30, content_tag=0xA0, token_tag=0x30):
    """a TimeStampResp whose token carries `sis` SignerInfos over the digest `oid_hex` (only what the check reads)"""
    t = KI._tlv
    alg = t(0x30, t(0x06, bytes.fromhex(oid_hex)) + t(0x05, b""))
    si = t(si_tag, t(0x02, b"\x01") + t(sid_tag, b"\x01") + alg)
    sd = t(0x30, t(0x02, b"\x03") + t(0x31, b"") + t(0x30, b"") + t(0x31, si * sis))
    ci = t(token_tag, t(0x06, bytes.fromhex("2a864886f70d010702")) + t(content_tag, sd))
    return t(0x30, t(0x30, t(0x02, b"\x00")) + ci)


def with_digest_oid(tsr, oid_hex):
    """the reply `tsr` with `oid_hex` as the digest of its SignerInfo and of digestAlgorithms; nothing else changes"""
    t, items = KI._tlv, KI._items

    def cat(els):
        return b"".join(t(a, b) for a, b in els)
    kids = items(KI._one(tsr, "r", 0x30), "r")
    ci = items(kids[1][1], "ci")
    sd = items(KI._one(ci[1][1], "sd", 0x30), "sd")
    si = items(items(sd[-1][1], "sis")[0][1], "si")
    alg = t(0x06, bytes.fromhex(oid_hex)) + cat(items(si[2][1], "alg")[1:])
    si[2], sd[1] = (0x30, alg), (0x31, t(0x30, alg))
    sd[-1] = (0x31, t(0x30, cat(si)))
    return t(0x30, cat(kids[:1]) + t(0x30, cat(ci[:1]) + t(0xA0, t(0x30, cat(sd)))))


class TheSignersDigest(unittest.TestCase):
    def test_each_weak_digest_and_both_sid_forms(self):
        for name, oid in OIDS.items():
            for sid in (0x30, 0x80):
                why = KI.weak_signer_digest(reply_with_digest(oid, sid))
                if name == "sha256":
                    self.assertIsNone(why)
                else:
                    self.assertIn(f"made over {name} ", why)

    def test_the_list_of_digests_is_closed(self):
        """SHA-2 and SHA-3 pass, those of 224 bits by the day; any other identifier is refused by its number, a digest or not. Positive control,
        measured on 7884846: each of the seven below gave None, and openssl reads the first three as SHA-1, MD5, MD4"""
        for n in range(1, 11):   # 0.18.0: SHA-224 (4) before 2029-01-01, SHA-512/224 (5) and SHA3-224 (7) on no day
            for sid in (0x30, 0x80):
                self.assertEqual([KI.weak_signer_digest(reply_with_digest("60864801650304020%x" % n, sid), day) is None
                                  for day in ("2028-12-31", "2029-01-01")], {4: [True, False], 5: [False] * 2, 7: [False] * 2}.get(n, [True] * 2), n)
        with mock.patch.object(KI, "day_of", lambda t: {None: "2029-01-01"}[t]):   # no day given: that of the check
            self.assertIn("SHA-224", KI.weak_signer_digest(reply_with_digest("608648016503040204", 0x30)))
        for dotted, oid in (("1.2.840.113549.1.1.5", "2a864886f70d010105"),     # sha1WithRSAEncryption
                            ("1.2.840.113549.1.1.4", "2a864886f70d010104"),     # md5WithRSAEncryption
                            ("1.2.840.113549.1.1.3", "2a864886f70d010103"),     # md4WithRSAEncryption
                            ("1.3.36.3.2.1", "2b24030201"),                     # RIPEMD-160
                            ("1.2.840.10045.4.1", "2a8648ce3d0401"),            # ecdsa-with-SHA1
                            ("2.16.840.1.101.3.4.2.11", "60864801650304020b"),  # SHAKE128
                            ("2.16.840.1.101.3.4.2.0", "608648016503040200")):
            for sid in (0x30, 0x80):
                self.assertEqual(KI.weak_signer_digest(reply_with_digest(oid, sid)),
                                 f"the token's signature is made over the algorithm {dotted} (SignerInfo digestAlgorithm)")   # 0.17.0: the core's words
        for bad in ("1.3.14.3.2.26", "1.2.840.113549.2.5", "1.2.840.113549.1.1.5", "2.16.840.1.101.3.4.2.11", "2.16.840.1.101.3.4.2.0"):
            self.assertNotIn(bad, KI.SIGNER_DIGESTS)
        self.assertEqual(len(KI.SIGNER_DIGESTS), 10)

    def test_the_second_signer_info_is_read_too(self):
        good, weak = reply_with_digest(OIDS["sha256"]), reply_with_digest(OIDS["MD5"])
        t = KI._tlv
        # the same reply with both SignerInfos
        si_good = KI._items(KI._items(KI._items(KI._items(KI._items(good, "r")[0][1], "r")[1][1], "c")[1][1], "s")[0][1], "sd")[3][1]
        si_weak = KI._items(KI._items(KI._items(KI._items(KI._items(weak, "r")[0][1], "r")[1][1], "c")[1][1], "s")[0][1], "sd")[3][1]
        sd = t(0x30, t(0x02, b"\x03") + t(0x31, b"") + t(0x30, b"") + t(0x31, si_good + si_weak))
        ci = t(0x30, t(0x06, bytes.fromhex("2a864886f70d010702")) + t(0xA0, sd))
        self.assertIn("made over MD5 ", KI.weak_signer_digest(t(0x30, t(0x30, t(0x02, b"\x00")) + ci)))
        sd = t(0x30, t(0x02, b"\x03") + t(0x31, b"") + t(0x30, b"") + t(0x31, si_weak + si_good))   # and the first
        ci = t(0x30, t(0x06, bytes.fromhex("2a864886f70d010702")) + t(0xA0, sd))
        self.assertIn("made over MD5 ", KI.weak_signer_digest(t(0x30, t(0x30, t(0x02, b"\x00")) + ci)))

    def test_what_is_not_read_is_refused(self):
        t = KI._tlv
        status = t(0x30, t(0x02, b"\x00"))

        def resp(si_set_value):
            sd = t(0x30, t(0x31, si_set_value))
            return t(0x30, status + t(0x30, t(0x06, b"\x2a") + t(0xA0, sd)))
        for bad in (reply_with_digest(OIDS["sha256"], sis=0),                       # no SignerInfo
                    reply_with_digest(OIDS["sha256"], si_tag=0x31),                 # a SignerInfo that is a SET
                    reply_with_digest(OIDS["sha256"], content_tag=0xA1),            # the content under another tag
                    reply_with_digest(OIDS["sha256"], token_tag=0x31),              # the token under another tag
                    reply_with_digest(OIDS["sha256"]) + b"\x00",                    # bytes after the reply
                    t(0x30, status + t(0x30, t(0x06, b"\x2a") + t(0x04, b""))),     # content not [0]
                    resp(t(0x30, t(0x02, b"\x01"))),                                # SignerInfo without digestAlgorithm
                    resp(t(0x30, t(0x02, b"\x01") + t(0x80, b"\x01") + t(0x30, t(0x04, b"")))),   # algorithm not an OID
                    resp(t(0x04, b"x")),                                            # SignerInfo not a SEQUENCE
                    t(0x30, b""),                                                   # no status
                    t(0x30, status + t(0x31, b"")),                                 # the second element is not a token
                    t(0x30, KI._one(reply_with_digest(OIDS["sha256"]), "r", 0x30) + t(0x05, b""))):   # a third element
            self.assertIsNotNone(KI.weak_signer_digest(bad), bad.hex())
        # each of the next four differs from a reply that is read (the twin, first) by one tag or one element only
        oid = t(0x06, bytes.fromhex("2a864886f70d010702"))
        alg = t(0x06, bytes.fromhex(OIDS["sha256"])) + t(0x05, b"")

        def si(alg_tag=0x30):
            return t(0x30, t(0x02, b"\x01") + t(0x80, b"\x01") + t(alg_tag, alg))

        def sd(sis_tag=0x31, alg_tag=0x30):
            return t(0x02, b"\x03") + t(0x31, b"") + t(0x30, b"") + t(sis_tag, si(alg_tag))

        def whole(content, after=b""):
            return t(0x30, status + t(0x30, oid + t(0xA0, content) + after))
        self.assertIsNone(KI.weak_signer_digest(whole(t(0x30, sd()))))
        for bad, why in ((whole(t(0x30, sd()), after=t(0x05, b"")), "the token's SignerInfo is not read"),   # a third element in ContentInfo
                         (whole(t(0x30, sd(alg_tag=0x31))), "the token's SignerInfo is not read"),            # digestAlgorithm is a SET
                         (whole(t(0x30, sd(sis_tag=0xA1))), "the token's SignerInfo is not read"),   # 0.17.0: the core's words                   # the last element is not the SET
                         (whole(t(0x31, sd())), "the token's SignerInfo is not read"),                        # SignedData is a SET
                         (whole(t(0x30, sd()) + t(0x30, sd())), "the token's SignerInfo is not read")):       # two SignedData
            self.assertEqual(KI.weak_signer_digest(bad), why, bad.hex())

    def test_a_rejection_without_a_token_is_left_to_the_status(self):
        self.assertIsNone(KI.weak_signer_digest(KI._tlv(0x30, KI._tlv(0x30, KI._tlv(0x02, b"\x02")))))


@unittest.skipUnless(K.EXE, "needs openssl")
class RealTokens(unittest.TestCase):
    def test_sha1_token_is_refused_sha256_is_taken(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        lab = K.Lab(td.name, "lab")
        tsr256 = lab.tsr()
        cnf = open(lab.j("tsa.cnf"), encoding="utf-8").read()
        with open(lab.j("tsa.cnf"), "w", encoding="utf-8") as f:
            f.write(cnf.replace("signer_digest = sha256", "signer_digest = sha1"))
        K._run(K.EXE, "ts", "-reply", "-queryfile", lab.j("q.tsq"), "-config", lab.j("tsa.cnf"), "-section", "t1",
               "-out", lab.j("r1.tsr"))
        tsr1 = open(lab.j("r1.tsr"), "rb").read()
        tst = lab.tstinfo(tsr256)
        ski256 = K.reply(lab.resign(tst))                 # writes tst_in.der, read by the SHA-1 signature below
        K._run(K.EXE, "cms", "-sign", "-binary", "-nodetach", "-econtent_type", K.OID_TSTINFO, "-keyid", "-cades", "-md",
               "sha1", "-nosmimecap", "-signer", lab.j("tsa.crt"), "-inkey", lab.j("tsa.key"), "-certfile", lab.j("ca.crt"),
               "-in", lab.j("tst_in.der"), "-outform", "DER", "-out", lab.j("ski1.der"))
        ski1 = K.reply(open(lab.j("ski1.der"), "rb").read())
        ca = lab.j("ca.crt")
        # the same two SHA-1 tokens with sha1WithRSAEncryption written where the digest is named (the SignerInfo and
        # digestAlgorithms, which no signature covers): openssl verifies them as SHA-1 (`verified: True` on 7884846)
        for name, tok in (("ias", tsr1), ("ski", ski1)):
            alias = with_digest_oid(tok, "2a864886f70d010105")
            with open(lab.j("alias.der"), "wb") as f:
                f.write(KI._tlv(0x30, KI._items(KI._one(alias, "r", 0x30), "r")[1][1]))   # the token of the reply
            # positive control, where openssl did sign the token over SHA-1 when asked: it takes the alias. On
            # 2026-12-17 the Windows runners (OpenSSL 4.1.0) exited 4 here, as openssl does when the signature under the
            # alias is not SHA-1 (measured on 3.0.22 with a SHA-256 token); the refusal below is asserted either way
            r = subprocess.run((K.EXE, "cms", "-verify", "-noverify", "-inform", "DER", "-in", lab.j("alias.der"),
                                "-binary", "-out", lab.j("alias.out")), capture_output=True)
            # OpenSSL 4.1.0 (Windows runners, 2026-12-17) does not fetch the alias as a digest ("unsupported ...
            # Algorithm (sha1WithRSAEncryption"): there the alias passes nothing. "unsupported" alone is also in other
            # refusals ("unsupported content type"), so the algorithm must be named; any other refusal fails the control
            signed_sha1, took = bool(KI.weak_signer_digest(tok)), r.returncode == 0
            # which case ran is written in the log; where OE_REQUIRE_SHA1_TOKEN is set (the Linux runners of the CI) a
            # token of `ts -reply` that openssl did not sign over SHA-1 when asked is a failure, so that the positive
            # control cannot disappear on every system without a red job
            sys.stderr.write("%s: signed over SHA-1 by openssl: %s; alias taken by openssl: %s ... "
                             % (name, "yes" if signed_sha1 else "no", "yes" if took else "no"))
            if name == "ias":
                self.assertTrue(signed_sha1 or not os.environ.get("OE_REQUIRE_SHA1_TOKEN"),
                                "openssl ts -reply did not sign over SHA-1 when asked (OE_REQUIRE_SHA1_TOKEN is set)")
            if signed_sha1:
                self.assertTrue(took or (b"unsupported" in r.stderr and b"(sha1WithRSAEncryption" in r.stderr), r.stderr)
            v = T.verify(base64.b64encode(alias).decode(), K.DIGEST, ca_file=ca)
            self.assertIs(v["verified"], False, (name, v))
            self.assertIs(v["crypto_verified"], False, (name, v))
            self.assertEqual(v["reason"], "the token's signature is made over the algorithm 1.2.840.113549.1.1.5 "
                                          "(SignerInfo digestAlgorithm)")
        # where openssl did not sign over SHA-1 when asked (OpenSSL 4.1.0 on the Windows runners gave a SHA-256 token
        # in agent-payment-chain on 2026-12-17) the name SHA-1 is written in, so the refusal is asserted on every openssl
        tsr1, ski1 = (t if KI.weak_signer_digest(t) else with_digest_oid(t, "2b0e03021a") for t in (tsr1, ski1))
        for tok, want in ((tsr256, True), (ski256, True), (tsr1, False), (ski1, False)):
            v = T.verify(base64.b64encode(tok).decode(), K.DIGEST, ca_file=ca)
            self.assertIs(v["verified"], want, v)
            self.assertIs(v["crypto_verified"], want, v)
            if not want:
                self.assertEqual(v["reason"], "the token's signature is made over SHA-1 (SignerInfo digestAlgorithm)")


if __name__ == "__main__":
    unittest.main()
