#!/usr/bin/env python3
# Copyright 2026 Roberto Locatelli — Apache-2.0
"""0.16.0: a token whose own signature is made over MD2, MD4, MD5 or SHA-1 (the SignerInfo's digestAlgorithm) is not
verified. `-auth_level 1` looks at the certificates of the chain, not at this signature. Positive control, measured on
e23b63d: a token of `openssl ts -reply` with `signer_digest = sha1` was `verified: True`, in both forms of `sid`."""
import base64
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_tsa_signer_key_id_20261117 as K  # noqa: E402
from omega_evidence import _tsa_keyid as KI  # noqa: E402
from omega_evidence import timestamp as T  # noqa: E402

OIDS = {"MD2": "2a864886f70d0202", "MD4": "2a864886f70d0204", "MD5": "2a864886f70d0205", "SHA-1": "2b0e03021a",
        "sha256": "608648016503040201"}


def reply_with_digest(oid_hex, sid_tag=0x30, sis=1):
    """a TimeStampResp whose token carries `sis` SignerInfos over the digest `oid_hex` (only what the check reads)"""
    t = KI._tlv
    alg = t(0x30, t(0x06, bytes.fromhex(oid_hex)) + t(0x05, b""))
    si = t(0x30, t(0x02, b"\x01") + t(sid_tag, b"\x01") + alg)
    sd = t(0x30, t(0x02, b"\x03") + t(0x31, b"") + t(0x30, b"") + t(0x31, si * sis))
    ci = t(0x30, t(0x06, bytes.fromhex("2a864886f70d010702")) + t(0xA0, sd))
    return t(0x30, t(0x30, t(0x02, b"\x00")) + ci)


class TheSignersDigest(unittest.TestCase):
    def test_each_weak_digest_and_both_sid_forms(self):
        for name, oid in OIDS.items():
            for sid in (0x30, 0x80):
                why = KI.weak_signer_digest(reply_with_digest(oid, sid))
                if name == "sha256":
                    self.assertIsNone(why)
                else:
                    self.assertIn(f"made over {name} ", why)

    def test_the_second_signer_info_is_read_too(self):
        good, weak = reply_with_digest(OIDS["sha256"]), reply_with_digest(OIDS["MD5"])
        t = KI._tlv
        # the same reply with both SignerInfos
        si_good = KI._items(KI._items(KI._items(KI._items(KI._items(good, "r")[0][1], "r")[1][1], "c")[1][1], "s")[0][1], "sd")[3][1]
        si_weak = KI._items(KI._items(KI._items(KI._items(KI._items(weak, "r")[0][1], "r")[1][1], "c")[1][1], "s")[0][1], "sd")[3][1]
        sd = t(0x30, t(0x02, b"\x03") + t(0x31, b"") + t(0x30, b"") + t(0x31, si_good + si_weak))
        ci = t(0x30, t(0x06, bytes.fromhex("2a864886f70d010702")) + t(0xA0, sd))
        self.assertIn("made over MD5 ", KI.weak_signer_digest(t(0x30, t(0x30, t(0x02, b"\x00")) + ci)))

    def test_what_is_not_read_is_refused(self):
        t = KI._tlv
        status = t(0x30, t(0x02, b"\x00"))

        def resp(si_set_value):
            sd = t(0x30, t(0x31, si_set_value))
            return t(0x30, status + t(0x30, t(0x06, b"\x2a") + t(0xA0, sd)))
        for bad in (reply_with_digest(OIDS["sha256"], sis=0),                       # no SignerInfo
                    reply_with_digest(OIDS["sha256"]) + b"\x00",                    # bytes after the reply
                    t(0x30, status + t(0x30, t(0x06, b"\x2a") + t(0x04, b""))),     # content not [0]
                    resp(t(0x30, t(0x02, b"\x01"))),                                # SignerInfo without digestAlgorithm
                    resp(t(0x30, t(0x02, b"\x01") + t(0x80, b"\x01") + t(0x30, t(0x04, b"")))),   # algorithm not an OID
                    resp(t(0x04, b"x"))):                                           # SignerInfo not a SEQUENCE
            self.assertIsNotNone(KI.weak_signer_digest(bad), bad.hex())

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
        for tok, want in ((tsr256, True), (ski256, True), (tsr1, False), (ski1, False)):
            v = T.verify(base64.b64encode(tok).decode(), K.DIGEST, ca_file=ca)
            self.assertIs(v["verified"], want, v)
            if not want:
                self.assertEqual(v["reason"], "the token's signature is made over SHA-1 (SignerInfo digestAlgorithm): not taken since 0.16.0")


if __name__ == "__main__":
    unittest.main()
