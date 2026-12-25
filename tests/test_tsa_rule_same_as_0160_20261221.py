#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""0.17.0: `_tsa_keyid.weak_signer_digest` is rule 5 of the common core (`_nucleo/openssl.py`), no longer a copy written
here. This keeps the comparison: the function as 0.16.0 had it (below, unchanged but for its name) and the one of this
version give the same verdict (a reason, or None) on every reply built here and on every single changed, removed or
added byte of each, on a day before 2029-01-01, but for SHA-512/224 and SHA3-224, which 0.18.0 admits on no day. The reasons differ in their words, in three ways only, which the test names. Positive control: a
rule that lets SHA-1 through differs."""
import collections
import os
import re
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import test_tsa_token_signature_digest_20261217 as TD  # noqa: E402
from omega_evidence import _tsa_keyid as KI  # noqa: E402

_SIGNER_DIGESTS_0160 = frozenset("2.16.840.1.101.3.4.2.%d" % n for n in range(1, 11))
_WEAK_DIGESTS_0160 = {"1.2.840.113549.2.2": "MD2", "1.2.840.113549.2.4": "MD4", "1.2.840.113549.2.5": "MD5", "1.3.14.3.2.26": "SHA-1"}


DAY = "2028-12-31"


def weak_signer_digest_0160(tsr):
    """omega_evidence/_tsa_keyid.py of v0.16.0, lines 163-192"""
    _items, _one, _oid, DerError = KI._items, KI._one, KI._oid, KI.DerError
    try:
        kids = _items(_one(bytes(tsr), "TimeStampResp", 0x30), "TimeStampResp")
        if len(kids) == 1:
            return None   # no token: no signature to judge; the verdict is the reply's status
        if len(kids) != 2 or kids[1][0] != 0x30:
            return "the token's SignerInfo is not read"
        ci = _items(kids[1][1], "ContentInfo")
        if len(ci) != 2 or ci[1][0] != 0xA0:
            return "the token's SignerInfo is not read"
        sd = _items(_one(ci[1][1], "SignedData", 0x30), "SignedData")
        sis = _items(sd[-1][1], "signerInfos") if sd and sd[-1][0] == 0x31 else []
        if not sis:
            return "the token has no SignerInfo"
        for tag, val in sis:
            si = _items(val, "SignerInfo") if tag == 0x30 else []
            alg = _items(si[2][1], "digestAlgorithm") if len(si) > 2 and si[2][0] == 0x30 else []
            if not alg or alg[0][0] != 0x06:
                return "the token's SignerInfo is not read"
            oid = _oid(alg[0][1], "digestAlgorithm")
            if oid not in _SIGNER_DIGESTS_0160:
                return (f"the token's signature is made over {_WEAK_DIGESTS_0160.get(oid, 'the algorithm ' + oid)} "
                        "(SignerInfo digestAlgorithm): not taken since 0.16.0")
    except DerError:
        return "the token's SignerInfo is not read"
    return None


def built():
    t = KI._tlv
    out = [TD.reply_with_digest(oid, sid) for sid in (0x30, 0x80) for oid in
           ["2a864886f70d0202", "2a864886f70d0204", "2a864886f70d0205", "2b0e03021a", "2a864886f70d010105",
            "2a864886f70d010104", "60864801650304020b", "608648016503040200"] + ["60864801650304020%x" % n for n in range(1, 11)]]
    for kw in (dict(sis=0), dict(sis=2), dict(sis=3), dict(si_tag=0x31), dict(content_tag=0xA1), dict(token_tag=0x31)):
        out += [TD.reply_with_digest("608648016503040201", **kw), TD.reply_with_digest("2b0e03021a", **kw)]
    si = [t(0x30, t(0x02, b"\x01") + t(sid, b"\x01") + t(0x30, t(0x06, bytes.fromhex(oid))))
          for sid, oid in ((0x30, "608648016503040201"), (0x80, "2b0e03021a"))]
    for order in (si[0] + si[1], si[1] + si[0]):   # a good SignerInfo and a SHA-1 one, in both orders
        out.append(t(0x30, t(0x30, t(0x02, b"\x00")) + t(0x30, t(0x06, bytes.fromhex("2a864886f70d010702")) + t(0xA0, t(
            0x30, t(0x02, b"\x03") + t(0x31, b"") + t(0x30, b"") + t(0x31, order))))))
    return out + [t(0x30, t(0x30, t(0x02, b"\x02"))), b"", b"\x30\x00", t(0x30, t(0x30, t(0x02, b"\x00")) + t(0x30, b""))]


def variants(b):
    yield b
    for i in range(len(b)):
        for v in {b[i] ^ 1, b[i] ^ 0x80, 0, 0xFF, 0x30, 0x31, 0xA0, 0x06, 0x04, 0x80, (b[i] + 1) & 255, (b[i] - 1) & 255} - {b[i]}:
            yield b[:i] + bytes([v]) + b[i + 1:]
        yield b[:i]
        yield b[:i] + b[i + 1:]
        yield b[:i] + b"\x00" + b[i:]


def _words(s):
    return None if s is None else re.sub(r"(made over ).*?( \(SignerInfo)", r"\1X\2", s)


class TheSameVerdictAs0160(unittest.TestCase):
    def compare(self, new):
        n, different, pairs = 0, 0, collections.Counter()
        for b in built():
            for v in variants(b):
                old, now = weak_signer_digest_0160(v), new(v)
                n += 1
                different += (old is None) != (now is None or "made over SHA-512/224 " in now or "made over SHA3-224 " in now)
                pairs[(_words(old), _words(now))] += 1
        return n, different, pairs

    def test_the_same_verdict_and_the_three_changes_of_words(self):
        n, different, pairs = self.compare(lambda v: KI.weak_signer_digest(v, DAY))
        self.assertGreater(n, 30000)
        self.assertEqual(different, 0)
        over = "the token's signature is made over X (SignerInfo digestAlgorithm)"
        not_read = "the token's SignerInfo is not read"
        self.assertEqual(set(pairs), {(None, None), (not_read, not_read), (over + ": not taken since 0.16.0", over),
                                      ("the token has no SignerInfo", not_read), (not_read, "the reply is not read"),
                                      (None, over + ", admitted on no day")})
        self.assertTrue(all(pairs.values()))

    def test_positive_control_a_rule_without_sha1_differs(self):
        from omega_evidence._nucleo import openssl as core
        _, different, _ = self.compare(lambda v: None if bytes.fromhex("2b0e03021a") in v else core.weak_token_signature(v, at=DAY))
        self.assertGreater(different, 1000)


if __name__ == "__main__":
    unittest.main()
