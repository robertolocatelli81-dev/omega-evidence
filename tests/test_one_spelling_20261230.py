#!/usr/bin/env python3
# Copyright 2026 Roberto Locatelli — Apache-2.0
"""0.19.0: base64 has one spelling (RFC 4648 §3.5: the unused bits of the last character are zero), and a file of trust
anchors is read only if it is a regular file: a FIFO given to the library blocked open() for ever."""
import base64
import os
import string
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
from omega_evidence import verifier  # noqa: E402
from omega_evidence.interop import dsse  # noqa: E402

ALPHABET = string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/"


def other_spellings(text):
    """the texts that differ from `text` only in the unused bits of its last character: the same bytes to b64decode"""
    body = text.rstrip("=")
    pad = len(text) - len(body)
    i = ALPHABET.index(body[-1])
    return [body[:-1] + ALPHABET[i + k] + "=" * pad for k in range(1, {0: 1, 1: 4, 2: 16}[pad])]


class OneSpelling(unittest.TestCase):
    def test_dsse(self):
        seen = 0
        for n in range(1, 40):
            good = base64.b64encode(bytes(range(200, 200 + n))).decode()
            for s in (good, good.replace("+", "-").replace("/", "_")):
                self.assertEqual(dsse._unb64(s), bytes(range(200, 200 + n)))
            for bad in other_spellings(good):
                self.assertEqual(base64.b64decode(bad), base64.b64decode(good))
                for s in (bad, bad.replace("+", "-").replace("/", "_")):
                    self.assertRaises(ValueError, dsse._unb64, s)
                    seen += 1
        self.assertEqual(seen, 2 * 13 * (3 + 15))

    def test_required_post_quantum_layer_is_judged_by_its_form(self):
        """as the Node, Java and Go verifiers: not canonical is a finding on the pack, not a check that was not run"""
        pk = base64.b64encode(b"\x01" * 1951).decode()      # 1951 bytes: two unused bits
        for key, sig in ((other_spellings(pk)[0], pk), (pk, other_spellings(pk)[0])):
            layers = []
            side = dict(zip(("pq_sig_alg", "pq_public_key_b64", "pq_signature_b64"), ("ml-dsa-65", key, sig)))
            r = verifier._check_pq_cosignature(side, "0" * 64, layers, require_pq=True)
            self.assertIs(r, False)
            self.assertIn("not strict base64", str(layers))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no FIFO on this system")
    def test_a_fifo_as_trust_anchors(self):
        with tempfile.TemporaryDirectory() as d:
            fifo = os.path.join(d, "anchors.pem")
            os.mkfifo(fifo)
            code = ("import sys; sys.path.insert(0, sys.argv[1])\n"
                    "from omega_evidence import _tsa_keyid as K\n"
                    "from omega_evidence.interop import sdjwt\n"
                    "for f in (lambda: K.admitted('openssl', sys.argv[2], '2026-12-30', 'o', 5, None, None),\n"
                    "          lambda: K.nearby('openssl', sys.argv[2], [], b'', 'o', 5, None, None),\n"
                    "          lambda: sdjwt.verify('x', x5c_trust_anchors=sys.argv[2])):\n"
                    "    try: f()\n"
                    "    except OSError as e: assert 'not a regular file' in str(e), e\n"
                    "    else: raise SystemExit('taken')\n")
            r = subprocess.run([sys.executable, "-c", code, ROOT, fifo], capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr[-600:])

    def test_the_token_of_the_renewal_calendar(self):
        """the last archive time-stamp is read by the same rule: unused bits that are not zero are no token"""
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import test_renewal_calendar_20261218 as C
        seen = set()
        for n in range(1, 9):
            good = base64.b64encode(C.reply(["1.2.840.113549.1.1.11"], cert_oids=("1.2.840.113549.1.1.11",) * n)).decode()
            self.assertEqual(C.PR.renewal_calendar(C.record(good), 2026)["status"], "acceptable")
            for bad in other_spellings(good) if good.endswith("=") else []:
                seen.add(len(good) - len(good.rstrip("=")))
                self.assertEqual(C.PR.renewal_calendar(C.record(bad), 2026)["status"], "no_trusted_time", bad[-8:])
        self.assertEqual(seen, {1, 2})

    def test_anchors_that_are_not_a_regular_file_are_not_the_token_s_fault(self):
        from omega_evidence import timestamp
        if not timestamp._openssl_exe():
            self.skipTest("no openssl: verify answers before it reads the anchors")
        with tempfile.TemporaryDirectory() as d:
            names = [d]
            if hasattr(os, "mkfifo"):
                names.append(os.path.join(d, "anchors.pem"))
                os.mkfifo(names[-1])
            for name in names:
                code = ("import sys, json; sys.path.insert(0, sys.argv[1])\n"
                        "from omega_evidence import timestamp\n"
                        "print(json.dumps(timestamp.verify('AAAA', '0' * 64, ca_file=sys.argv[2])))\n")
                r = subprocess.run([sys.executable, "-c", code, ROOT, name], capture_output=True, text=True, timeout=60)
                self.assertEqual(r.returncode, 0, r.stderr[-600:])
                self.assertIn('"verified": false', r.stdout)
                self.assertIn('"reason": "ca_file not readable: ', r.stdout)


if __name__ == "__main__":
    unittest.main()
