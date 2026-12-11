"""A `cryptography` that has the `mldsa` module and not the algorithm (measured with the Linux wheel of 47.0.0): the
layer is "not available", as without the package. On 0.15.0 the module alone was enough, and a valid ML-DSA-65 signature
was an invalid one."""
import base64
import sys
import os
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from omega_evidence.pqbackends import mldsa as M  # noqa: E402


class NoMlDsa(unittest.TestCase):
    @unittest.skipUnless(M.available(), "needs cryptography with ML-DSA to sign")
    def test_the_module_without_the_algorithm_is_not_available(self):
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric import mldsa
        k = mldsa.MLDSA65PrivateKey.generate()
        pk, sig = (base64.b64encode(x).decode() for x in (k.public_key().public_bytes_raw(), k.sign(b"m")))
        self.assertIs(M.verify_fn(pk, sig, b"m"), True)
        no = UnsupportedAlgorithm("ML-DSA-65 is not supported by this backend.")
        with mock.patch.object(mldsa, "MLDSA65PrivateKey") as s, mock.patch.object(mldsa, "MLDSA65PublicKey") as p:
            s.from_seed_bytes.side_effect = s.generate.side_effect = p.from_public_bytes.side_effect = no
            self.assertIs(M.available(), False)
            self.assertEqual(M.try_load()["registered"], False)
            with self.assertRaises(RuntimeError):      # not checked, not False
                M.verify_fn(pk, sig, b"m")


if __name__ == "__main__":
    unittest.main()
