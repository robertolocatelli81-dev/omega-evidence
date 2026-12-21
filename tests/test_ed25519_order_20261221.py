#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""0.17.0: a producer signature that OpenSSL's cofactorless Ed25519 verify accepts is still a FAIL when the key is of mixed
order, when R is of small order, or when the key is the identity (with an ordinary R), in the four verifiers: Python, and
Node, Go and Java where they are found (OEVERIFY_GO / OEVERIFY_JAVA, else built here; with OE_REQUIRE_ALL_VERIFIERS=1,
the CI job independent-verifiers, a missing one is a failure). Each case first checks that the Ed25519 library in use
accepts the signature (OpenSSL through `cryptography`; without it the pure-Python backend, which accepts the same ones but
the keys that do not decode), so the refusal comes from the check; the must-pass twins are keys in the subgroup, of both
square roots and both signs of x, for the key and for R. Up to 0.16.x the four verifiers passed the mixed-order key and
the small-order R (their fixed list held 10 keys). Python only: several keys in one process, and the bound on the
answers kept (a library is called by processes that live long). Go, Java and JavaScript keep no answer."""
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from omega_evidence import _ed25519_pure, pack as P, signing, verifier  # noqa: E402
from omega_evidence._nucleo import ed25519_order as o  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric import ed25519
except ImportError:   # the CI cells without cryptography: the positive control is the pure-Python backend, the one verify_signature uses there
    ed25519 = None

L = 2 ** 252 + 27742317777372353535851937790883648493
B = o.decode(bytes.fromhex("58" + "66" * 31))
T8 = o.decode(bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"))   # a point of order 8
IDENTITY = bytes([1]) + bytes(31)
OTHERS = {}


def _h(*parts):
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little") % L


def _sign(a, pub, msg, R=None, r=0):
    renc = R if R is not None else o.encode(o.scalar_mul(r, B))
    return renc + ((r + _h(renc, pub, msg) * a) % L).to_bytes(32, "little")


def setUpModule():
    OTHERS["dir"] = d = tempfile.mkdtemp(prefix="oe-ed25519-")
    if shutil.which("node"):
        OTHERS["node"] = ["node", os.path.join(ROOT, "verifiers", "js", "oeverify.mjs")]
    # as test_banchi_20261120: OEVERIFY_GO is one path, OEVERIFY_JAVA is split on spaces; never shlex (POSIX rules eat
    # the backslashes of a Windows path)
    if os.environ.get("OEVERIFY_GO"):
        OTHERS["go"] = [os.environ["OEVERIFY_GO"]]
    elif shutil.which("go"):
        b = os.path.join(d, "oeverify.exe" if os.name == "nt" else "oeverify")
        if subprocess.run(["go", "build", "-o", b, "./cmd/oeverify"], cwd=os.path.join(ROOT, "verifiers", "go"),
                          capture_output=True).returncode == 0:
            OTHERS["go"] = [b]
    if os.environ.get("OEVERIFY_JAVA"):
        OTHERS["java"] = os.environ["OEVERIFY_JAVA"].split()
    elif shutil.which("javac"):
        out = os.path.join(d, "oej")
        if subprocess.run(["javac", "-d", out, os.path.join(ROOT, "verifiers", "java", "OeVerify.java")],
                          capture_output=True).returncode == 0:
            OTHERS["java"] = [os.path.join(os.path.dirname(os.path.realpath(shutil.which("javac"))), "java"), "-cp", out, "OeVerify"]


def tearDownModule():
    shutil.rmtree(OTHERS.get("dir", ""), ignore_errors=True)


def _library_accepts(pub, sig, msg):
    if ed25519 is None:
        return _ed25519_pure.verify(pub, msg, sig)
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except Exception:
        return False


def _other_root(enc):
    """True when decoding these 32 octets takes the second square root (RFC 8032 5.1.3 step 3, x multiplied by 2^((p-1)/4))."""
    y = int.from_bytes(enc, "little") & ((1 << 255) - 1)
    u, v = (y * y - 1) % o.p, (o.d * y * y + 1) % o.p
    x = u * pow(v, 3, o.p) * pow(u * pow(v, 7, o.p), (o.p - 5) // 8, o.p) % o.p
    return v * x * x % o.p != u


class Ed25519Order(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix="oe-ed25519-case-")
        cls.a = _h(b"oe test scalar") or 1
        cls.A = o.encode(o.scalar_mul(cls.a, B))
        cls.n = 0

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d, ignore_errors=True)

    def test_all_four_verifiers_are_here_when_required(self):
        if os.environ.get("OE_REQUIRE_ALL_VERIFIERS") == "1":
            self.assertEqual(sorted(k for k in OTHERS if k != "dir"), ["go", "java", "node"])

    def _statuses(self, pub, make_sig, library_accepts=True):
        """A signed pack whose sidecar carries `pub` and the signature make_sig(message): the producer-signature status
        of every verifier found, after checking that the Ed25519 library in use accepts the signature."""
        self.__class__.n += 1
        p = os.path.join(self.d, f"p{self.n}.json")
        P.write_pack(p, P.build_pack("demo", {"claim": "anything"}, "Proves integrity; does NOT prove the claim."))
        P.sign_pack(p, signing.Identity("acme"))
        sp = p[:-5] + ".sig.json"
        with open(sp, encoding="utf-8") as f:
            sd = json.load(f)
        msg = sd["signed_pack_sha3"].encode("utf-8")
        sig = make_sig(msg)
        self.assertIs(_library_accepts(pub, sig, msg), library_accepts, "positive control: what the Ed25519 library says of the signature")
        sd["public_key_b64"] = base64.b64encode(pub).decode()
        sd["signature_b64"] = base64.b64encode(sig).decode()
        sd.pop("fingerprint", None)
        with open(sp, "w", encoding="utf-8") as f:
            json.dump(sd, f)
        got = {"python": verifier.verify_pack(p)}
        for name, argv in OTHERS.items():
            if name != "dir":
                got[name] = json.loads(subprocess.run(argv + [p], capture_output=True, text=True, encoding="utf-8",
                                                      timeout=300).stdout)
        return {k: [x["status"] for x in v["layers"] if x["layer"] == "producer-signature"] for k, v in got.items()}

    def _expect(self, statuses, want):
        for name, st in statuses.items():
            self.assertEqual(st, [want], name)

    def test_twin_a_key_in_the_subgroup_passes(self):
        self.assertIsNone(o.key_problem(self.A))
        self._expect(self._statuses(self.A, lambda m: _sign(self.a, self.A, m, r=12345)), "PASS")

    def test_twins_of_both_square_roots_and_both_signs_pass(self):
        # decoding takes one of two square roots and one of two signs of x, for the key and for R: a verifier that is
        # wrong in one of them refuses honest signatures (half of them, for the square root)
        seen, n = set(), 0
        while len(seen) < 8:
            n += 1
            a, r = _h(b"oe twin scalar %d" % n) or 1, _h(b"oe twin nonce %d" % n) or 1
            A, R = o.encode(o.scalar_mul(a, B)), o.encode(o.scalar_mul(r, B))
            new = {("key", _other_root(A), A[31] >> 7), ("R", _other_root(R), R[31] >> 7)} - seen
            if new:
                seen |= new
                with self.subTest(n=n, covers=sorted(new)):
                    self.assertIsNone(o.key_problem(A))
                    self._expect(self._statuses(A, lambda m: _sign(a, A, m, r=r)), "PASS")
        self.assertEqual(seen, {(w, root, sign) for w in ("key", "R") for root in (False, True) for sign in (0, 1)})

    def test_mixed_order_key(self):
        A2 = o.encode(o.add(o.scalar_mul(self.a, B), T8))   # A + T: [k]T vanishes when 8 divides k

        def make(m):
            r = 1
            while _h(o.encode(o.scalar_mul(r, B)), A2, m) % 8:
                r += 1
            return _sign(self.a, A2, m, r=r)
        self.assertEqual(o.key_problem(A2), "mixed_order_key")
        self._expect(self._statuses(A2, make), "FAIL")

    def test_small_order_r(self):
        self._expect(self._statuses(self.A, lambda m: _sign(self.a, self.A, m, R=IDENTITY)), "FAIL")   # S = k·a

    def test_identity_key_with_an_ordinary_r(self):
        self._expect(self._statuses(IDENTITY, lambda m: o.encode(o.scalar_mul(4242, B)) + (4242).to_bytes(32, "little")),
                     "FAIL")   # [S]B = R with S = r: any message, no secret


    def _accepted_under(self, pub, order, msg):
        """A signature OpenSSL accepts under `pub` = [a]B + T with T of the given order: r chosen so that the order divides k."""
        r = 1
        while _h(o.encode(o.scalar_mul(r, B)), pub, msg) % order:
            r += 1
        return _sign(self.a, pub, msg, r=r)

    def test_mixed_order_key_with_each_point_of_small_order(self):
        # T of order 2 and 4 too: [L](A + T) = T, and for the point of order 2 that is (0, -1), whose x is 0 like the neutral point's
        Apt = o.scalar_mul(self.a, B)
        for i in range(1, 8):
            order = 8 if i % 2 else (4 if i % 4 else 2)
            with self.subTest(i=i, order=order):
                A2 = o.encode(o.add(Apt, o.scalar_mul(i, T8)))
                self.assertEqual(o.key_problem(A2), "mixed_order_key")
                self.assertTrue(signing.weak_ed25519_key(A2))
                self._expect(self._statuses(A2, lambda m: self._accepted_under(A2, order, m)), "FAIL")

    def test_key_that_does_not_decode_accepted_by_openssl_is_a_fail(self):
        # RFC 8032 5.1.7 step 1 refuses them; OpenSSL reads y mod p and ignores the sign bit of x = 0: the identity and a point of order 4
        for name, y, sign, order in (("identity, x = 0 with the sign bit set", 1, 1, 1), ("identity, y = p + 1", o.p + 1, 0, 1),
                                     ("order 4, y = p", o.p, 0, 4), ("order 4, y = p, the other x", o.p, 1, 4)):
            with self.subTest(key=name):
                pub = (y | (sign << 255)).to_bytes(32, "little")

                def make(m, pub=pub, order=order):
                    r = 1
                    while _h(o.encode(o.scalar_mul(r, B)), pub, m) % order:
                        r += 1
                    return o.encode(o.scalar_mul(r, B)) + r.to_bytes(32, "little")   # [S]B = R + [k]A with [k]A neutral
                self.assertEqual(o.key_problem(pub), "key_not_decodable")
                self.assertTrue(signing.weak_ed25519_key(pub))
                # the pure-Python backend refuses these keys by itself (measured 21/12/2026); OpenSSL does not
                self._expect(self._statuses(pub, make, library_accepts=ed25519 is not None), "FAIL")

    def test_each_point_of_small_order_as_the_key(self):
        # the eight points [i]T: with R = [r]B and S = r, [S]B = R + [k]A whenever the order of A divides k: no secret needed
        for i in range(8):
            order = 1 if i == 0 else 8 if i % 2 else (4 if i % 4 else 2)
            with self.subTest(i=i, order=order):
                pub = o.encode(o.scalar_mul(i, T8))

                def make(m, pub=pub, order=order):
                    r = 1
                    while _h(o.encode(o.scalar_mul(r, B)), pub, m) % order:
                        r += 1
                    return o.encode(o.scalar_mul(r, B)) + r.to_bytes(32, "little")
                self.assertEqual(o.key_problem(pub), "small_order_key")
                self.assertTrue(signing.weak_ed25519_key(pub))
                self._expect(self._statuses(pub, make), "FAIL")

    def test_one_process_several_keys_each_judged_by_its_own(self):
        # what is remembered for one key is not the answer for another, in either order
        msg = b"several keys"
        A2 = o.encode(o.add(o.scalar_mul(self.a, B), T8))
        b = _h(b"oe second scalar") or 1
        Bk = o.encode(o.scalar_mul(b, B))
        good = (self.A, _sign(self.a, self.A, msg, r=777))
        mixed = (A2, self._accepted_under(A2, 8, msg))
        small_r = (self.A, _sign(self.a, self.A, msg, R=IDENTITY))
        ident = (IDENTITY, o.encode(o.scalar_mul(9, B)) + (9).to_bytes(32, "little"))
        good2 = (Bk, _sign(b, Bk, msg, r=31))
        for pairs, want in (([good, mixed, small_r, ident, good2, good], [True, False, False, False, True, True]),
                            ([mixed, ident, good, mixed, good2, small_r], [False, False, True, False, True, False])):
            self.assertEqual([signing.verify_signature(base64.b64encode(pk).decode(), base64.b64encode(s).decode(), msg)
                              for pk, s in pairs], want)

    def test_the_key_answers_kept_are_bounded(self):
        # a process that lives long (a server verifying packs) is given any number of keys: at most 4096 answers are kept
        kept = signing._ed25519_key_problem
        self.assertEqual(kept.cache_info().maxsize, 4096)
        msg = b"bound"
        sig = base64.b64encode(_sign(self.a, self.A, msg, r=5)).decode()
        before = kept.cache_info()
        for _ in range(2):
            self.assertIs(signing.verify_signature(base64.b64encode(self.A).decode(), sig, msg), True)
        after = kept.cache_info()
        self.assertGreaterEqual(after.hits - before.hits, 1)   # the second time the answer for the key is not computed again
        self.assertLessEqual(after.currsize, 4096)


if __name__ == "__main__":
    unittest.main()
