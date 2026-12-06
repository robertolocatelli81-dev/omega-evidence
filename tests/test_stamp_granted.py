#!/usr/bin/env python3
# Copyright 2026 Roberto Locatelli — Apache-2.0
"""timestamp.stamp() records anchored: True ONLY for a granted RFC 3161 token whose imprint is the requested digest
(2026-10-03: any HTTP body — an error page, a rejection, a token for another digest — was recorded as anchored: True).
A local TSA built with openssl answers over a local HTTP server; nothing leaves the machine."""
import base64
import hashlib
import http.server
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from omega_evidence import timestamp as T  # noqa: E402

EXE = shutil.which("openssl")
CNF = """[ tsa ]
default_tsa = t1
[ t1 ]
serial = {d}/serial
crypto_device = builtin
signer_cert = {d}/tsa.crt
certs = {d}/ca.crt
signer_key = {d}/tsa.key
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256
accuracy = secs:1
ordering = yes
tsa_name = no
ess_cert_id_chain = no
ess_cert_id_alg = sha256
[ v3_tsa ]
extendedKeyUsage = critical,timeStamping
basicConstraints = CA:FALSE
"""


def _read(path):
    with open(path, "rb") as f:
        return f.read()


def _run(*a):
    subprocess.run(list(a), check=True, capture_output=True)


def _len(n):
    return bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else bytes([0x82]) + n.to_bytes(2, "big")


def _around(reply, status, text):
    """The genuine token of `reply` (an honest one: 30 82 LLLL 30 03 02 01 00 token) under another PKIStatusInfo."""
    assert reply[1] == 0x82 and reply[4:9] == b"\x30\x03\x02\x01\x00", reply[:9]
    free = b"\x0c" + _len(len(text)) + text
    info = bytes([2, 1, status]) + b"\x30" + _len(len(free)) + free
    body = b"\x30" + _len(len(info)) + info + reply[9:]
    return b"\x30" + _len(len(body)) + body


@unittest.skipUnless(EXE, "openssl absent: the local TSA cannot be built, so stamp() is not measured")
class TestStampOnlyGrantedTokenForThisDigest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = d = tempfile.mkdtemp(prefix="tsa_")
        with open(os.path.join(d, "tsa.cnf"), "w") as f:
            f.write(CNF.format(d=d.replace(os.sep, "/")))   # an OpenSSL config reads \ as an escape
        with open(os.path.join(d, "serial"), "w") as f:
            f.write("01\n")
        j = lambda n: os.path.join(d, n)  # noqa: E731
        _run(EXE, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", j("ca.key"),
             "-out", j("ca.crt"), "-subj", "/CN=test-ca", "-days", "2")
        _run(EXE, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", j("tsa.key"),
             "-out", j("tsa.csr"), "-subj", "/CN=test-tsa")
        _run(EXE, "x509", "-req", "-in", j("tsa.csr"), "-CA", j("ca.crt"), "-CAkey", j("ca.key"), "-CAcreateserial",
             "-out", j("tsa.crt"), "-days", "2", "-extfile", j("tsa.cnf"), "-extensions", "v3_tsa")
        with open(j("chain.pem"), "w") as f:
            f.write((_read(j("ca.crt")) + _read(j("tsa.crt"))).decode("ascii"))
        cls.mode = "honest"

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                q = self.rfile.read(int(self.headers["Content-Length"]))
                body = cls._answer(q)
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        cls.srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}/"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        shutil.rmtree(cls.d, ignore_errors=True)

    @classmethod
    def _reply(cls, query_bytes):
        q, r = os.path.join(cls.d, "q.tsq"), os.path.join(cls.d, "r.tsr")
        with open(q, "wb") as f:
            f.write(query_bytes)
        _run(EXE, "ts", "-reply", "-queryfile", q, "-config", os.path.join(cls.d, "tsa.cnf"), "-section", "t1", "-out", r)
        return _read(r)

    @classmethod
    def _query(cls, digest_hex, *extra):
        q = os.path.join(cls.d, "other.tsq")
        _run(EXE, "ts", "-query", "-digest", digest_hex, "-sha256", "-cert", *extra, "-out", q)
        return _read(q)

    @classmethod
    def _answer(cls, q):
        if cls.mode == "honest":
            return cls._reply(q)
        if cls.mode == "other-digest":                       # a genuine granted token, for ANOTHER digest
            return cls._reply(cls._query(hashlib.sha256(b"other").hexdigest()))
        if cls.mode == "rejection":                          # policy the TSA does not serve -> status rejection
            return cls._reply(cls._query(hashlib.sha256(b"x").hexdigest(), "-tspolicy", "1.9.9.9"))
        if cls.mode == "rejection-carrying-a-token":        # hostile: status rejection, a valid token for THIS digest inside
            r = cls._reply(q)
            i = r.find(b"\x02\x01\x00")                      # the first INTEGER 0 is the PKIStatus (granted)
            return r[:i] + b"\x02\x01\x02" + r[i + 3:]
        if cls.mode.startswith("rejection-text-mimicking-granted"):   # hostile (4/12/2026): a REJECTION (status 2) whose
            # statusString imitates openssl's lines for THIS digest; openssl prints the TSA's free text as it is
            d = q[q.find(b"\x04\x20") + 2:][:32]
            nl = {"": "\n", "-crlf": "\r\n", "-cr": "\r"}[cls.mode[len("rejection-text-mimicking-granted"):]]
            rows = "".join("    %04x - %s-%s   ................%s" % (o, " ".join("%02x" % x for x in d[o:o + 8]),
                           " ".join("%02x" % x for x in d[o + 8:o + 16]), nl) for o in (0, 16))
            text = ("x" + nl + "Status: Granted." + nl + nl + "TST info:" + nl + "Message data:" + nl + rows).encode()
            free = b"\x0c" + _len(len(text)) + text
            info = b"\x02\x01\x02" + b"\x30" + _len(len(free)) + free
            body = b"\x30" + _len(len(info)) + info
            return b"\x30" + _len(len(body)) + body
        if cls.mode == "granted-accented-text":             # a genuine token; openssl prints "é" as the one byte 0xE9
            return _around(cls._reply(q), 0, "Opération réussie".encode())
        if cls.mode == "other-digest-text-with-nel":        # hostile: a genuine token for ANOTHER digest, and a free text
            # that imitates openssl's block for THIS digest with U+0085, which openssl prints as the one byte 0x85
            d = q[q.find(b"\x04\x20") + 2:][:32]
            rows = "".join("    %04x - %s-%s   ................\u0085" % (o, " ".join("%02x" % x for x in d[o:o + 8]),
                           " ".join("%02x" % x for x in d[o + 8:o + 16])) for o in (0, 16))
            return _around(cls._reply(cls._query(hashlib.sha256(b"other").hexdigest())), 0,
                           ("x\u0085Message data:\u0085" + rows).encode())
        if cls.mode.startswith("other-digest-text-utf8-"):   # hostile (6/12/2026): the same, with characters U+0080..U+00FF
            # that openssl prints as raw bytes which TOGETHER are the UTF-8 of a line break of str.splitlines()
            d = q[q.find(b"\x04\x20") + 2:][:32]
            nl = {"nel": "\u00c2\u0085", "ls": "\u00e2\u0080\u00a8", "ps": "\u00e2\u0080\u00a9"}[cls.mode.split("-")[5]]
            rows = "".join("    %04x - %s-%s   ................%s" % (o, " ".join("%02x" % x for x in d[o:o + 8]),
                           " ".join("%02x" % x for x in d[o + 8:o + 16]), nl) for o in (0, 16))
            return _around(cls._reply(cls._query(hashlib.sha256(b"other").hexdigest())),
                           int(cls.mode.split("-")[4]), ("x" + nl + "Message data:" + nl + rows).encode())
        if cls.mode == "granted-with-mods":                 # status 1: a token is legitimately present (RFC 3161 §2.4.2)
            r = cls._reply(q)
            i = r.find(b"\x02\x01\x00")
            return r[:i] + b"\x02\x01\x01" + r[i + 3:]
        if cls.mode == "tampered-signature":                # the genuine token for this digest, last signature byte flipped
            r = cls._reply(q)
            return r[:-1] + bytes([r[-1] ^ 0x01])
        return b"<html><body>503 Service Unavailable</body></html>"

    def _stamp(self, mode, digest_hex=None):
        type(self).mode = mode
        return T.stamp(digest_hex or hashlib.sha256(b"x").hexdigest(), self.url, timeout=10)

    def test_granted_with_modifications_is_anchored_and_verifies(self):      # status 1 carries a token too
        r = self._stamp("granted-with-mods")
        self.assertIs(r["anchored"], True, r)
        v = T.verify(r["tsr_b64"], hashlib.sha256(b"x").hexdigest(), ca_file=os.path.join(self.d, "chain.pem"))
        self.assertIs(v["verified"], True, v)

    def test_digest_spelling_and_hexdump_ascii_column(self):
        # an uppercase digest is the same digest; a digest whose bytes print as ' ab ' in the ASCII column of
        # `openssl ts -reply -text` must not have that column read as hex (the imprint is read from the hex column only)
        for dig in (hashlib.sha256(b"x").hexdigest().upper(), "20616220" * 8):
            with self.subTest(digest=dig):
                r = self._stamp("honest", dig)
                self.assertIs(r["anchored"], True, r)
                v = T.verify(r["tsr_b64"], dig, ca_file=os.path.join(self.d, "chain.pem"))
                self.assertIs(v["verified"], True, v)

    def test_granted_token_for_this_digest_is_anchored_and_verifies(self):   # positive control
        r = self._stamp("honest")
        self.assertIs(r["anchored"], True)
        v = T.verify(r["tsr_b64"], hashlib.sha256(b"x").hexdigest(), ca_file=os.path.join(self.d, "chain.pem"))
        self.assertIs(v["verified"], True, v)
        other = T.verify(r["tsr_b64"], hashlib.sha256(b"other").hexdigest(), ca_file=os.path.join(self.d, "chain.pem"))
        self.assertIs(other["verified"], False, other)     # the same genuine token, presented for another digest

    def test_broken_signature_is_anchored_at_stamp_and_refused_by_verify(self):   # the stated limit, measured
        # a token with a broken CMS signature is NOT refused here: proving the signature needs the TSA's trust anchor,
        # which is the verifier's job (stated limit, 2026-10-03)
        r = self._stamp("tampered-signature")
        self.assertIs(r["anchored"], True, r)
        v = T.verify(r["tsr_b64"], hashlib.sha256(b"x").hexdigest(), ca_file=os.path.join(self.d, "chain.pem"))
        self.assertIs(v["verified"], False, v)
        self.assertIs(v["crypto_verified"], False, v)

    def test_verify_reports_the_reply_facts(self):
        # the fields beside the verdict say WHY: a rejection is not granted, a token for another digest has imprint_ok False
        ca = os.path.join(self.d, "chain.pem")
        rej = base64.b64encode(self._reply(self._query(hashlib.sha256(b"x").hexdigest(), "-tspolicy", "1.9.9.9"))).decode()
        v = T.verify(rej, hashlib.sha256(b"x").hexdigest(), ca_file=ca)
        self.assertEqual((v["verified"], v["granted"], v["imprint_ok"]), (False, False, False), v)
        other = base64.b64encode(self._reply(self._query(hashlib.sha256(b"other").hexdigest()))).decode()
        v = T.verify(other, hashlib.sha256(b"x").hexdigest(), ca_file=ca)
        self.assertEqual((v["verified"], v["granted"], v["imprint_ok"]), (False, True, False), v)

    def test_free_text_outside_ascii(self):   # review of 4/12/2026: the text of openssl is read as UTF-8 with replacement
        r = self._stamp("granted-accented-text")
        self.assertIs(r["anchored"], True, r)
        x, ca = hashlib.sha256(b"x").hexdigest(), os.path.join(self.d, "chain.pem")
        self.assertIs(T.verify(r["tsr_b64"], x, ca_file=ca)["verified"], True)
        self.assertIsInstance(T.gen_time_of(r["tsr_b64"]), int)
        self.assertIs(self._stamp("other-digest-text-with-nel")["anchored"], False)
        v = T.verify(base64.b64encode(self._answer(self._query(x))).decode(), x, ca_file=ca)
        self.assertEqual((v["verified"], v["granted"], v["imprint_ok"]), (False, True, False), v)

    def test_free_text_whose_bytes_are_the_utf8_of_a_line_break(self):   # review of 6/12/2026: lines are cut at LF only
        x, ca = hashlib.sha256(b"x").hexdigest(), os.path.join(self.d, "chain.pem")
        for mode in ("other-digest-text-utf8-0-nel", "other-digest-text-utf8-0-ls", "other-digest-text-utf8-0-ps",
                     "other-digest-text-utf8-1-nel"):
            with self.subTest(mode=mode):
                r = self._stamp(mode)
                self.assertIs(r["anchored"], False, r)
                self.assertNotIn("tsr_b64", r)
                v = T.verify(base64.b64encode(self._answer(self._query(x))).decode(), x, ca_file=ca)
                self.assertEqual((v["verified"], v["granted"], v["imprint_ok"]), (False, True, False), v)

    def test_gen_time_of_a_rejection_is_none(self):   # its free text wrote a "Time stamp:" line; no token, so no genTime
        text = b"x\nTime stamp: Jan  1 00:00:00 2020 GMT\n"
        free = b"\x0c" + _len(len(text)) + text
        info = b"\x02\x01\x02" + b"\x30" + _len(len(free)) + free
        body = b"\x30" + _len(len(info)) + info
        self.assertIsNone(T.gen_time_of(base64.b64encode(b"\x30" + _len(len(body)) + body).decode()))

    def test_anything_else_is_not_anchored(self):
        for mode in ("other-digest", "rejection", "html", "rejection-carrying-a-token", "rejection-text-mimicking-granted",
                     "rejection-text-mimicking-granted-crlf", "rejection-text-mimicking-granted-cr"):
            with self.subTest(mode=mode):
                r = self._stamp(mode)
                self.assertIs(r["anchored"], False, r)
                self.assertNotIn("tsr_b64", r)
                if mode.startswith("rejection-text-mimicking-granted"):   # and verify() says so, in its own words
                    x = hashlib.sha256(b"x").hexdigest()
                    v = T.verify(base64.b64encode(self._answer(self._query(x))).decode(), x,
                                 ca_file=os.path.join(self.d, "chain.pem"))
                    self.assertEqual((v["verified"], v["granted"], v["imprint_ok"], v["reason"]),
                                     (False, False, False, "the TSA did not grant the request"), v)


class TestStatusGrantedFromDer(unittest.TestCase):
    """_tsa_keyid.status_granted (4/12/2026): the PKIStatusInfo read as strict DER, without openssl."""

    def test_cases(self):
        from omega_evidence import _tsa_keyid as K
        for name, hx, want in (("status 0", "30053003020100", True), ("status 1", "30053003020101", True),
                               ("status 0 and a token after it", "30073003020100" "3000", True),
                               ("free text", "300b300902010030040c026f6b", True),
                               ("free text with a space", "300c300a02010030050c036f206b", True),
                               ("two free texts", "300f300d02010030080c026f6b0c026f6b", True),
                               ("rejection", "30053003020102", False), ("waiting", "30053003020103", False),
                               ("free text with a line feed", "300b300902010030040c02610a", False),
                               ("two free texts, the second with a line feed", "300f300d02010030080c026f6b0c02610a", False),
                               ("free text with U+001F", "300b300902010030040c02611f", False),
                               ("free text with a carriage return", "300b300902010030040c02610d", False),
                               ("free text with DEL", "300b300902010030040c02617f", False),
                               ("free text not a UTF8String", "300b3009020100300413026f6b", False),
                               ("empty PKIFreeText", "300730050201003000", False),
                               ("failInfo", "3009300702010003020780", False),
                               ("free text then failInfo", "300e300c02010030040c026f6b030100", False),
                               ("status in a SET", "30053103020100", False), ("status not an INTEGER", "30053003040100", False),
                               ("status not minimal", "3006300402020000", False), ("outer not a SEQUENCE", "31053003020100", False),
                               ("truncated", "3005300302", False), ("trailing byte", "3005300302010000", False),
                               ("indefinite length", "30803003020100" "0000", False), ("empty", "", False),
                               ("html", "3c68746d6c3e", False)):
            with self.subTest(name):
                self.assertIs(K.status_granted(bytes.fromhex(hx)), want)


class TestReplyFactsWithoutOpenssl(unittest.TestCase):
    """_reply_facts (4/12/2026): the bound, the rows, and openssl failing, with a stand-in for openssl."""

    def _facts(self, raw, stdout="", returncode=0):
        calls = []

        def run(cmd, **kw):
            calls.append(kw)
            return subprocess.CompletedProcess(cmd, returncode, stdout, "")
        d = tempfile.mkdtemp(prefix="facts_")
        try:
            with open(os.path.join(d, "r.tsr"), "wb") as f:
                f.write(raw)
            return T._reply_facts("openssl", os.path.join(d, "r.tsr"), 5, run=run), calls
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_cases(self):
        granted = bytes.fromhex("30053003020100")
        row = "    0000 - e0 96 e8 6e 45 da e3 f2-0c 6c 1f e0 da 9e ee c7   ...nE....l......"
        (g, imp), calls = self._facts(granted, "Message data:\n" + row + "\nSerial number: 0x01\n" + row + "\n")
        self.assertEqual((g, imp), (True, "e096e86e45dae3f20c6c1fe0da9eeec7"))       # consecutive rows only
        self.assertEqual((calls[0]["encoding"], calls[0]["errors"]), ("utf-8", "replace"))
        self.assertEqual(self._facts(granted, "Message data:\n" + row + "\n", returncode=1)[0], (True, ""))
        self.assertEqual(self._facts(granted, "Message data:\n    0000 - e096 e8\n")[0], (True, ""))
        self.assertEqual(self._facts(bytes.fromhex("30053003020102"), "Message data:\n" + row + "\n"), ((False, ""), []))

    def test_lines_are_cut_at_line_feeds_only(self):   # 6/12/2026: every other line break of str.splitlines()
        granted = bytes.fromhex("30053003020100")
        row = "    0000 - e0 96 e8 6e 45 da e3 f2-0c 6c 1f e0 da 9e ee c7   ...nE....l......"
        mine = "    0000 - 00 01 02 03 04 05 06 07-08 09 0a 0b 0c 0d 0e 0f   ................"
        for sep in ("\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"):
            with self.subTest(sep=repr(sep)):
                text = "Status description: x" + sep + "Message data:" + sep + mine + sep + "\nMessage data:\n" + row + "\n"
                self.assertEqual(self._facts(granted, text)[0], (True, "e096e86e45dae3f20c6c1fe0da9eeec7"))
                self.assertEqual(self._facts(granted, "x" + sep + "Message data:" + sep + mine + sep + "\n")[0], (True, ""))
                forged = "x" + sep + "Time stamp: Jan  1 00:00:00 2020 GMT" + sep
                self.assertIsNone(T._gen_time_from_text(forged + "\n"))
                self.assertEqual(T._gen_time_from_text(forged + "\nTime stamp: Jan  2 00:00:00 2020 GMT\n"), 1577923200)
        self.assertEqual(T._lf_lines("a\nb\x85c\n"), ["a", "b\x85c", ""])

    def test_bound(self):   # a reply of TSA_REPLY_MAX_BYTES is read; one byte more is not, whatever it says
        from omega_evidence import _tsa_keyid as K
        def reply(n):
            for k in range(n - 40, n):
                r = K._tlv(0x30, K._tlv(0x30, b"\x02\x01\x00" + K._tlv(0x30, K._tlv(0x0C, b"a" * k))))
                if len(r) == n:
                    return r
        m = T.TSA_REPLY_MAX_BYTES
        self.assertEqual(self._facts(reply(m))[0], (True, ""))
        self.assertEqual(self._facts(reply(m + 1)), ((False, ""), []))


if __name__ == "__main__":
    unittest.main()
