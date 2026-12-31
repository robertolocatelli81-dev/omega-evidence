#!/usr/bin/env python3
# Copyright 2026 Roberto Locatelli — Apache-2.0
"""0.19.0: `omega-evidence-record`, evidence records of RFC 4998 in DER on files, with a TSA made by openssl behind a local
HTTP server. The rule itself is tested where it is written, in omega-nucleo-comune."""
import contextlib
import errno
import hashlib
import http.server
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, ".."), HERE]
import test_stamp_granted as S  # noqa: E402
from omega_evidence import evidence_record as R  # noqa: E402
from omega_evidence import timestamp as T  # noqa: E402

CNF = S.CNF.replace("digests = sha256\n", "digests = sha256, sha384, sha512, sha3-256, sha3-384, sha3-512\n")


def _openssl3():
    out = subprocess.run([S.EXE, "version"], capture_output=True, text=True).stdout.split() if S.EXE else []
    return len(out) > 1 and out[0] == "OpenSSL" and int(out[1].split(".")[0]) >= 3


@unittest.skipUnless(_openssl3() or os.environ.get("NUCLEO_REQUIRE_OPENSSL3"), "the checks of a token need OpenSSL 3")
class OnFiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca = d = tempfile.mkdtemp(prefix="er_ca_")
        cls.addClassCleanup(shutil.rmtree, d, ignore_errors=True)
        with open(os.path.join(d, "tsa.cnf"), "w") as f:
            f.write(CNF.format(d=d.replace(os.sep, "/")))
        with open(os.path.join(d, "serial"), "w") as f:
            f.write("01\n")
        p = lambda n: os.path.join(d, n)  # noqa: E731
        ec = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes")
        for name in ("ca", "other"):
            S._run(S.EXE, "req", "-x509", *ec, "-keyout", p(name + ".key"), "-out", p(name + ".crt"), "-subj",
                   "/CN=test-" + name, "-days", "2")
        S._run(S.EXE, "req", *ec, "-keyout", p("tsa.key"), "-out", p("tsa.csr"), "-subj", "/CN=test-tsa")
        S._run(S.EXE, "x509", "-req", "-in", p("tsa.csr"), "-CA", p("ca.crt"), "-CAkey", p("ca.key"), "-CAcreateserial",
               "-out", p("tsa.crt"), "-days", "2", "-extfile", p("tsa.cnf"), "-extensions", "v3_tsa")
        cls.change = staticmethod(lambda reply: reply)

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                cls.asked += 1
                with open(p("q.tsq"), "wb") as f:
                    f.write(self.rfile.read(int(self.headers["Content-Length"])))
                S._run(S.EXE, "ts", "-reply", "-queryfile", p("q.tsq"), "-config", p("tsa.cnf"), "-section", "t1", "-out",
                       p("r.tsr"))
                body = cls.change(S._read(p("r.tsr")))
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        cls.asked = 0
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        cls.addClassCleanup(srv.server_close)
        cls.addClassCleanup(srv.shutdown)
        cls.url = "http://127.0.0.1:%d/" % srv.server_address[1]

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="er_")
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        for name in "abc":
            self.write(name, name.encode())
        self.trust = ("--ca-file", os.path.join(self.ca, "ca.crt"))

    def p(self, name):
        return os.path.join(self.d, name)

    def write(self, name, data):
        with open(self.p(name), "wb") as f:
            f.write(data)

    def run_cli(self, *args):
        """(exit, receipt or None); an argument of one letter, or ending in .ers, is a file of this test"""
        out, err = io.StringIO(), io.StringIO()
        args = [self.p(a) if len(a) == 1 or a.endswith(".ers") else a for a in args]
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = R.main(args)
            except SystemExit as e:
                code = e.code
        return code, json.loads(out.getvalue()) if out.getvalue() else None

    def make(self, *args):
        code, receipt = self.run_cli(*args, "--tsa", self.url)
        self.assertEqual((code, receipt["written"]), (0, True), receipt)
        return receipt

    def test_an_openssl_that_cannot_check(self):
        """0.20.0: the receipt says what to install, only when a check was not made and only when that is why"""
        self.make("create", "r.ers", "a")
        for missing in (None, "the openssl on PATH is LibreSSL 3.3.6: install"):
            with mock.patch.object(T, "openssl_missing", return_value=missing):
                self.assertNotIn("to_install", self.run_cli("verify", "r.ers", "a", *self.trust)[1])
                with mock.patch.object(R.rfc3161._o, "run_openssl", side_effect=R.rfc3161._o.NotRun("unknown_option", "x")):
                    code, receipt = self.run_cli("verify", "r.ers", "a", *self.trust)
            self.assertEqual((code, receipt["outcome"]), (77, "not_established"))
            self.assertEqual([(x["outcome"], x["reason"]) for x in receipt["time_stamps"]], [("not_established", "not_run")])
            self.assertEqual(receipt.get("to_install"), missing)

    def test_what_to_install_is_asked_of_the_openssl_in_use(self):
        """the openssl looked at is the one the check runs; one time stamp not checked is enough; a time stamp not established
        for another reason is not one"""
        self.make("create", "1.ers", "a")
        self.make("renew", "1.ers", "2.ers")
        real, calls = R.rfc3161._o.run_openssl, []

        def first_time_only(*a, **k):
            calls.append(a)
            if len(calls) == 1:
                raise R.rfc3161._o.NotRun("unknown_option", "x")
            return real(*a, **k)
        with mock.patch.object(T, "openssl_missing", return_value="install") as asked:
            with mock.patch.object(R.rfc3161._o, "run_openssl", side_effect=first_time_only):
                code, receipt = self.run_cli("verify", "2.ers", "a", *self.trust)
            self.assertEqual(sorted((x["outcome"], x["reason"] or "") for x in receipt["time_stamps"]),
                             [("not_established", "not_run"), ("verified", "")], receipt)
            self.assertEqual((code, receipt.get("to_install")), (77, "install"))
            asked.assert_called_once_with(T._openssl_exe())
            self.assertIsNotNone(T._openssl_exe())
            code, receipt = self.run_cli("verify", "2.ers", "a", "--ca-file", os.path.join(self.ca, "other.crt"))
            self.assertEqual((code, receipt["outcome"]), (77, "not_established"), receipt)
            self.assertNotIn(("not_established", "not_run"), [(x["outcome"], x["reason"]) for x in receipt["time_stamps"]])
            self.assertNotIn("to_install", receipt)

    def verify(self, code, *args, **want):
        got, receipt = self.run_cli("verify", *args)
        self.assertEqual(got, code, receipt)
        self.assertEqual((receipt["outcome"], receipt["verdict"]), {
            0: ("verified", "PASS"), 1: ("violated", "FAIL"), 77: ("not_established", "NOT_ASSESSED")}[code])
        for key, reasons in want.items():
            self.assertEqual([r["reason"] for r in receipt[key]], reasons, receipt)   # classe-ok: C115 the outcome is above
        return receipt

    def test_create_and_verify(self):
        made = self.make("create", "x.ers", "a")
        self.assertEqual(made["sha256"], hashlib.sha256(S._read(self.p("x.ers"))).hexdigest())
        good = self.verify(0, "x.ers", "a", *self.trust, violations=[], missing=[])
        self.assertEqual((good["existed"], good["files"], good["other_hashes"]), (made["claims"], 1, 0))
        self.assertRegex(good["existed"]["gen_time"], r"^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(good["existed"]["not_after"] > good["existed"]["gen_time"], True)   # accuracy, one second
        self.verify(77, "x.ers", "a", violations=[], missing=["token"])                       # nobody is trusted
        self.verify(77, "x.ers", "a", "--ca-file", os.path.join(self.ca, "other.crt"), missing=["token"])
        self.verify(77, "x.ers", "a", "--untrusted", os.path.join(self.ca, "ca.crt"), missing=["token"])   # never trust
        self.verify(1, "x.ers", "b", *self.trust, violations=["object"])
        self.verify(1, "x.ers", "b", violations=["object"])      # a violation is said without trust too
        self.verify(1, "x.ers", "a", "b", *self.trust, violations=["object"])
        der = S._read(self.p("x.ers"))
        self.write("bad.ers", der[:-1] + bytes([der[-1] ^ 1]))
        self.verify(1, "bad.ers", "a", *self.trust, violations=["token"])
        self.write("cut.ers", der[:-1])
        self.verify(77, "cut.ers", "a", *self.trust, missing=["not_der"])

    def test_a_group_and_every_hash(self):
        self.make("create", "g.ers", "a", "b", "c")
        self.verify(0, "g.ers", "c", "a", "b", *self.trust)
        self.verify(0, "g.ers", "a", *self.trust)                # one of the group: the record holds others
        self.write("c", b"d")
        self.verify(1, "g.ers", "a", "b", "c", *self.trust, violations=["object"])
        for name in R.core.NEW_HASHES:
            self.make("create", name + ".ers", "a", "--hash", name)
            got = self.verify(0, name + ".ers", "a", *self.trust)
            self.assertEqual([s["hash"] for s in got["time_stamps"]], [name])

    def test_the_two_renewals(self):
        self.make("create", "1.ers", "a", "b")
        self.make("renew", "1.ers", "2.ers")
        self.make("renew", "2.ers", "3.ers", "a", "b", "--hash", "sha512")
        self.make("renew", "3.ers", "4.ers")
        last = self.verify(0, "4.ers", "a", "b", *self.trust)
        self.assertEqual([(s["chain"], s["stamp"], s["hash"], s["outcome"]) for s in last["time_stamps"]],
                         [(0, 0, "sha256", "verified"), (0, 1, "sha256", "verified"),
                          (1, 0, "sha512", "verified"), (1, 1, "sha512", "verified")])
        first = self.verify(0, "1.ers", "a", "b", *self.trust)
        self.assertEqual(last["existed"], first["existed"])      # a renewal does not change since when
        self.assertEqual(last["time_stamps"][0]["checked_at"][:19] + "Z", last["time_stamps"][1]["claims"]["gen_time"])

    def test_nothing_is_made_of_a_violated_record(self):
        self.make("create", "1.ers", "a")
        self.write("cut.ers", S._read(self.p("1.ers"))[:-1])
        self.write("shape.ers", b"\x30\x00")
        asked = type(self).asked
        for code, why, args in (
                (1, "object", ("1.ers", "2.ers", "b", "--hash", "sha512")),
                (1, "shape", ("shape.ers", "2.ers")), (77, "not_der", ("cut.ers", "2.ers")),
                (77, "FileNotFoundError", ("no.ers", "2.ers")),
                (77, "FileNotFoundError", ("1.ers", "2.ers", "z", "--hash", "sha512"))):
            got, receipt = self.run_cli("renew", *args, "--tsa", self.url)
            self.assertEqual(got, code, receipt)
            self.assertIn(why, receipt["reason"])
            self.assertFalse(os.path.lexists(self.p("2.ers")))
        self.assertEqual(type(self).asked, asked)                # and no TSA was asked

    def test_what_a_tsa_may_answer(self):
        def rejected(reply):
            i = reply.find(b"\x02\x01\x00")
            return reply[:i] + b"\x02\x01\x02" + reply[i + 3:]
        for code, change in ((77, rejected), (77, lambda r: b"<html>503</html>"), (77, lambda r: r[:-1]),
                             (1, lambda r: r[:-1] + bytes([r[-1] ^ 1]))):          # a false signature is said, not kept
            with mock.patch.object(type(self), "change", staticmethod(change)):
                got, receipt = self.run_cli("create", "x.ers", "a", "--tsa", self.url)
            self.assertEqual((got, receipt["written"]), (code, False), receipt)
            self.assertFalse(os.path.lexists(self.p("x.ers")))
        with mock.patch.object(R.core, "append_stamp", side_effect=ValueError("no")):   # a token the record does not take
            self.assertEqual(self.run_cli("create", "x.ers", "a", "--tsa", self.url), (77, {
                "type": "rfc4998-evidence-record", "written": False, "reason": "no"}))
        got, receipt = self.run_cli("create", "x.ers", "a", "--tsa", "http://user:pw@127.0.0.1/")
        self.assertEqual(got, 77)
        self.assertNotIn("pw", json.dumps(receipt))

    def test_a_file_that_is_there_is_never_written(self):
        self.make("create", "x.ers", "a")
        before = S._read(self.p("x.ers"))
        self.assertEqual(self.run_cli("create", "x.ers", "b", "--tsa", self.url), (2, None))
        self.assertEqual(self.run_cli("renew", "x.ers", "x.ers", "--tsa", self.url), (2, None))
        with mock.patch.object(R.os.path, "lexists", return_value=False):          # made between the look and the writing
            self.assertEqual(self.run_cli("create", "x.ers", "b", "--tsa", self.url)[0], 77)
        self.assertEqual(S._read(self.p("x.ers")), before)
        with self.assertRaises(OSError), mock.patch.object(R, "open", create=True, side_effect=lambda *a: _Full(open(*a))):
            R._write_new(self.p("y.ers"), b"123")
        self.assertFalse(os.path.lexists(self.p("y.ers")))       # whole, or not at all

    def test_no_tsa_is_asked_for_a_file_that_cannot_be_written(self):
        self.make("create", "1.ers", "a")
        asked = type(self).asked
        for args in (("create", "no/x.ers", "a"), ("renew", "1.ers", "no/x.ers"),
                     ("renew", "1.ers", "no/x.ers", "a", "--hash", "sha512")):
            self.assertEqual(self.run_cli(*args, "--tsa", self.url), (77, {
                "type": "rfc4998-evidence-record", "written": False,
                "reason": "FileNotFoundError: " + os.strerror(errno.ENOENT)}), args)
        self.assertEqual(type(self).asked, asked)
        # what is proven wrong is still said first
        got, receipt = self.run_cli("renew", "1.ers", "no/x.ers", "b", "--hash", "sha512", "--tsa", self.url)
        self.assertEqual((got, receipt["written"]), (1, False), receipt)
        # and the look leaves nothing behind when the TSA then refuses
        with mock.patch.object(type(self), "change", staticmethod(lambda reply: b"no")):
            self.assertEqual(self.run_cli("create", "x.ers", "a", "--tsa", self.url)[0], 77)
        self.assertEqual(type(self).asked, asked + 1)
        self.assertEqual(sorted(os.listdir(self.d)), ["1.ers", "a", "b", "c"])

    def test_usage(self):
        self.make("create", "x.ers", "a")
        for args in ((), ("verify",), ("verify", "x.ers"), ("verify", "x.ers", ""), ("verify", "x.ers", "--", "a"),
                     ("verify", "x.ers", "a", "--ca-file="), ("verify", "x.ers", "a", "--ca-file", ""),
                     ("verify", "x.ers", "a", "--ca", "f"), ("--hel",), ("create", "y.ers", "a", "--ts", self.url),
                     ("renew", "x.ers", "y.ers", "--ts", self.url), ("verify", "x.ers", "a", *self.trust, *self.trust),
                     ("create", "y.ers", "a"), ("create", "y.ers", "--tsa", self.url),
                     ("create", "y.ers", "a", "--tsa", self.url, "--hash", "sha1"),
                     ("create", "y.ers", "a", "--tsa", self.url, "--hash", "sha256", "--hash", "sha512"),
                     ("renew", "x.ers", "y.ers", "a", "--tsa", self.url),
                     ("renew", "x.ers", "y.ers", "--hash", "sha512", "--tsa", self.url), ("other", "x.ers", "a")):
            self.assertEqual(self.run_cli(*args), (2, None), args)
        self.assertFalse(os.path.lexists(self.p("y.ers")))

    def test_what_cannot_be_read_is_no_finding(self):
        self.make("create", "x.ers", "a")
        for args in (("x.ers", "z"), ("no.ers", "a"), ("x.ers", "a", "--ca-file", self.p("z")),
                     ("x.ers", "a", "--untrusted", self.p("z")), ("x.ers", self.d)):
            got, receipt = self.run_cli("verify", *args)
            self.assertEqual((got, receipt["verdict"]), (77, "NOT_ASSESSED"), args)
            self.assertNotIn(self.d, receipt["reason"])
        no = {"type": "rfc4998-evidence-record", "verdict": "NOT_ASSESSED", "outcome": "not_established"}
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.p("f"))
            self.assertEqual(self.run_cli("verify", "x.ers", "f")[0], 77)
            for args in (("f", "a"), ("x.ers", "a", "--ca-file", self.p("f")), ("x.ers", "a", "--untrusted", self.p("f"))):
                self.assertEqual(self.run_cli("verify", *args), (77, dict(no, reason="ReadRefused: not a regular file")), args)
        with open(self.p("z"), "wb") as f:   # one byte over the bound of a file of certificates
            f.write(b"\n" * ((16 << 20) + 1))
        for option in ("--ca-file", "--untrusted"):
            self.assertEqual(self.run_cli("verify", "x.ers", "a", option, self.p("z")),
                             (77, dict(no, reason="ReadRefused: over 16777216 bytes")), option)
        with mock.patch.object(R, "write_receipt", return_value=False):
            self.assertEqual(self.run_cli("verify", "x.ers", "a", *self.trust), (74, None))
        with mock.patch.object(R.rfc3161._o, "run_openssl", side_effect=R.rfc3161._o.NotRun("missing", "x")):
            self.verify(77, "x.ers", "a", *self.trust, missing=["token"])

    def test_the_receipt_of_each_time_stamp(self):
        self.make("create", "x.ers", "a")
        der = S._read(self.p("x.ers"))
        stamp, = self.verify(0, "x.ers", "a", *self.trust)["time_stamps"]
        self.assertEqual((stamp["outcome"], stamp["reason"]), ("verified", None))   # classe-ok: C115 the outcome is asserted with it
        gen = int(R.core.read_record(der).chains[0][0].time.gen_time // 10 ** 6)
        late = R.verify(der, [self.p("a")], self.trust[1], now=gen + 3 * 86400)       # the certificates are of 2 days
        self.assertEqual([(s["outcome"], s["reason"], s["checked_at"]) for s in late["time_stamps"]],   # classe-ok: C115 the outcome is among the keys
                         [("not_established", "path", R._iso((gen + 3 * 86400) * 10 ** 6))])
        self.assertEqual((late["outcome"], late["missing"]),
                         ("not_established", [{"reason": "token", "where": "chain[0].stamp[0]", "detail": "path"}]))
        self.assertEqual(R._iso(1), "1970-01-01T00:00:00.000001Z")
        self.write("x.ers", der.replace(b"\x18\x0f", b"\x17\x0f", 1))                  # its genTime is not one: not read
        stamp, = self.verify(77, "x.ers", "a", *self.trust, missing=["time_stamp_not_read"])["time_stamps"]
        for key in ("claims", "checked_at", "outcome", "reason"):
            self.assertIsNone(stamp[key], key)
        self.assertEqual(R._time(None), None)
        self.assertEqual(R._time(R.core._o.TokenTime(0, None, None, None)), {"gen_time": "1970-01-01T00:00:00Z",
                                                                              "not_after": None})

    def test_as_a_program(self):
        self.make("create", "x.ers", "a")
        for args, code in (([self.p("a"), *self.trust], 0), ([self.p("a")], 77), ([self.p("b")], 1), ([], 2)):
            r = subprocess.run([sys.executable, "-m", "omega_evidence.evidence_record", "verify", self.p("x.ers"), *args],
                               cwd=os.path.join(HERE, ".."), capture_output=True)
            self.assertEqual(r.returncode, code, r.stderr)
            self.assertEqual(json.loads(r.stdout)["files"] if code != 2 else r.stdout, 1 if code != 2 else b"")

    def test_a_file_is_read_in_pieces(self):
        data = b"0123456789abcdef" * (3 << 16) + b"end"          # 3 MiB and 3 octets
        self.write("a", data)
        digest = R.digest_of_file(self.p("a"))
        self.assertEqual(digest("sha256"), hashlib.sha256(data).digest())
        self.write("a", b"changed")
        self.assertEqual(digest("sha256"), hashlib.sha256(data).digest())          # once for each hash
        self.assertEqual(digest("sha3_512"), hashlib.sha3_512(b"changed").digest())

    def test_stamp_of_another_hash(self):
        d = hashlib.sha512(b"x").hexdigest()
        self.assertTrue(T.stamp(d, self.url, hash_name="sha512")["anchored"])
        self.assertFalse(T.stamp(d, self.url)["anchored"])       # sha256 stays the default


class _Full:
    """a file on a device that is full"""
    def __init__(self, f):
        self.f = f

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.f.close()

    def write(self, data):
        self.f.write(data[:1])
        raise OSError(28, "No space left on device")


if __name__ == "__main__":
    unittest.main()
