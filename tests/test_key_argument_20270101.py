#!/usr/bin/env python3
# Copyright 2026 Roberto Locatelli — Apache-2.0
"""0.20.0: a private key given on the command line by mistake is refused, exit 2, before anything is read or written, and is not
repeated: by every command, subcommand, option and place of the Python programs (taken from their parsers), by the verifiers in Go,
Java and JavaScript, by the programs in tools/. The keys are invented here: hashes of a word.

Positive control: on 0.19.0 these tests fail (the keys come out); README 0.20.0 counts where."""
import argparse
import base64
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [ROOT, HERE]
import test_receipt_exit74 as X  # noqa: E402
from omega_evidence import evidence_record, verifier  # noqa: E402
from omega_evidence._nucleo.arguments import KEY_AS_ARGUMENT, private_keys  # noqa: E402
from omega_evidence.interop import aat  # noqa: E402

HEX = hashlib.sha256(b"an invented key").hexdigest()
B64 = base64.b64encode(hashlib.sha384(b"an invented key").digest()).decode()
KEYS = {"hex": HEX, "0x": "0x" + HEX, "base64": B64[:43] + "=", "groups": " ".join(HEX[i:i + 8] for i in range(0, 64, 8)),
        "pem": "\n".join(["-----BEGIN " + "PRIVATE KEY-----", B64, "-----END " + "PRIVATE KEY-----"]),
        "bytes": json.dumps(list(hashlib.sha512(b"an invented key").digest()))}
MAIN = {"verify": verifier.main, "record": evidence_record.main, "aat": aat.main}
# the other options with a value, and the places: a key there is refused. A new one is written here or in verifier.PUBLIC.
OTHER = set("""--ca-file --epochs --hash --heartbeat-tolerance --key --ledger --pubkey --revision --trust-store --tsa-ca --untrusted""".split())
PLACES = {"chain", "files", "new", "pack", "record"}
SAID = "an argument has the form of a private key"


def parsers(p, command):
    """(the words of the command, its parser): of the subcommands when there are"""
    subs = [a for a in p._actions if isinstance(a, argparse._SubParsersAction)]
    if not subs:
        yield command, p
    for name, q in subs[0].choices.items() if subs else ():
        yield from parsers(q, command + [name])


def grammar():
    for name, main in MAIN.items():
        built = []

        def stop(self, *a):
            built.append(self)
            raise SystemExit(0)
        with mock.patch.object(verifier.CliParser, "parse_args", stop), contextlib.suppress(SystemExit):
            main([])
        for command, p in parsers(built[0], [name]):
            values = {a.option_strings[-1]: a for a in p._actions if a.option_strings and a.nargs != 0}
            flags = [a.option_strings[-1] for a in p._actions if a.option_strings and a.nargs == 0 and a.option_strings[-1] != "--help"]
            yield command, [a.dest for a in p._actions if not a.option_strings], values, flags


class PythonPrograms(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(t.name)
        with open("x.json", "w", encoding="utf-8") as f:
            f.write("{}\n")

    def said(self, args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = MAIN[args[0]](args[1:])
            except SystemExit as e:
                code = e.code
        return code, out.getvalue() + err.getvalue()

    def not_repeated(self, text, name):
        flat, k = "".join(text.replace("\\n", "").split()), "".join((B64 if name == "pem" else KEYS[name]).strip("[]").split())
        self.assertEqual([k[i:i + 20] for i in range(len(k) - 19) if k[i:i + 20] in flat], [])

    def refused(self, args, name):
        with self.subTest(args=[a[:16] for a in args], key=name):
            code, text = self.said(args)
            self.assertEqual(code, 2, text)
            self.assertIn(SAID, text)
            self.not_repeated(text, name)
            self.assertEqual(os.listdir("."), ["x.json"])

    def test_every_argument_is_sorted(self):
        seen = set()
        for command, places, values, _flags in grammar():
            with self.subTest(command=command):
                self.assertLessEqual(set(places), PLACES)
                for o in values:
                    self.assertEqual((o in verifier.PUBLIC) + (o in OTHER), 1, o)
                seen |= set(values)
        self.assertEqual(seen, verifier.PUBLIC | OTHER)      # and none that is gone

    def test_a_public_option_ahead_of_the_subcommand(self):
        """argparse takes its value for the subcommand, and would repeat it"""
        for args in (["record", "--tsa", HEX], ["aat", "--agent-kid", HEX, "x.json"]):
            self.refused(args, "hex")

    def test_a_key_in_every_place(self):
        for command, places, values, flags in grammar():
            for name, k in KEYS.items():
                for at in range(len(places) + 1):
                    for v in (k, "x.json " + k, "name=" + k):
                        self.refused(command + ["x.json"] * at + [v] + ["x.json"] * (len(places) - at - 1), name)
                    if name in ("pem", "groups", "bytes"):
                        self.refused(command + ["x.json"] * at + k.split(), name)       # $(cat key) without its quotes
                for o in values:
                    if o in verifier.PUBLIC and name != "pem":
                        continue
                    for given in ([o, k], [o + "=" + k]) + (([o, "kid=" + k], [o + "=kid=" + k]) if o == "--key" else ()):
                        self.refused(command + given + ["x.json"] * len(places), name)
                for o in flags + ["--legder"]:
                    self.refused(command + ["x.json"] * len(places) + [o, k], name)
                    self.refused(command + ["x.json"] * len(places) + [o + "=" + k], name)
        for name, k in KEYS.items():
            for args in (["record", k], ["record", k, "x.json"], ["aat", k], ["verify", "-ledger", k, "x.json"], ["verify", "-ledger=" + k, "x.json"]):
                self.refused(args, name)

    def test_public_values_are_taken_and_no_error_repeats_them(self):
        kid = B64[:43]      # the form of a JWK thumbprint (RFC 7638)
        for command, places, values, _flags in grammar():
            for o in sorted(set(values) & verifier.PUBLIC) + ["--key"] * ("--key" in values):
                v = kid + "=x.json" if o == "--key" else kid
                for given, more in (([o, v], []), ([o + "=" + v], []), ([o, v], [o, v]), ([o, v], ["--no-such"]), ([o, v], ["--ledger"])):
                    args = command + given + ["x.json"] * len(places) + more
                    with self.subTest(args=args), mock.patch("socket.getaddrinfo", side_effect=OSError("no network here")):
                        text = self.said(args)[1]
                        self.assertNotIn(SAID, text) if not more else self.assertFalse(kid in text, text)

    def test_what_is_not_known_is_named_without_its_value(self):
        for command in (["verify", "x.json"], ["record", "verify", "x.json", "x.json", "--ca-file", "x.json"], ["aat", "verify", "x.json"]):
            for more, word in ((["--legder", "pass-word1"], "--legder\n"), (["--legder=pass-word1"], "--legder\n"), (["pass-word1"], "1, not repeated here\n")):
                with self.subTest(command, more=more):
                    code, text = self.said(command + more)
                    self.assertEqual(code, 2)
                    self.assertNotIn("pass-word1", text)
                    if command[0] != "record":      # a record takes any number of data files: one more is one of them
                        self.assertTrue(text.endswith("unrecognized arguments: " + word), text)


class TheFourVerifiers(unittest.TestCase):
    """The same arguments are refused by the verifiers in Python, Go, Java and JavaScript, before anything is read."""
    @classmethod
    def setUpClass(cls):
        t = tempfile.TemporaryDirectory()
        cls.addClassCleanup(t.cleanup)
        cls.d = os.path.realpath(t.name)
        X._find_runtimes(cls.d)
        os.makedirs(os.path.join(cls.d, "cwd", "Folder"))

        missing = [n for n, v in X.RUNTIMES.items() if isinstance(v, str)]
        if missing and os.environ.get("OE_REQUIRE_ALL_VERIFIERS"):
            raise AssertionError(f"a verifier is missing here: {missing}")

    def test_the_same_answer(self):
        k, q = KEYS, "no-such.json"
        cases = [[k[n]] for n in k] + [[q, "--ledger", k[n]] for n in k] + [["-trust-store=" + k["hex"], q], ["--no-such", k["base64"], q], [q, k["hex"]]]
        cases += [["--expect-pq-key", k["pem"], q], k["pem"].split(), ["Folder/a.json " + k["hex"]], ["a=b=" + k["hex"]], [B64[:32] + " " + B64[32:]],
                  ["x\u2003" + k["hex"] + "\u00e9"], ["4f:" * 40 + "4f"], ["S" + "A2" * 27 + "A"]]
        cases += [["--expect-pq-key", k["base64"], q], ["-expect-pq-key=" + k["hex"], q], ["Folder/" + HEX], ["/no/such/Folder/Of/The/Auditor/2026/December/p.json"],
                  ["report_of_the_main_account_for_the_fourth_quarter_of_2026.json"], ["1700000000"] * 6, ["1 " * 31], ["S" + "Q1" * 27 + "A"], ["\u00e9" * 50], [q]]
        cases += [["S" + "QM" * 27 + "Z"], [HEX + "."], ["\u00a0".join(HEX[i:i + 8] for i in range(0, 64, 8))],      # A2A2 above is hexadecimal too: not this one
                  ["--ledger=Folder/ReportOfTheMainAccountForTheFourthQuarterOf2026Final", q], ["no/" + HEX], [B64[:20] + " " + B64[20:50]]]
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(os.path.join(self.d, "cwd"))      # a name in a folder that is there is a path
        want = [bool(private_keys(a, verifier.PUBLIC | {"-expect-pq-key"})) for a in cases]
        self.assertEqual((want.count(True), want.count(False)), (26, 13), list(zip(want, cases)))
        env = dict(os.environ, PYTHONPATH=ROOT)
        for name in ("python", "go", "java", "node"):
            base = X.RUNTIMES[name]
            if isinstance(base, str):
                with self.subTest(name):
                    self.skipTest(base)
                continue
            for args, key in zip(cases, want):
                if os.name == "nt" and not "".join(args).isascii():
                    continue      # the command line of a process is in the code page there
                with self.subTest(name, args=args):
                    p = subprocess.run(base + args, env=env, capture_output=True, timeout=120)
                    err = p.stderr.decode("utf-8", "replace")
                    self.assertEqual((p.returncode == 2 and KEY_AS_ARGUMENT in err, p.stdout == b"" or not key), (key, True), (p.returncode, err[-300:]))

    def test_a_key_after_a_windows_pipe(self):
        """read as on Windows, on every system (Go: verifiers/go/keyarg_test.go; Python: the tests of the common core)"""
        pipe, k = "\\\\.\\pipe\\", "f" * 64
        with open(os.path.join(self.d, "win.cjs"), "w", encoding="utf-8") as f:
            f.write('Object.defineProperty(process, "platform", { value: "win32" });')
        for name, more in (("java", ["-Dos.name=Windows 11"]), ("node", ["-r", os.path.join(self.d, "win.cjs")])):
            base = X.RUNTIMES[name]
            for a, key in ((pipe + "no-such", False), ("//./PIPE/no-such", False), (pipe + "no-such\\a.b-" + k, False), ("-ledger=" + pipe + "no-such-" + k, False),
                           (pipe + "x " + k, True), (pipe + " " + k, True), (pipe + "x," + k, True), ("-ledger=" + pipe + "x " + k, True)):
                with self.subTest(name, a=a[:24]):
                    if isinstance(base, str):
                        self.skipTest(base)
                    p = subprocess.run(base[:1] + more + base[1:] + [a], cwd=self.d, capture_output=True, timeout=120)
                    self.assertEqual(KEY_AS_ARGUMENT in p.stderr.decode("utf-8", "replace"), key, p.stderr[-300:])

    def test_an_argument_too_long_for_a_stack(self):
        n = 4000 if os.name == "nt" else 20000      # 32767 characters in all there
        for a in ("ab cd " * n, "12, " * n, "-----BEGIN" + "\\" * 6 * n):     # the last: a row read again from each of its "\\" took 28 s in Java
            for name in ("go", "java", "node"):
                with self.subTest(name, a=a[:6]):
                    if isinstance(X.RUNTIMES[name], str):
                        self.skipTest(X.RUNTIMES[name])
                    p = subprocess.run(X.RUNTIMES[name] + [a], cwd=self.d, capture_output=True, timeout=10 if a[0] == "-" else 120)
                    self.assertEqual(p.returncode, 2, p.stderr[-300:])


class Tools(unittest.TestCase):
    def test_every_program_of_the_repository(self):
        for path in ("tools/aat_conformance.py", "tools/real_github_check.py", "tools/build_nist_acvp_mldsa65.py", "verifiers/closed_schema_mutants.py",
                     "tests/bench_toolkit.py", "tests/fuzz_toolkit.py"):
            for name in ("hex", "pem"):
                with self.subTest(path, key=name):
                    p = subprocess.run([sys.executable, "-B", os.path.join(ROOT, path), "x.json", KEYS[name]], cwd=ROOT, capture_output=True, text=True, timeout=120)
                    self.assertEqual((p.returncode, KEY_AS_ARGUMENT in p.stderr, B64[:20] in p.stderr + p.stdout, HEX[:20] in p.stderr + p.stdout),
                                     (2, True, False, False), p.stderr[-300:])


if __name__ == "__main__":
    unittest.main()
