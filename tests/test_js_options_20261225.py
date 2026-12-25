#!/usr/bin/env python3
# Copyright 2026 Roberto Locatelli — Apache-2.0
"""0.18.0: `verifyPack` of the JavaScript verifier refuses an option it does not have, with a TypeError that names it and is not a
receipt. Up to 0.17.0 a name written wrongly was passed over, and the verdict was that of a call without the requirement."""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from omega_evidence.pack import anchor_pack, build_pack, write_pack  # noqa: E402

JS = os.path.join(ROOT, "verifiers", "js", "oeverify.mjs")
OPTIONS = ["ledger", "trustStore", "expectPQ", "requirePQ", "requireSigned"]
REQUIRE = "requireSigned"
# each expression gives the options of one call; the answer is the verdict, or the error thrown
RUN = """
const { verifyPack } = await import(process.argv[2]);
const answer = (f) => { try { const r = f(); return "valid" in r ? r.valid : "no verdict"; } catch (e) { return e.name + ": " + e.message; } };
console.log(JSON.stringify(process.argv.slice(4).map((x) => answer(() => verifyPack(process.argv[3], eval("(" + x + ")"))))));
"""


@unittest.skipUnless(shutil.which("node"), "no node on PATH")
class Options(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.pack = os.path.join(td.name, "p.json")
        write_pack(self.pack, build_pack("t", {}, "NOT a certification of anything"))   # anchored, not signed
        anchor_pack(self.pack, os.path.join(td.name, "p.ledger.jsonl"))

    def ask(self, *options):
        r = subprocess.run(["node", "--input-type=module", "-e", RUN, "test", pathlib.Path(JS).as_uri(), self.pack] + list(options),
                           capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_the_options_it_has(self):
        self.assertEqual(self.ask("undefined", "{}", "Object.create(null)", *("{%s: undefined}" % o for o in OPTIONS)), [True] * (3 + len(OPTIONS)))
        self.assertEqual(self.ask("{%s: true}" % REQUIRE, "Object.create({%s: true})" % REQUIRE), [False, False])   # the requirement is not met here

    def test_an_unknown_option(self):
        near = [f(o) for o in OPTIONS for f in (str.upper, str.lower, lambda o: o[:-1], lambda o: o + "s", lambda o: o[0] + o[2] + o[1] + o[3:])]
        names = sorted(set(near) - set(OPTIONS)) + ["pin", "constructor", "__proto__x"]
        for name, got in zip(names, self.ask(*("{%s: true}" % n for n in names))):
            self.assertTrue(str(got).startswith("TypeError: unknown option %s (" % name), (name, got))
        hidden = ["Object.create({pin: 1})", "{[Symbol('pin')]: 1}", "Object.defineProperty({}, 'pin', {value: 1})", "{%s: true, pin: 1}" % REQUIRE]
        for x, got in zip(hidden, self.ask(*hidden)):
            self.assertRegex(str(got), r"^TypeError: unknown option (pin|Symbol\(pin\)) \(", x)

    def test_options_that_are_not_an_object(self):
        wrong = ["null", "true", "1", "'x'", "['%s']" % REQUIRE, "new Map([['%s', true]])" % REQUIRE, "() => 1"]
        for x, got in zip(wrong, self.ask(*wrong)):
            self.assertTrue(str(got).startswith("TypeError: the options must be an object"), (x, got))

    def test_an_unknown_flag_of_the_command_lines(self):
        """refused already: usage, never a verdict"""
        commands = [["node", JS], [sys.executable, "-m", "omega_evidence"]] + [os.environ[n].split() for n in ("OEVERIFY_GO", "OEVERIFY_JAVA") if os.environ.get(n)]
        for c in commands:
            r = subprocess.run(c + [self.pack, "--require-sigend"], capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=ROOT)
            self.assertEqual((r.returncode, r.stdout), (2, ""), (c, r.stderr))


if __name__ == "__main__":
    unittest.main(verbosity=2)
