#!/usr/bin/env python3
# Copyright 2026 Roberto Locatelli — Apache-2.0
"""0.20.0: the JSON readers of the package read the same texts with and without the C module of json. Without it, up to
Python 3.11, a digit of another script was a digit and the four characters after a backslash-u went to
int(x, 16): `{"a": 1６}` was 16 and "\\u+041" was "A" (the rule of omega-nucleo-comune, here for `ledger.loads_strict`,
`ledger.loads_bounded` and the float of an AAT record). Each case runs here and in a process where `_json` is taken away."""
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
from omega_evidence import ledger  # noqa: E402
from omega_evidence.interop import aat  # noqa: E402

REFUSED = ['{"a": 1\uff16}', '{"a": \u0661}', '{"a": "\\u+041"}', '{"a": "\\u 041"}', '{"a": "\\u0_41"}', '{"a": "\\u-041"}',
           '{"a": "\\u\uff10\uff10\uff14\uff11"}', '{"a": "\\\\\\u+041"}']
TAKEN = [('{"a": "\\u0041"}', {"a": "A"}), ('{"a": "\\\\u+041"}', {"a": "\\u+041"}), ('{"\u00e9": "\u096c \uff16"}', {"\u00e9": "\u096c \uff16"}),
         ('{"a": 16}', {"a": 16}), ('{"a": "\\ud83d\\ude00"}', {"a": "\U0001f600"})]


def answers():
    out = []
    for text in REFUSED + [t for t, _ in TAKEN]:
        row = []
        for read in (ledger.loads_strict, ledger.loads_bounded, lambda t: ledger.loads_bounded(t, parse_float=aat._finite_float)):
            try:
                row.append(read(text))
            except ValueError:
                row.append("refused")
        out.append(row)
    for text in ('[1.\uff15]', '[1e\uff15]', '[1.5]'):   # a float: as it is, and with the hook of an AAT record
        for hook in ({}, {"parse_float": aat._finite_float}):
            try:
                out.append([ledger.loads_bounded(text, **hook)])
            except ValueError:
                out.append(["refused"])
    return out


WANT = [["refused"] * 3] * len(REFUSED) + [[v] * 3 for _, v in TAKEN] + [["refused"]] * 4 + [[[1.5]]] * 2


class Digits(unittest.TestCase):
    def test_with_the_c_module(self):
        self.assertEqual(answers(), WANT)

    def test_without_the_c_module(self):
        code = ("import sys\nsys.modules['_json'] = None\nimport json as j\nsys.path[:0] = [%r, %r]\nimport test_json_digits_20261231 as t\n"
                "import json.decoder as d\nassert d.c_scanstring is None\nprint(j.dumps(t.answers()))" % (ROOT, os.path.dirname(__file__) or "."))
        r = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), WANT)


if __name__ == "__main__":
    unittest.main()
