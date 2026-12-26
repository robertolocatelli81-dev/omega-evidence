#!/usr/bin/env python3
# Copyright 2026 Roberto Locatelli — Apache-2.0
"""0.18.0: an option with a value given twice is a usage error, exit 2. Up to 0.17.0 the last one was taken and nothing said of the
first. The four verifiers of a pack: cli-repeated-* of verifiers/differential_oracle.py."""
import argparse
import contextlib
import io
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from omega_evidence import verifier  # noqa: E402
from omega_evidence.interop import aat  # noqa: E402


def options(parser):
    """(parser, option) of every option with a value that is not made to be repeated, of the subcommands too"""
    for act in parser._actions:
        if isinstance(act, argparse._SubParsersAction):
            for p in act.choices.values():
                yield from options(p)
        elif act.option_strings and act.nargs != 0 and not isinstance(act, argparse._AppendAction):
            yield parser, act


class OptionOnce(unittest.TestCase):
    def built(self, main):
        """the parser main() makes, taken when it is asked to read"""
        seen = []

        def stop(p, args=None, namespace=None):
            seen.append(p)
            raise SystemExit(0)
        with mock.patch.object(argparse.ArgumentParser, "parse_args", stop), contextlib.suppress(SystemExit):
            main(["x"])
        return seen[0]

    def said(self, parser, args):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            try:
                parser.parse_known_args(args)
                code = 0
            except SystemExit as e:
                code = e.code
        return code, "given more than once" in err.getvalue()

    def test_every_option(self):
        counted = 0
        for main in (verifier.main, aat.main,):
            for parser, act in options(self.built(main)):
                value, o = str(list(act.choices)[0] if act.choices else 1), act.option_strings[-1]
                with self.subTest(parser.prog, option=o):
                    for two in ([o, value, o, value], [o, value, o + "=" + value]):
                        self.assertEqual(self.said(parser, two), (2, True))
                    self.assertFalse(self.said(parser, [o, value])[1])      # control: once, and once again by the same parser
                counted += 1
        self.assertEqual(counted, 12)


if __name__ == "__main__":
    unittest.main()
