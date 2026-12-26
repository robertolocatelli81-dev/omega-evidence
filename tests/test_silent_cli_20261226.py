#!/usr/bin/env python3
# Copyright 2026 Roberto Locatelli — Apache-2.0
"""0.18.0: `omega-evidence-aat` takes no prefix of an option (`--draft` was --draft-reading, `--allow-l` --allow-legacy-03) and
no empty value where it passed for "not given" (`--anchored-head ""`: exit 0, the head not checked); an instant after the
year 3000 is written on Windows too; a completeness statement is refused on every Python for a timestamp that is not RFC 3339;
a ledger line ends with LF on every system."""
import _pyio
import argparse
import contextlib
import datetime
import io
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from omega_evidence import agent, ledger  # noqa: E402
from omega_evidence import timestamp as T  # noqa: E402
from omega_evidence.interop import aat  # noqa: E402


_ARGS = argparse.ArgumentParser()
_ARGS.add_argument("--x")
DASHES_LOST = _ARGS.parse_args(["--x=--"]).x == []


class AatCommandLine(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        log = agent.AgentEvidenceLog(os.path.join(td.name, "a.jsonl"), runtime_id="rt-1")
        log.record("bot", "sess-a", "tool_call", "x", "rule-1", agent.Decision.ALLOW, agent.Outcome.EXECUTED)
        self.chain = os.path.join(td.name, "c.jsonl")
        with open(self.chain, "w", encoding="utf-8", newline="\n") as f:
            f.write(aat.to_jsonl(next(iter(aat.from_omega(list(log._ledger.entries()), "1.0", close=True, revision="04").values()))))

    def exit_of(self, *argv):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            try:
                return aat.main(list(argv)), err.getvalue()
            except SystemExit as e:
                return e.code, err.getvalue()

    def test_no_prefix_of_an_option(self):
        for full in ("--allow-legacy-03", "--draft-reading", "--require-complete"):   # control: the whole name is taken
            self.assertEqual(self.exit_of("verify", self.chain, full)[0], 0, full)
        for cut in ("--allow-l", "--draft", "--require-c", "--require-sig", "--epochs-c"):
            rc, err = self.exit_of("verify", self.chain, cut)
            self.assertEqual((rc, "unrecognized arguments: " + cut in err), (2, True), (cut, err))
        self.assertEqual(self.exit_of("csv", self.chain, "--hel")[0], 2)

    def test_no_empty_value(self):
        self.assertEqual(self.exit_of("verify", self.chain)[0], 0)      # control
        flags = ("--pubkey", "--epochs", "--tsa-ca", "--anchored-head", "--agent-kid", "--recorder-kid", "--key", "--tombstone-kid")
        for flag in flags:
            # "--flag=--": argparse makes it a [] on Python 3.9 to 3.11, and passed as absent; on 3.13 it is the value "--"
            for argv in ((flag, ""), (flag + "=",)) + (((flag + "=--",),) if DASHES_LOST else ()):
                rc, err = self.exit_of("verify", self.chain, *argv)
                self.assertEqual((rc, f"{flag} needs a value" in err), (2, True), (argv, err))
        self.assertEqual(self.exit_of("verify", self.chain, "--prior-tail-hash", "")[0], 1)       # no hash: a problem of the chain


class EverySystem(unittest.TestCase):
    def test_a_statement_over_a_timestamp_that_is_not_rfc_3339(self):
        """Python 3.11 and later read these in datetime.fromisoformat, 3.9 and 3.10 do not: the statement was made or refused"""
        def chain(second):
            with tempfile.TemporaryDirectory() as d:
                log = agent.AgentEvidenceLog(os.path.join(d, "a.jsonl"), runtime_id="rt-1")
                log.record("bot", "sess-a", "tool_call", "x", "rule-1", agent.Decision.ALLOW, agent.Outcome.EXECUTED)
                recs = next(iter(aat.from_omega(list(log._ledger.entries()), "1.0", close=True, revision="04").values()))
            recs[1]["timestamp"] = second or recs[1]["timestamp"]
            return recs
        aat.completeness_statement(chain(None))                       # control
        for t in ("2026-W49-2T00:00:00Z", "2026-12-01T00:00:00,5Z", "2026-12-01T00:00:00+01", "2026-12-01T00:00Z", "2026-12-01"):
            with self.assertRaisesRegex(ValueError, "not RFC 3339", msg=t):
                aat.completeness_statement(chain(t))

    def test_the_hour_24(self):
        """RFC 3339 section 5.6 has no hour 24; datetime.fromisoformat reads it from Python 3.14 on, and there the chain was valid"""
        rec = {t: self.one_record(t) for t in (None, "2026-12-01T24:00:00Z")}
        self.assertEqual((rec[None]["ok"], rec[None]["problems"]), (True, []))
        bad = rec["2026-12-01T24:00:00Z"]
        self.assertEqual((bad["ok"], [p["why"] for p in bad["problems"]]), (False, ["timestamp is not a valid calendar date/time"]))

    def one_record(self, timestamp):
        with tempfile.TemporaryDirectory() as d:
            log = agent.AgentEvidenceLog(os.path.join(d, "a.jsonl"), runtime_id="rt-1")
            log.record("bot", "sess-a", "tool_call", "x", "rule-1", agent.Decision.ALLOW, agent.Outcome.EXECUTED)
            recs = next(iter(aat.from_omega(list(log._ledger.entries()), "1.0", close=False, revision="04").values()))
        recs = recs[:1]
        recs[0]["timestamp"] = timestamp or recs[0]["timestamp"]
        return aat.verify_chain(recs)

    def test_an_instant_after_the_year_3000(self):
        class Windows(datetime.datetime):
            @classmethod
            def fromtimestamp(cls, t, tz=None):
                if t > 32536799999:
                    raise OSError(22, "Invalid argument")       # gmtime_s stops at the end of the year 3000
                return super().fromtimestamp(t, tz)
        fake = types.SimpleNamespace(datetime=Windows, timedelta=datetime.timedelta, timezone=datetime.timezone)
        with mock.patch.object(T, "datetime", fake):
            for t, want in ((0, "1970-01-01T00:00:00Z"), (1798248896, "2026-12-26T01:34:56Z"), (32536800000, "3001-01-19T08:00:00Z"),
                            (253402300799, "9999-12-31T23:59:59Z")):
                self.assertEqual(T._iso(t), want)

    def test_a_ledger_line_ends_with_lf(self):
        """with the text layer of Windows (_pyio reads os.linesep) and the system's own"""
        for windows in (True, False):
            for durability in ("sync", "batch"):
                with self.subTest(windows=windows, durability=durability), tempfile.TemporaryDirectory() as d:
                    p = os.path.join(d, "l.jsonl")
                    with (mock.patch.object(ledger, "open", _pyio.open, create=True) if windows else contextlib.nullcontext()), \
                            (mock.patch.object(os, "linesep", "\r\n") if windows else contextlib.nullcontext()):
                        with ledger.Ledger(p, durability=durability) as lg:
                            for i in range(3):
                                lg.append({"i": i})
                    with open(p, "rb") as f:
                        raw = f.read()
                    self.assertEqual((raw.count(b"\n"), raw.count(b"\r")), (3, 0))
                    self.assertEqual(ledger.Ledger(p).verify(), (True, []))


if __name__ == "__main__":
    unittest.main()
