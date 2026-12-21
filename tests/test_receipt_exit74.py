# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""2026-10-12 — a receipt that was not written whole is exit 74 (sysexits EX_IOERR), never the verdict's code.

Measured on 0.11.2 (864bef4) on 12 October 2026: with stdout on /dev/full or on a pipe whose reader had gone, Node and
Java exited 0 on a valid pack and 1 on a tampered one with an empty stderr; Go did the same on /dev/full and died of
SIGPIPE (141) on the pipe; Python exited 120 with an "Exception ignored" message from the interpreter's last flush (1 with
a traceback for a receipt over 64 KiB), and with stdout closed (`>&-`) exited 0 / 1 in silence. Where the exit code was the
verdict's, the receipt was lost and the code still said "verified" (or "not valid").

Every CLI that prints an outcome is run here as a real process (no mocked write), on a valid and an invalid input, in
these modes:
  file       stdout to a regular file: the verdict's code and the whole receipt (the control)
  devfull    stdout on /dev/full (ENOSPC); devfull-both: stderr on /dev/full too (exit 74 all the same)
  gone       stdout on a pipe whose read end was closed before the process started (EPIPE, deterministic)
  head       `cmd | head -c 0` through bash, the producer started 0.2 s after head, exit code of the producer (PIPESTATUS)
  closed     stdout closed (`>&-`): Python and Java see it; Node and Go get fd 1 reopened on /dev/null by their runtime,
             so for them `>&-` is `>/dev/null` and the verdict's code is the right answer (declared in the README)
  slow       a pipe read 0.5 s late: a receipt over 64 KiB still arrives whole, byte for byte the file's
  fsize      stdout to a regular file under `ulimit -f 4` (4 096 bytes): a receipt over that size gets a SHORT write and
             then EFBIG — Node's stdout on a file used to drop the rest of a short write and exit 0 (12/10/2026)
  fsize_cut  stdout appended to a file of 1 000 bytes under `ulimit -f 1` (1 024 bytes): 24 bytes taken, then EFBIG — with
             PYTHONUNBUFFERED (or -u) Python's text layer dropped the rest of that short write and 0.11.3 at 5520cd8 exited
             with the verdict's code (13/10/2026)
In every losing mode: exit 74, one `receipt not written: <reason>` line on stderr, no traceback, no "Exception ignored".

Added on 13/10/2026 (all as real processes unless said): the Python CLIs again with PYTHONUNBUFFERED=1; a stdout that is
non-blocking and already FULL when the process starts (a reader that reads late): the process waits — alive, and in a
1-second window under 0.2 s of CPU, so it sleeps instead of spinning — and once the pipe is read the receipt arrives
whole with the verdict's code, small and over 64 KiB, buffered and unbuffered (5520cd8: Python and Java exited 74 with
65 536 bytes of a 71 KB receipt, Python unbuffered exited 0 with it cut); the usage error with stderr full or closed
(exit 2, nothing on stdout: Python exited 120 with stderr full or its reader gone, and with stderr closed wrote the usage
on STDOUT); the
AAT `-h` whose help is lost (74); the bytes in five stdout encodings and one error handler, to a file, appended and to a
pipe, against Python's own text layer; `main()` in process with sys.stdout set to a StringIO and to a TextIOWrapper over
io.BytesIO, and after text the caller wrote first.

Runtimes: Python always; Node from PATH; Go from OEVERIFY_GO or built with the `go` on PATH; Java from OEVERIFY_JAVA or
compiled with the `javac` on PATH. A runtime that is not found is SKIPPED and said; with OE_EXIT74_REQUIRE_ALL=1 (the CI
job that installs all four) a missing runtime is a failure, so a skip can never read as green there."""
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
from omega_evidence import pack as P, signing as S   # noqa: E402
sys.path.insert(0, HERE)
import _ogni_sistema as OS  # noqa: E402

EX_IOERR = 74
SCOPE = "Proves the recorded facts' integrity and order; does NOT prove their truth and is NOT an accredited certification."
REQUIRE_ALL = os.environ.get("OE_EXIT74_REQUIRE_ALL") == "1"
_UTC = re.compile(rb'"verified_utc": ?"[0-9T:Z-]+"')


def same_receipt(a, b):
    """Byte for byte, except the second at which each run verified (`verified_utc`)."""
    return _UTC.sub(b'"verified_utc":"-"', a) == _UTC.sub(b'"verified_utc":"-"', b)
FX = {}          # fixtures, built once
RUNTIMES = {}    # name -> argv prefix, or a reason string when not available


def _build_fixtures(d):
    idt = S.Identity("exit74-signer", seed=bytes(range(32)))

    def mk(name, body, alg=None):
        p = os.path.join(d, name + ".json")
        P.write_pack(p, P.build_pack("probe-kind", body, SCOPE))
        P.anchor_pack(p, p[:-5] + ".ledger.jsonl")
        P.sign_pack(p, idt)
        if alg is not None:
            sp = p[:-5] + ".sig.json"
            with open(sp, encoding="utf-8") as f:
                sd = json.load(f)
            sd["sig_alg"] = alg
            with open(sp, "w", encoding="utf-8") as f:
                json.dump(sd, f)
        return p

    FX["valid"] = mk("valid", {"subject": "probe", "records": [{"a": 1}]})
    bad = mk("tampered", {"subject": "probe", "records": [{"a": 1}]})
    with open(bad, encoding="utf-8") as f:
        t = f.read()
    with open(bad, "w", encoding="utf-8") as f:
        f.write(t.replace('"a": 1', '"a": 2').replace('"a":1', '"a":2'))
    FX["invalid"] = bad
    # anchored, unknown sig_alg of 70 000 bytes: PASS, and the layer detail quotes it whole (receipt > 64 KiB)
    FX["big"] = mk("big", {"subject": "probe", "records": [{"a": 1}]}, alg="rsa-pss-" + "x" * 70000)
    from omega_evidence import agent
    from omega_evidence.interop import aat
    log = agent.AgentEvidenceLog(os.path.join(d, "agent.jsonl"), runtime_id="rt-1")
    log.record("bot-7", "sess-a", "tool_call", "https://api.example/x", "rule-1", agent.Decision.ALLOW, agent.Outcome.EXECUTED)
    log.record("bot-7", "sess-a", "file_write", "/tmp/out", "rule-2", agent.Decision.DENY, agent.Outcome.BLOCKED)
    chain = next(iter(aat.from_omega(list(log._ledger.entries()), "1.0", close=True, revision="04").values()))
    FX["chain"] = os.path.join(d, "chain.jsonl")
    with open(FX["chain"], "w", encoding="utf-8") as f:
        f.write(aat.to_jsonl(chain))
    broken = json.loads(json.dumps(chain))
    broken[1]["action_detail"]["tool_name"] = "tampered"
    FX["chain_bad"] = os.path.join(d, "chain_bad.jsonl")
    with open(FX["chain_bad"], "w", encoding="utf-8") as f:
        f.write(aat.to_jsonl(broken))
    FX["missing"] = os.path.join(d, "no-such-chain.jsonl")


def _find_runtimes(d):
    RUNTIMES["python"] = [sys.executable, "-m", "omega_evidence"]
    RUNTIMES["node"] = ["node", os.path.join(ROOT, "verifiers", "js", "oeverify.mjs")] if shutil.which("node") else "no node on PATH"
    # as test_banchi_20261120: OEVERIFY_GO is one path, OEVERIFY_JAVA is split on spaces; never shlex (POSIX rules eat
    # the backslashes of a Windows path)
    if os.environ.get("OEVERIFY_GO"):
        RUNTIMES["go"] = [os.environ["OEVERIFY_GO"]]
    elif shutil.which("go"):
        b = os.path.join(d, "oeverify.exe" if os.name == "nt" else "oeverify")
        r = subprocess.run(["go", "build", "-o", b, "./cmd/oeverify"], cwd=os.path.join(ROOT, "verifiers", "go"), capture_output=True, text=True)
        RUNTIMES["go"] = [b] if r.returncode == 0 else "go build failed: " + r.stderr[-300:]
    else:
        RUNTIMES["go"] = "no OEVERIFY_GO and no go on PATH"
    if os.environ.get("OEVERIFY_JAVA"):
        RUNTIMES["java"] = os.environ["OEVERIFY_JAVA"].split()
    elif shutil.which("javac"):
        out = os.path.join(d, "oej")
        r = subprocess.run(["javac", "-d", out, os.path.join(ROOT, "verifiers", "java", "OeVerify.java")], capture_output=True, text=True)
        RUNTIMES["java"] = ([os.path.join(os.path.dirname(os.path.realpath(shutil.which("javac"))), "java"), "-cp", out, "OeVerify"]
                            if r.returncode == 0 else "javac failed: " + r.stderr[-300:])
    else:
        RUNTIMES["java"] = "no OEVERIFY_JAVA and no javac on PATH"


def setUpModule():
    d = tempfile.mkdtemp(prefix="oe-exit74-")
    FX["dir"] = d
    _build_fixtures(d)
    _find_runtimes(d)


def tearDownModule():
    shutil.rmtree(FX.get("dir", ""), ignore_errors=True)


def _argv(runtime, pack):
    """The four pack CLIs take the ledger the same way; Go wants its flags before the positional argument."""
    base = RUNTIMES[runtime]
    led = pack[:-5] + ".ledger.jsonl"
    if runtime == "go":
        return base + ["-ledger", led, pack]
    return base + [pack, "--ledger", led] if runtime in ("python", "node") else base + [pack, "-ledger", led]


FSIZE_FILLED = 1000
NO_FSIZE = ("no short write to a file can be made here: Windows has no file-size limit, and on a full FAT volume a file "
            "with room left in its cluster took 0 bytes (ENOSPC, run 45992750653); macOS's ulimit -f is not byte-exact, "
            "so there the CI's filled volume in OE_FULL_DIR is needed")


def why_not_here(mode, argv=None):
    """None when `mode` can be run on this system, else the reason. Windows has no bash redirections of its own: `head`
    is the pipe whose reader has gone before the first write (the case `head` builds with its 0.2 s), `closed` is a
    Python that closes its fd 1 and runs the module in process (what a start with fd 1 closed gives it)."""
    if mode in ("devfull", "devfull-both") and OS.full_file() is None:
        return OS.FULL_WHY
    if mode in ("fsize", "fsize_cut") and (OS.WINDOWS or not sys.platform.startswith("linux") and not os.environ.get("OE_FULL_DIR")):
        return NO_FSIZE
    if mode == "closed" and OS.WINDOWS and not (argv and argv[0] == sys.executable and argv[1:2] == ["-m"]):
        return "Windows: stdout closed at start is made for a Python module only (no bash redirection there)"
    return None


def _closed_fd_argv(argv, fd):
    """argv (`python -m module ...`) as a Python that closes fd `fd` and runs the module in this process"""
    mod = argv[2]
    stream = "stdout" if fd == 1 else "stderr"
    return [sys.executable, "-c", f"import os, runpy, sys; os.close({fd}); sys.{stream} = None; sys.argv = [{mod!r}] + "
            f"sys.argv[1:]; runpy.run_module({mod!r}, run_name='__main__', alter_sys=True)"] + argv[3:]


def run_mode(argv, mode, env=None):
    """Run argv as a real process with stdout in `mode`; return (rc, stdout bytes or None, stderr text)."""
    if env is not None:
        return _with_env(env, run_mode, argv, mode)
    why = why_not_here(mode, argv)
    if why:
        raise unittest.SkipTest(why)
    if OS.WINDOWS and mode == "head":
        mode = "gone"
    if OS.WINDOWS and mode == "closed":
        p = subprocess.run(_closed_fd_argv(argv, 1), stderr=subprocess.PIPE, cwd=ROOT, timeout=120)
        return p.returncode, None, p.stderr.decode("utf-8", "replace")
    if mode in ("fsize", "fsize_cut") and not sys.platform.startswith("linux"):
        # macOS and Windows: appended to a file on the filled volume with 24 bytes (fsize_cut) or a block less 1 byte
        # (fsize) of room: a short write, then ENOSPC — the equivalent of the file-size limit below
        f = OS.next_short("short" if mode == "fsize_cut" else "room")
        if f is None:
            raise unittest.SkipTest("the filled volume has no unused file left for " + mode)
        before = os.path.getsize(f)
        with open(f, "ab") as fo:
            p = subprocess.run(argv, stdout=fo, stderr=subprocess.PIPE, cwd=ROOT, timeout=120)
        with open(f, "rb") as fi:
            return p.returncode, fi.read()[before:], p.stderr.decode("utf-8", "replace")
    if mode == "fsize_cut":   # 1 000 bytes already in the file, limit 1 024: a short write of 24 bytes, then EFBIG
        with tempfile.TemporaryDirectory() as td:
            o = os.path.join(td, "out")
            with open(o, "wb") as f:
                f.write(b"x" * FSIZE_FILLED)
            cmd = " ".join(shlex.quote(a) for a in argv)
            p = subprocess.run(["bash", "-c", f"ulimit -f 1; exec {cmd} >> {shlex.quote(o)}"], stderr=subprocess.PIPE, cwd=ROOT, timeout=120)
            with open(o, "rb") as f:
                return p.returncode, f.read()[FSIZE_FILLED:], p.stderr.decode("utf-8", "replace")
    if mode == "file":
        with tempfile.TemporaryFile() as f:
            p = subprocess.run(argv, stdout=f, stderr=subprocess.PIPE, cwd=ROOT, timeout=120)
            f.seek(0)
            return p.returncode, f.read(), p.stderr.decode("utf-8", "replace")
    if mode == "devfull":
        with open(OS.full_file(), "wb") as f:
            p = subprocess.run(argv, stdout=f, stderr=subprocess.PIPE, cwd=ROOT, timeout=120)
        return p.returncode, None, p.stderr.decode("utf-8", "replace")
    if mode == "devfull-both":   # stderr full too: no line can be written, the exit is still 74 and nothing is raised
        with open(OS.full_file(), "wb") as f:
            p = subprocess.run(argv, stdout=f, stderr=f, cwd=ROOT, timeout=120)
        return p.returncode, None, ""
    if mode == "gone":
        r, w = os.pipe()
        os.close(r)           # the reader is gone before the process starts: every write is EPIPE
        try:
            p = subprocess.run(argv, stdout=w, stderr=subprocess.PIPE, cwd=ROOT, timeout=120)
        finally:
            os.close(w)
        return p.returncode, None, p.stderr.decode("utf-8", "replace")
    if mode in ("head", "closed"):
        cmd = " ".join(shlex.quote(a) for a in argv)
        # head: the producer starts 0.2 s after head, so the reader is gone when it writes. Started together, a fast
        # producer can write into the pipe buffer before head exits: the kernel accepted the bytes, the write succeeded,
        # and no program can know they were never read (measured 12/10/2026: Go, 1 run of 50, exit = the verdict's)
        script = f"(sleep 0.2; exec {cmd}) | head -c 0; exit ${{PIPESTATUS[0]}}" if mode == "head" else f"{cmd} >&-"
        p = subprocess.run(["bash", "-c", script], stderr=subprocess.PIPE, stdout=subprocess.DEVNULL, cwd=ROOT, timeout=120)
        return p.returncode, None, p.stderr.decode("utf-8", "replace")
    if mode == "fsize":   # a regular file that takes 4 096 bytes and no more: a short write, then EFBIG
        with tempfile.TemporaryDirectory() as td:
            o = os.path.join(td, "out")
            cmd = " ".join(shlex.quote(a) for a in argv)
            p = subprocess.run(["bash", "-c", f"ulimit -f 4; exec {cmd} > {shlex.quote(o)}"], stderr=subprocess.PIPE, cwd=ROOT, timeout=120)
            with open(o, "rb") as f:
                return p.returncode, f.read(), p.stderr.decode("utf-8", "replace")
    if mode == "slow":
        p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=ROOT)
        got = {}

        def drain_err():
            got["err"] = p.stderr.read()
        t = threading.Thread(target=drain_err)
        t.start()
        time.sleep(0.5)       # the writer fills the pipe buffer and waits
        out = p.stdout.read()
        rc = p.wait(timeout=120)
        t.join()
        p.stdout.close()
        p.stderr.close()
        return rc, out, got["err"].decode("utf-8", "replace")
    raise ValueError(mode)


def _with_env(env, fn, *a):
    """Run fn with os.environ updated by env (the child processes inherit it), then restore it."""
    saved = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        return fn(*a)
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def _fill(w):
    """fill the non-blocking pipe w; the bytes it took"""
    filled = 0
    while True:
        try:
            n = os.write(w, b"P" * 4096)
        except BlockingIOError:
            break
        if not n:            # Windows PIPE_NOWAIT: a full pipe takes 0 bytes
            break
        filled += n
    return filled


def run_prefilled(argv, env=None, late=0.0):
    """stdout is a NON-BLOCKING pipe that is already full when the process starts, and nobody reads it for a while: the
    process must wait asleep, as on a blocking pipe — still alive, and in some 1-second window (looked at from the 1st to
    the 10th second, so a slow start is not taken for a spin) using under 0.2 s of CPU, which a loop retrying EAGAIN never
    does — and once the pipe is drained the receipt must arrive whole, promptly (Java sleeps 1 to 50 ms between tries).
    Returns (idle, min_cpu_window, rc, receipt bytes or None, stderr text, seconds from the first read to the receipt's last
    byte)."""
    r, w = os.pipe()
    OS.set_nonblocking(w)   # fcntl O_NONBLOCK; Windows: PIPE_NOWAIT
    filled = _fill(w)
    try:
        p = subprocess.Popen(argv, stdout=w, stderr=subprocess.PIPE, cwd=ROOT, env=dict(os.environ, **(env or {})))
    finally:
        os.close(w)
    errs = {}
    t = threading.Thread(target=lambda: errs.setdefault("err", p.stderr.read()))
    t.start()
    idle, windows, t0 = False, [], time.time()
    time.sleep(1.0)
    while p.poll() is None and time.time() - t0 < 10:
        try:
            c0 = OS.cpu_seconds(p)
            time.sleep(1.0)
            c1 = OS.cpu_seconds(p)
        except OSError:   # exited during the window
            break
        if p.poll() is not None:
            break
        windows.append(c1 - c0)
        if c1 - c0 < 0.2:
            idle = True
            break
    time.sleep(late)   # the moment the reader comes back, moved within a waiter's sleep (see PROMPT)
    chunks, t_drain, latency = [], time.time(), None
    while True:
        b = os.read(r, 1 << 16)
        if not b:
            break
        chunks.append(b)
        if latency is None and b.endswith(b"\n"):   # the receipt's last byte (the filler has no newline)
            latency = time.time() - t_drain
    os.close(r)
    rc = p.wait(timeout=120)
    t.join()
    p.stderr.close()
    data = b"".join(chunks)
    return (idle, min(windows, default=None), rc, data[filled:] if data[:filled] == b"P" * filled else None,
            errs["err"].decode("utf-8", "replace"), latency)


PROMPT = 0.5   # seconds from the first read to the receipt's last byte: a waiter that sleeps at most 50 ms is well within it.
LATE = {"valid": 0.0, "big": 0.33, "invalid": 0.66}   # the reader comes back at three phases a third of a second apart, so
# a waiter that sleeps 1 s or more between tries (its schedule fixed from its start, like the windows above) is caught in at
# least one of them: one phase alone can fall just before its wake-up every time (NEMESIS 13/10/2026: nap = 1000 survived)


def usage_with_stderr_lost(argv, tc):
    """argv is a usage error. With stderr full, closed, or a pipe whose reader has gone, the exit stays 2 and nothing is
    written to stdout (a file here). Returns the cases that did otherwise. Full: /dev/full or a file on the filled volume
    (skipped, said through tc, where there is neither); closed on Windows: the Python that closes its fd 2."""
    bad = []
    for redir in ("2>/dev/full", "2>&-", "gone"):
        with tempfile.TemporaryDirectory() as td:
            o = os.path.join(td, "out")
            if redir == "2>/dev/full" and OS.full_file() is None:
                with tc.subTest(redir=redir):
                    tc.skipTest(OS.FULL_WHY)
                continue
            if redir == "2>/dev/full" and not os.path.exists("/dev/full") or redir == "2>&-" and OS.WINDOWS:
                with open(o, "wb") as f:
                    if redir == "2>&-":
                        rc = subprocess.run(_closed_fd_argv(argv, 2), stdout=f, cwd=ROOT, timeout=120).returncode
                    else:
                        with open(OS.full_file(), "wb") as e:
                            rc = subprocess.run(argv, stdout=f, stderr=e, cwd=ROOT, timeout=120).returncode
            elif redir == "gone":
                r, w = os.pipe()
                os.close(r)
                try:
                    with open(o, "wb") as f:
                        rc = subprocess.run(argv, stdout=f, stderr=w, cwd=ROOT, timeout=120).returncode
                finally:
                    os.close(w)
            else:
                cmd = " ".join(shlex.quote(a) for a in argv)
                rc = subprocess.run(["bash", "-c", f"exec {cmd} > {shlex.quote(o)} {redir}"], cwd=ROOT, timeout=120).returncode
            with open(o, "rb") as f:
                got = f.read()
            if (rc, got) != (2, b""):
                bad.append((redir, rc, got[:80]))
    return bad


class _Base(unittest.TestCase):
    runtime = None

    def setUp(self):
        v = RUNTIMES.get(self.runtime)
        if isinstance(v, str):
            if REQUIRE_ALL:
                self.fail(f"{self.runtime} verifier not available and OE_EXIT74_REQUIRE_ALL=1: {v}")
            self.skipTest(f"{self.runtime} verifier NOT measured: {v}")

    def assert_lost(self, argv, mode, label):
        why = why_not_here(mode, argv)
        if why:
            with self.subTest(mode=mode, label=label):
                self.skipTest(why)
            return
        rc, _, err = run_mode(argv, mode)
        self.assertEqual(rc, EX_IOERR, f"{label} {mode}: exit {rc}, stderr {err[-400:]!r}")
        self.assertIn("receipt not written:", err, f"{label} {mode}")
        self.assertNotIn("Traceback", err, f"{label} {mode}")
        self.assertNotIn("Exception ignored", err, f"{label} {mode}")
        self.assertNotIn("panic", err, f"{label} {mode}")

    def here(self, *modes, argv=None):
        """the modes that can run on this system; each one that cannot is a skipped sub-test with its reason"""
        out = []
        for m in modes:
            why = why_not_here(m, argv)
            if why:
                with self.subTest(mode=m):
                    self.skipTest(why)
            else:
                out.append(m)
        return out

    def check_cli(self, argv, expected_rc, label, closed_seen=True):
        rc, out, err = run_mode(argv, "file")
        self.assertEqual(rc, expected_rc, f"{label} file: exit {rc}, stderr {err[-400:]!r}")
        self.assertTrue(out and out.endswith(b"\n"), f"{label} file: no receipt")
        self.assertNotIn("receipt not written", err)
        for mode in ("devfull", "gone", "head"):
            self.assert_lost(argv, mode, label)
        if self.here("devfull-both"):
            rc3, _, _ = run_mode(argv, "devfull-both")
            self.assertEqual(rc3, EX_IOERR, f"{label} devfull-both: exit {rc3}")
        if closed_seen:
            self.assert_lost(argv, "closed", label)
        else:   # runtime reopens fd 1 on /dev/null: `>&-` is `>/dev/null`, the verdict's code is the right answer
            rc2, _, err2 = run_mode(argv, "closed")
            self.assertEqual(rc2, expected_rc, f"{label} closed: exit {rc2}, stderr {err2[-400:]!r}")
        return out


class _PackCLI(_Base):
    closed_seen = True

    def test_valid_pack(self):
        out = self.check_cli(_argv(self.runtime, FX["valid"]), 0, f"{self.runtime} valid", self.closed_seen)
        self.assertEqual(json.loads(out)["verdict"], "PASS")

    def test_invalid_pack(self):
        out = self.check_cli(_argv(self.runtime, FX["invalid"]), 1, f"{self.runtime} invalid", self.closed_seen)
        self.assertEqual(json.loads(out)["verdict"], "FAIL")

    def test_big_receipt_on_a_slow_pipe_is_whole(self):
        argv = _argv(self.runtime, FX["big"])
        rc_f, whole, _ = run_mode(argv, "file")
        self.assertGreater(len(whole), 65536)
        rc_s, piped, err = run_mode(argv, "slow")
        self.assertEqual((rc_s, rc_f), (0, 0), err[-400:])
        self.assertTrue(same_receipt(piped, whole), f"{len(piped)} piped bytes against {len(whole)} in a file")
        self.assertEqual(json.loads(piped)["verdict"], "PASS")
        self.assert_lost(argv, "devfull", f"{self.runtime} big")
        self.assert_lost(argv, "gone", f"{self.runtime} big")
        self.assert_lost(argv, "fsize", f"{self.runtime} big")


    def test_short_write_to_a_file(self):   # 24 bytes taken, then EFBIG: 74, never the verdict's code
        for k in ("valid", "invalid"):
            self.assert_lost(_argv(self.runtime, FX[k]), "fsize_cut", f"{self.runtime} {k}")

    def test_non_blocking_stdout_full_at_start_is_waited_for(self):
        for k, expected in (("valid", 0), ("big", 0), ("invalid", 1)):
            argv = _argv(self.runtime, FX[k])
            _, whole, _ = run_mode(argv, "file")
            for env in self.BUFFERINGS:
                label = f"{self.runtime} {k} {env}"
                idle, cpu, rc, got, err, latency = run_prefilled(argv, env, LATE[k])
                self.assertTrue(idle, f"{label}: not waiting asleep (least CPU in a 1 s window {cpu}, exit {rc}, stderr {err[-300:]!r})")
                self.assertEqual(rc, expected, f"{label}: stderr {err[-300:]!r}")
                self.assertTrue(got is not None and same_receipt(got, whole), f"{label}: {len(got or b'')} bytes against {len(whole)}")
                self.assertTrue(latency is not None and latency < PROMPT, f"{label}: {latency} s from the first read to the receipt's end")

    def test_usage_with_stderr_lost(self):   # the usage error keeps exit 2 and never goes to stdout
        self.assertEqual(usage_with_stderr_lost(RUNTIMES[self.runtime][:], self), [])

    BUFFERINGS = ({},)


class TestPython(_PackCLI):
    runtime = "python"
    BUFFERINGS = ({}, {"PYTHONUNBUFFERED": "1"})

    def test_unbuffered(self):   # -u / PYTHONUNBUFFERED: the bytes go to a raw FileIO that can take part of them in silence
        u = {"PYTHONUNBUFFERED": "1"}
        for k, code in (("valid", 0), ("invalid", 1)):
            argv = _argv("python", FX[k])
            rc, out, err = run_mode(argv, "file", u)
            self.assertEqual(rc, code, err[-300:])
            for mode in self.here("devfull", "gone", "head", "closed", "fsize_cut", argv=argv):
                rc2, _, err2 = run_mode(argv, mode, u)
                self.assertEqual(rc2, EX_IOERR, f"unbuffered {k} {mode}: exit {rc2}, stderr {err2[-300:]!r}")
                self.assertEqual(err2.count("receipt not written:"), 1, err2[-300:])
        argv = _argv("python", FX["big"])
        rc, whole, _ = run_mode(argv, "file")
        rc_s, piped, err = run_mode(argv, "slow", u)
        self.assertEqual(rc_s, 0, err[-300:])
        self.assertTrue(same_receipt(piped, whole))
        for mode in self.here("fsize", "fsize_cut", "head", argv=argv):
            self.assertEqual(run_mode(argv, mode, u)[0], EX_IOERR, f"unbuffered big {mode}")

    def test_encodings_are_the_text_layers(self):
        """The receipt's bytes are the ones Python's own stdout text layer writes for the same text, in five encodings (a
        byte order mark included or not as that layer decides) and one error handler, to a new file, appended to a file
        and to a pipe, buffered and unbuffered. The reference is a second process writing the same text with
        sys.stdout.write. The receipt is the verdict of `aat verify`: the CSV of `aat csv` is UTF-8 whatever stdout is
        (20/12/2026, test_csv_is_utf8_whatever_stdout)."""
        import io
        from omega_evidence import agent
        from omega_evidence.interop import aat
        d = tempfile.mkdtemp(dir=FX["dir"])
        log = agent.AgentEvidenceLog(os.path.join(d, "a.jsonl"), runtime_id="rt-1")
        log.record("b\u00f6t", "sess-a", "tool_call", "x", "rule-1", agent.Decision.ALLOW, agent.Outcome.EXECUTED)
        ch = os.path.join(d, "c.jsonl")
        with open(ch, "w", encoding="utf-8") as f:
            f.write(aat.to_jsonl(next(iter(aat.from_omega(list(log._ledger.entries()), "1.0", close=True, revision="04").values()))))
        text_path = os.path.join(d, "text")
        saved, sys.stdout = sys.stdout, io.StringIO()
        try:
            self.assertEqual(aat.main(["verify", ch]), 0)
            text = sys.stdout.getvalue()
        finally:
            sys.stdout = saved
        with open(text_path, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        cli = [sys.executable, "-m", "omega_evidence.interop.aat", "verify", ch]
        ref = [sys.executable, "-c", "import sys; sys.stdout.write(open(sys.argv[1], encoding='utf-8', newline='').read())", text_path]

        def out_of(argv, enc, dest, env):
            e = dict(os.environ, PYTHONIOENCODING=enc, **env)
            if dest == "pipe":
                return subprocess.run(argv, env=e, capture_output=True, cwd=ROOT, timeout=120).stdout
            o = os.path.join(d, "o")
            with open(o, "wb") as f:
                f.write(b"PRE" if dest == "append" else b"")
            with open(o, "ab" if dest == "append" else "wb") as f:
                subprocess.run(argv, env=e, stdout=f, cwd=ROOT, timeout=120)
            with open(o, "rb") as f:
                return f.read()
        for enc in ("utf-8", "utf-16", "utf-32", "utf-8-sig", "latin-1:backslashreplace", "ascii:backslashreplace"):
            for dest in ("file", "append", "pipe"):
                for env in self.BUFFERINGS:
                    a, b = out_of(cli, enc, dest, env), out_of(ref, enc, dest, env)
                    self.assertGreater(len(b), 10)
                    self.assertEqual(a, b, f"{enc} {dest} {env}")

    def test_text_stdout_cannot_encode(self):   # the ValueError branch: a receipt not written, never a shorter one
        import io
        from omega_evidence import verifier
        class Kept(io.BytesIO):   # the failed receipt points stdout at the null device: what reached it is kept at close
            kept = None

            def close(self):
                if not self.closed:
                    self.kept = self.getvalue()
                super().close()
        raw = Kept()
        saved, saved_err = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = io.TextIOWrapper(raw, encoding="ascii"), io.StringIO()
        try:
            ok = verifier.write_receipt("ok \u2192\n")
            err = sys.stderr.getvalue()
        finally:
            sys.stdout, sys.stderr = saved, saved_err
        self.assertFalse(ok)
        self.assertEqual(raw.getvalue() if not raw.closed else raw.kept, b"")
        self.assertIn("receipt not written:", err)

    def test_in_process_streams(self):
        """main() in process with sys.stdout replaced: a StringIO (no bytes below it), a TextIOWrapper over io.BytesIO
        (pytest's capsys: bytes below, no descriptor) with and without write_through — the receipt and the verdict's code."""
        import io
        from omega_evidence import verifier
        for make in (io.StringIO, lambda: io.TextIOWrapper(io.BytesIO(), encoding="utf-8", write_through=True),
                     lambda: io.TextIOWrapper(io.BytesIO(), encoding="utf-8")):
            s = make()
            saved = sys.stdout
            sys.stdout = s
            try:
                rc = verifier.main([FX["valid"], "--ledger", FX["valid"][:-5] + ".ledger.jsonl"])
            finally:
                sys.stdout = saved
            text = s.getvalue() if isinstance(s, io.StringIO) else s.buffer.getvalue().decode("utf-8")
            self.assertEqual((rc, json.loads(text)["verdict"]), (0, "PASS"), type(s).__name__)
        # what the caller wrote before stays before the receipt: the text layer is flushed first
        s = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", newline="\n")   # LF on Windows too: the test splits on it
        s.write("before\n")
        saved = sys.stdout
        sys.stdout = s
        try:
            rc = verifier.main([FX["valid"], "--ledger", FX["valid"][:-5] + ".ledger.jsonl"])
        finally:
            sys.stdout = saved
        head, _, rest = s.buffer.getvalue().decode("utf-8").partition("\n")
        self.assertEqual((rc, head, json.loads(rest)["verdict"]), (0, "before", "PASS"))
        # ... also when that text is still buffered and stdout is a non-blocking pipe that is full: the caller's text is
        # flushed first and waited for like the receipt (at 5b78982: exit 74 and nothing written, NEMESIS 13/10/2026)
        r, w = os.pipe()
        OS.set_nonblocking(w)
        filled = _fill(w)
        s = io.TextIOWrapper(io.BufferedWriter(io.FileIO(w, "w", closefd=False)), encoding="utf-8", newline="\n")
        s.write("before\n")
        got = []

        def drain():
            time.sleep(0.5)
            while True:
                b = os.read(r, 1 << 16)
                if not b:
                    break
                got.append(b)
        th = threading.Thread(target=drain)
        th.start()
        saved = sys.stdout
        sys.stdout = s
        c0 = time.process_time()
        try:
            rc = verifier.main([FX["valid"], "--ledger", FX["valid"][:-5] + ".ledger.jsonl"])
        finally:
            cpu = time.process_time() - c0   # 0.5 s of waiting: asleep in select it costs next to nothing
            sys.stdout = saved
            os.close(w)
            th.join(60)
            os.close(r)
        data = b"".join(got)
        self.assertEqual(data[:filled], b"P" * filled)
        head, _, rest = data[filled:].decode("utf-8").partition("\n")
        self.assertEqual((rc, head), (0, "before"), data[filled:filled + 200])
        self.assertEqual(json.loads(rest)["verdict"], "PASS")
        self.assertLess(cpu, 0.3, "the wait for the caller's text spins")


class TestNode(_PackCLI):
    runtime = "node"
    closed_seen = False


class TestGo(_PackCLI):
    runtime = "go"
    closed_seen = False


class TestJava(_PackCLI):
    runtime = "java"


class TestPythonAAT(_Base):
    runtime = "python"
    AAT = [sys.executable, "-m", "omega_evidence.interop.aat"]

    def test_verify_ok(self):
        out = self.check_cli(self.AAT + ["verify", FX["chain"]], 0, "aat verify ok")
        self.assertTrue(json.loads(out)["ok"])

    def test_verify_broken(self):
        out = self.check_cli(self.AAT + ["verify", FX["chain_bad"]], 1, "aat verify broken")
        self.assertFalse(json.loads(out)["ok"])

    def test_verify_unreadable_input(self):   # the error object is the outcome (exit 2): lost, it is 74 too
        out = self.check_cli(self.AAT + ["verify", FX["missing"]], 2, "aat verify missing")
        self.assertFalse(json.loads(out)["ok"])

    def test_verify_bad_key_argument(self):   # the --key / --pubkey error object (exit 2) goes through the same writer
        self.check_cli(self.AAT + ["verify", FX["chain"], "--key", "no-equals-sign"], 2, "aat verify --key")
        self.check_cli(self.AAT + ["verify", FX["chain"], "--pubkey", FX["missing"]], 2, "aat verify --pubkey")

    def test_verify_unreadable_epochs(self):
        self.check_cli(self.AAT + ["verify", FX["chain"], "--epochs", FX["missing"]], 2, "aat verify --epochs")

    def test_csv_is_utf8_whatever_stdout(self):   # 20/12/2026: Windows' cp1252 could not write it (exit 74), CR LF became CR CR LF
        from omega_evidence import agent
        from omega_evidence.interop import aat
        d = tempfile.mkdtemp(dir=FX["dir"])
        log = agent.AgentEvidenceLog(os.path.join(d, "a.jsonl"), runtime_id="rt-1")
        log.record("b\u00f6t", "sess-a", "tool_call", "x", "rule-1", agent.Decision.ALLOW, agent.Outcome.EXECUTED)
        ch = os.path.join(d, "c.jsonl")
        with open(ch, "w", encoding="utf-8") as f:
            f.write(aat.to_jsonl(next(iter(aat.from_omega(list(log._ledger.entries()), "1.0", close=True, revision="04").values()))))
        with open(ch, encoding="utf-8") as f:
            want = aat.to_csv([json.loads(x) for x in f.read().splitlines() if x]).encode("utf-8")
        self.assertIn("\u00f6".encode("utf-8"), want)
        self.assertIn("\u2192".encode("utf-8"), want)   # record_phase_basis, in the JCS of action_detail
        for enc in ("ascii", "cp1252", "utf-8"):
            p = subprocess.run(self.AAT + ["csv", ch], capture_output=True, cwd=ROOT, timeout=120, env=dict(os.environ, PYTHONIOENCODING=enc))
            self.assertEqual(p.returncode, 0, (enc, p.stderr.decode("utf-8", "replace")[-400:]))
            self.assertEqual(p.stdout, want, enc)
            self.assertNotIn(b"\r\r\n", p.stdout, enc)

    def test_csv_line_ends_where_the_text_layer_translates(self):
        """The CR LF case on every system: os.linesep "\\r\\n" as on Windows, where the text layer turned each CR LF of
        the CSV into CR CR LF (fails on 21da6ab: 4 bytes more, one per row); `aat verify` still goes through that layer."""
        import io
        from unittest import mock
        from omega_evidence.interop import aat
        with open(FX["chain"], encoding="utf-8") as f:
            want = aat.to_csv(aat.from_jsonl(f.read())).encode("utf-8")
        got = {}
        for cmd in ("csv", "verify"):
            raw, saved = io.BytesIO(), sys.stdout
            sys.stdout = io.TextIOWrapper(raw, encoding="utf-8")
            try:
                with mock.patch.object(os, "linesep", "\r\n"):
                    aat.main([cmd, FX["chain"]])
                sys.stdout.flush()
                got[cmd] = raw.getvalue()
            finally:
                sys.stdout = saved
        self.assertEqual(got["csv"], want)
        self.assertIn(b"\r\n", got["verify"])   # control: the patched line end reaches the text layer's bytes

    def test_csv_of_a_lone_surrogate_is_an_input_error(self):
        """A "\\udc80" escape in action_detail or in a column: exit 2 with the JSON error, nothing of the CSV (fails on
        dafa86e: a traceback and exit 1 for action_detail, exit 74 "receipt not written" for a column)."""
        d = tempfile.mkdtemp(dir=FX["dir"])
        with open(FX["chain"], encoding="utf-8") as f:
            recs = [json.loads(x) for x in f.read().splitlines() if x]
        for where in ("action_detail", "agent_id"):
            bad = [dict(r) for r in recs]
            if where == "action_detail":
                bad[0]["action_detail"] = dict(bad[0]["action_detail"], x="\udc80")
            else:
                bad[0]["agent_id"] += "\udc80"
            ch = os.path.join(d, where + ".jsonl")
            with open(ch, "w", encoding="ascii") as f:
                f.write("".join(json.dumps(r) + "\n" for r in bad))
            p = subprocess.run(self.AAT + ["csv", ch], capture_output=True, cwd=ROOT, timeout=120)
            self.assertEqual(p.returncode, 2, (where, p.stderr[-300:]))
            got = json.loads(p.stdout)
            self.assertIs(got["ok"], False, where)
            self.assertIn("surrogate", got["error"], where)
            self.assertEqual(p.stderr, b"", where)

    def test_unbuffered_short_write(self):
        for args, code in ((["verify", FX["chain"]], 0), (["verify", FX["chain_bad"]], 1), (["verify", FX["missing"]], 2),
                           (["csv", FX["chain"]], 0)):
            if why_not_here("fsize_cut"):
                self.skipTest(why_not_here("fsize_cut"))
            rc, got, err = run_mode(self.AAT + args, "fsize_cut", {"PYTHONUNBUFFERED": "1"})
            self.assertEqual(rc, EX_IOERR, f"{args} unbuffered fsize_cut: exit {rc} (verdict {code}), stderr {err[-300:]!r}, "
                                           f"{len(got)} bytes taken: {got[:120]!r}")
            self.assertEqual(err.count("receipt not written:"), 1)

    def test_full_non_blocking_stdout_is_waited_for(self):
        _, whole, _ = run_mode(self.AAT + ["verify", FX["chain"]], "file")
        for env in ({}, {"PYTHONUNBUFFERED": "1"}):
            idle, cpu, rc, got, err, latency = run_prefilled(self.AAT + ["verify", FX["chain"]], env)
            self.assertTrue(idle, f"{env}: least CPU in a 1 s window {cpu}, exit {rc}, {err[-300:]!r}")
            self.assertEqual((rc, got), (0, whole), env)
            self.assertTrue(latency is not None and latency < PROMPT, f"{env}: {latency} s")

    def test_usage_with_stderr_lost(self):
        for args in (["verify"], ["nosuchcommand"], []):
            self.assertEqual(usage_with_stderr_lost(self.AAT + args, self), [], args)
        p = subprocess.run(self.AAT + ["verify"], capture_output=True, cwd=ROOT, timeout=120)
        self.assertEqual((p.returncode, p.stdout), (2, b""))
        self.assertIn(b"error: the following arguments are required: chain", p.stderr)

    def test_help_is_output(self):   # -h prints the help as the command's output: lost, it is 74
        rc, out, err = run_mode(self.AAT + ["-h"], "file")
        self.assertEqual(rc, 0, err)
        self.assertTrue(out.startswith(b"usage: omega-evidence-aat"))
        for mode in ("devfull", "gone", "closed"):
            self.assert_lost(self.AAT + ["-h"], mode, "aat -h")
            self.assert_lost(self.AAT + ["verify", "-h"], mode, "aat verify -h")

    def test_csv(self):
        out = self.check_cli(self.AAT + ["csv", FX["chain"]], 0, "aat csv")
        self.assertTrue(out.splitlines()[0])

    def test_csv_unreadable_input(self):
        self.check_cli(self.AAT + ["csv", FX["missing"]], 2, "aat csv missing")


del _PackCLI   # the four subclasses run its tests; the base class alone has no runtime


if __name__ == "__main__":
    unittest.main(verbosity=2)
