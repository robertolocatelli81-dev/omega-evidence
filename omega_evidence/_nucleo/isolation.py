# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""Do two parties pass information to each other while they answer? A CHSH test with the parties as black boxes.

Each round the tester draws two fresh random bits, x for A and y for B, gives each party its own bit, and reads one
answer bit from each (a, b). Parties that do not communicate during the round have an expected CHSH value S of at
most 2, whatever they agreed before (a shared seed, a shared table) and whatever they remember of past rounds; parties that
pass the other's input reach up to 4. The verdict rests on a bound valid without assuming independent rounds: a round
is won when a xor b = x·y, non-communicating parties win each with probability at most 3/4 given the past, and
`p_local` is the tail P(Bin(rounds, 3/4) >= wins) (Gill, arXiv quant-ph/0110137; the same test as Merlet
Echavarria, "The Locality Gap", SSRN 7634239). The test also catches a channel that leaves each answer
alone unbiased (b = a XOR x·y): a check of the marginals P(b|x), P(a|y) sees nothing there.

S does not see every channel: a party that answers with the OTHER's bit (b = x) stays at S = 2. That one moves the
marginals, and has its own verdict: `signalling` is `p_signal < alpha`, an Azuma-Hoeffding bound on the sum over the
rounds of (2x-1)(2b-1) and of (2y-1)(2a-1), doubled twice for the two sides and the two directions. Isolation holds
when `leak` and `signalling` are both False; each is wrong with probability at most alpha.

What it assumes: the tester's bits are uniform and unpredictable to the parties (`secrets`), and each party sees only
its own bit of the round. What it does not see: a channel the parties never use in their answers; at alpha 1e-6 a
channel used in every round is seen from 49 rounds on, one used in half the rounds in about half the runs of 250
rounds, in a quarter of them at 1040, in a tenth at 6700 (`p_local` at the expected number of wins).

Closed: an answer is exactly the line "0" or "1" (one CR before the LF allowed), one per round; anything else, a line
nobody asked for, a party that stops, or one slower than the round's limit is `IsolationRefused` with one of
`REASONS`; records whose (x, y) counts no uniform draw gives (1 in 1e9) are refused, not judged; nothing is guessed."""
import math
import os
import queue
import secrets
import signal
import subprocess
import threading
import time
from typing import Callable, Iterable, Mapping, NamedTuple, Optional, Sequence, Tuple

from .programs import _encodable, _is_absolute, which_absolute

REASONS = ("bad_record", "bad_answer", "exited", "timeout", "too_few_rounds", "bad_argument")
MAX_ROUNDS = 10_000_000
LOCAL_BOUND = 2.0       # CHSH bound for parties that do not communicate during the round
_SIGN = {(0, 0): 1, (0, 1): 1, (1, 0): 1, (1, 1): -1}


class IsolationRefused(ValueError):
    def __init__(self, reason: str, detail: str = ""):
        assert reason in REASONS
        self.reason, self.detail = reason, detail
        super().__init__(reason + (": " + detail if detail else ""))


class IsolationResult(NamedTuple):
    rounds: int
    S: float                 # CHSH value from the four correlators
    se: float                # its standard error (Gaussian, for reading only)
    z: float                 # (S - 2) / se; inf when se is 0 and S > 2
    p_local: float           # exact binomial tail of the rounds won: the verdict rests on this
    leak: bool               # p_local < alpha
    marginal_z_a_to_b: float  # does P(b=1) move with x? a crude channel shows here too
    marginal_z_b_to_a: float  # does P(a=1) move with y?
    counts: Tuple[Tuple[int, int, int, int, int], ...]  # (x, y, rounds, same answers, b=1)
    p_signal: float = 1.0    # Azuma-Hoeffding bound on the marginals: does an answer follow the OTHER's bit?
    signalling: bool = False  # p_signal < alpha


def _bit(v, what: str) -> int:
    if type(v) is not int or v not in (0, 1):   # bool and 1.0 are refused: closed
        raise IsolationRefused("bad_record", what)
    return v


def _alpha(alpha):
    if isinstance(alpha, bool) or not isinstance(alpha, float) or not 0 < alpha < 1:
        raise IsolationRefused("bad_argument", "alpha is a float in (0, 1)")


def _rounds(rounds):
    if isinstance(rounds, bool) or not isinstance(rounds, int) or not 8 <= rounds <= MAX_ROUNDS:
        raise IsolationRefused("bad_argument", "rounds is an int in [8, %d]" % MAX_ROUNDS)


def binomial_tail(k: int, n: int, q: float) -> float:
    """P(Bin(n, q) >= k), exact by summing the terms from k up (each from the last); 1.0 when k <= n·q, an upper bound
    of the tail there. A round is won when a xor b = x·y; parties that do not communicate during the round win it with
    probability at most 3/4 given every earlier round, so their wins are stochastically below Bin(n, 3/4): the tail is
    a valid p-value with memory and a shared seed (Gill, arXiv quant-ph/0110137)."""
    if type(k) is not int or type(n) is not int or n < 0 or not isinstance(q, float) or not 0 < q < 1:
        raise IsolationRefused("bad_argument", "k and n are ints, n is 0 or more, q is a float in (0, 1)")
    if k <= n * q:
        return 1.0
    if k > n:
        return 0.0
    log_t = math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1) + k * math.log(q) + (n - k) * math.log1p(-q)
    total, i, t = 0.0, k, 1.0   # terms relative to the first; they fall after the mode, which is below k
    while i <= n and t > 1e-17 * total:
        total += t
        t *= (n - i) / (i + 1) * q / (1 - q)
        i += 1
    lp = log_t + math.log(total)
    return math.exp(lp) if lp > -745 else 0.0


def chsh_statistic(records: Iterable[Sequence[int]], alpha: float = 1e-6) -> IsolationResult:
    """The verdict on rounds already played: each record is (x, y, a, b), four ints 0 or 1, with x and y drawn by the
    tester uniformly and independently. At least 2 rounds of each (x, y) are needed."""
    _alpha(alpha)
    n = {k: 0 for k in _SIGN}
    same = dict(n)
    b1 = dict(n)
    a1 = dict(n)
    total = 0
    for r in records:
        if not isinstance(r, (tuple, list)) or len(r) != 4:
            raise IsolationRefused("bad_record", "a record is (x, y, a, b)")
        x, y, a, b = (_bit(v, f"field {i}") for i, v in enumerate(r))
        n[x, y] += 1
        same[x, y] += a == b
        b1[x, y] += b
        a1[x, y] += a
        total += 1
        if total > MAX_ROUNDS:
            raise IsolationRefused("bad_argument", "more than %d rounds" % MAX_ROUNDS)
    if min(n.values()) < 2:
        raise IsolationRefused("too_few_rounds", "each (x, y) needs 2 rounds")
    # the tails below are for x, y drawn uniformly: with a biased draw constant answers win more than 3 rounds in 4.
    # Hoeffding on the
    # four counts: a uniform draw is refused here less than once in 1e9
    if max(abs(4 * c - total) for c in n.values()) > 4 * math.sqrt(total * math.log(8e9) / 2):
        raise IsolationRefused("bad_record", "x and y are not uniform")
    S = var = 0.0
    for k, s in _SIGN.items():
        e = (2 * same[k] - n[k]) / n[k]
        S += s * e
        var += (1 - e * e) / (n[k] - 1)
    se = math.sqrt(var)
    z = (S - LOCAL_BOUND) / se if se > 0 else (math.inf if S > LOCAL_BOUND + 1e-12 else 0.0)
    wins = sum(same[k] for k in _SIGN if k != (1, 1)) + n[1, 1] - same[1, 1]   # a xor b == x and y
    p = binomial_tail(wins, total, 0.75)

    def mz(ones, by):  # two-proportion z of P(answer=1) between the two values of the other's input
        g = [(sum(ones[k] for k in n if k[by] == v), sum(n[k] for k in n if k[by] == v)) for v in (0, 1)]
        pp = (g[0][0] + g[1][0]) / (g[0][1] + g[1][1])
        d = math.sqrt(pp * (1 - pp) * (1 / g[0][1] + 1 / g[1][1]))
        diff = g[1][0] / g[1][1] - g[0][0] / g[0][1]
        return diff / d if d > 0 else (math.inf if diff else 0.0)

    # sum over rounds of (2x-1)(2b-1), and of (2y-1)(2a-1): steps of +-1 with conditional mean 0 for local parties
    tb = sum((2 * k[0] - 1) * (2 * b1[k] - n[k]) for k in n)
    ta = sum((2 * k[1] - 1) * (2 * a1[k] - n[k]) for k in n)
    ps = min(1.0, 4 * math.exp(-max(abs(ta), abs(tb)) ** 2 / (2 * total)))
    counts = tuple((x, y, n[x, y], same[x, y], b1[x, y]) for x, y in _SIGN)
    return IsolationResult(total, S, se, z, p, p < alpha, mz(b1, 0), mz(a1, 1), counts, ps, ps < alpha)


def play(ask_a: Callable[[int], int], ask_b: Callable[[int], int], rounds: int = 2000,
         alpha: float = 1e-6, rng: Optional[Callable[[int], int]] = None) -> IsolationResult:
    """Play `rounds` rounds with two callables (in-process parties, agents behind an API, ...): ask_a(x) -> a and
    ask_b(y) -> b. `rng(2)` draws a bit; secrets.randbelow by default (the parties must not predict it)."""
    _rounds(rounds)
    _alpha(alpha)   # before the first round, not after the last
    if not callable(ask_a) or not callable(ask_b) or not (rng is None or callable(rng)):
        raise IsolationRefused("bad_argument", "ask_a, ask_b and rng are callables")
    draw = secrets.randbelow if rng is None else rng
    recs = []
    for _ in range(rounds):
        x, y = _bit(draw(2), "bit of the tester"), _bit(draw(2), "bit of the tester")
        recs.append((x, y, _bit(ask_a(x), "answer of A"), _bit(ask_b(y), "answer of B")))
    return chsh_statistic(recs, alpha)


def _is_batch(exe: str) -> bool:
    """A .bat/.cmd file as Windows reads the name: it drops the dots and spaces at the end ("x.bat." runs x.bat)."""
    return exe.rstrip(". ").lower().endswith((".bat", ".cmd"))


def _resolve(name: str) -> str:
    """An absolute path to an existing file as it is, else a bare name found by which_absolute; never a relative path,
    never the current folder; on Windows never a .bat/.cmd (cmd.exe would read the arguments as a shell)."""
    if _is_absolute(name):
        if not os.path.isfile(name):
            raise FileNotFoundError("%s: no such file" % name)
        exe = name
    else:
        found = which_absolute(name)   # a relative path is a ValueError there
        if found is None:
            raise FileNotFoundError("%s: not found on an absolute folder of PATH" % name)
        exe = found
    if os.name == "nt" and _is_batch(exe):
        raise ValueError("%s is a batch file: Windows would run it through cmd.exe" % exe)
    return exe


class _Job:
    """Windows: a job object that holds the party and every child it starts afterwards (no breakaway limit is set: a
    child cannot leave), so that close() stops them all (the equivalent of the POSIX process group). The job is made
    before the party starts, so one call alone lies between its start and the job. A process the party started
    before it entered the job (those instants) is outside it: shortcut: suspended start would close that gap, it needs
    CreateProcess by hand. So is a process it had another one start (WMI, the Task Scheduler, a service): not its
    child."""

    def __init__(self):
        import ctypes
        from ctypes import wintypes
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateJobObjectW.restype = wintypes.HANDLE
        k.CreateJobObjectW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR)
        k.AssignProcessToJobObject.restype = wintypes.BOOL
        k.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
        k.TerminateJobObject.restype = wintypes.BOOL
        k.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
        k.CloseHandle.restype = wintypes.BOOL
        k.CloseHandle.argtypes = (wintypes.HANDLE,)
        self.k, self.job, self.error = k, k.CreateJobObjectW(None, None), ctypes.get_last_error
        if not self.job:
            raise OSError(self.error(), "CreateJobObjectW failed")

    def take(self, p):
        """Put the program just started in the job, by the handle CreateProcess gave subprocess (all access: no
        OpenProcess). One that has already ended cannot enter a job and has nothing left to stop."""
        if not self.k.AssignProcessToJobObject(self.job, int(p._handle)):
            err = self.error()
            if p.poll() is None:
                raise OSError(err, "AssignProcessToJobObject failed: the party could not be put in a job object")

    def close(self):
        if self.job:
            self.k.TerminateJobObject(self.job, 1)
            self.k.CloseHandle(self.job)
            self.job = None


class _Party:
    """A program that reads one bit per line on stdin and writes one per line on stdout."""

    def __init__(self, argv: Sequence[str], env: Mapping[str, str], cwd: Optional[str], wrapper: Sequence[str]):
        front = [_resolve(wrapper[0]), *wrapper[1:]] if wrapper else []
        cmd = [*front, _resolve(argv[0]), *argv[1:]]
        # two lines at most wait to be read: a party that writes without end fills its pipe, not the tester's memory
        self.q: "queue.Queue[bytes]" = queue.Queue(2)
        self.t = threading.Thread(target=self._read, daemon=True)
        self.job = _Job() if os.name == "nt" else None   # the equivalent of the group, made before the program starts
        try:
            self.p = subprocess.Popen(  # nosec B603 - absolute paths from which_absolute, list argv, no shell
                cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=dict(env), cwd=cwd,
                shell=False, start_new_session=os.name != "nt")   # its own group: close() stops its children too
        except BaseException:
            if self.job is not None:
                self.job.close()
            raise
        try:
            if self.job is not None:
                self.job.take(self.p)
            self.t.start()
        except BaseException:
            if self.job is not None:
                self.job.close()   # whoever entered the job is stopped with it, and its handle is not left open
            self.p.kill()
            self.p.wait()
            raise

    def _read(self):
        try:
            while True:
                line = self.p.stdout.readline(8)   # an answer is 2 or 3 bytes; a longer line is refused below
                self.q.put(line)
                if not line:
                    return
        except (OSError, ValueError):
            self.q.put(b"")
        finally:
            self.p.stdout.close()   # here, by its only reader: from close() it would wait for whoever holds the pipe

    def send(self, bit: int, who: str):
        try:
            line = self.q.get_nowait()   # a line written before the bit of this round: an answer nobody asked for
        except queue.Empty:
            pass
        else:
            if line:
                raise IsolationRefused("bad_answer", who)
            raise IsolationRefused("exited", who)
        try:
            self.p.stdin.write(b"%d\n" % bit)
            self.p.stdin.flush()
        except (BrokenPipeError, OSError):
            raise IsolationRefused("exited", who) from None

    def finish(self, who: str):
        """After the last round: the input is closed, the party has 2 seconds to end and nothing more to say."""
        try:
            self.p.stdin.close()
        except OSError:
            pass
        try:
            line = self.q.get(timeout=2)
        except queue.Empty:
            line = b""   # silent and still running: no line, and close() stops it
        if line:
            raise IsolationRefused("bad_answer", who)

    def answer(self, timeout: float, who: str) -> int:
        try:
            line = self.q.get(timeout=timeout)
        except queue.Empty:
            raise IsolationRefused("timeout", who) from None
        if not line:
            raise IsolationRefused("exited", who)
        if line not in (b"0\n", b"1\n", b"0\r\n", b"1\r\n"):
            raise IsolationRefused("bad_answer", who)
        return line[0] - 48

    def close(self):
        try:
            self.p.stdin.close()
        except OSError:
            pass
        # the program and, on POSIX, every process of its group: a sandbox's child or a helper outlives the program
        # and holds the pipe. The group is named by the program's pid, not yet reaped unless it ended by itself.
        if os.name != "nt":
            try:
                os.killpg(self.p.pid, signal.SIGKILL)
            except OSError:
                pass
        elif self.job is not None:
            self.job.close()
        self.p.kill()
        self.p.wait()
        end = time.monotonic() + 2   # the reader ends at the end of file, once what it still holds is taken from it;
        while self.t.is_alive() and time.monotonic() < end:   # a process that left the group may still hold the pipe
            try:
                self.q.get(timeout=0.05)
            except queue.Empty:
                pass


def run_isolation_test(argv_a: Sequence[str], argv_b: Sequence[str], *, env: Mapping[str, str], rounds: int = 2000,
                  round_timeout: float = 5.0, alpha: float = 1e-6, cwd: Optional[str] = None,
                  wrapper_a: Sequence[str] = (), wrapper_b: Sequence[str] = ()) -> IsolationResult:
    """Run two programs side by side and play `rounds` rounds over their stdin/stdout. Programs are an absolute
    path or a bare name on an absolute PATH folder (no shell, no .bat/.cmd on Windows), with the environment `env` and
    nothing else. `wrapper_a`/`wrapper_b` put a program in front, such as a sandbox (["bwrap", "--ro-bind", "/", "/",
    ..., "--"]) or ["taskset", "-c", "0"]: the result says whether that isolation holds. Both parties get their bit
    before either answer is read. Both programs are stopped on return and on every refusal; on POSIX each runs in its
    own process group and the whole group is stopped (a process that leaves the group is not); on Windows each runs in
    a job object and the whole job is stopped (not a process started before the program entered the job, nor one it had
    WMI, the Task Scheduler or a service start)."""
    if not isinstance(env, Mapping) or not all(isinstance(v, (list, tuple)) for v in (argv_a, argv_b, wrapper_a, wrapper_b)):
        raise IsolationRefused("bad_argument", "argv and wrappers are lists of str, env is a mapping")
    for v in (*argv_a, *argv_b, *wrapper_a, *wrapper_b, *env, *env.values()):
        if not isinstance(v, str) or not _encodable(v):
            raise IsolationRefused("bad_argument", "argv, wrappers and env are encodable str")
    if not argv_a or not argv_b:
        raise IsolationRefused("bad_argument", "argv is a non-empty list of str")
    if isinstance(round_timeout, bool) or not isinstance(round_timeout, (int, float)) or not 0 < round_timeout <= 3600:
        raise IsolationRefused("bad_argument", "round_timeout is in (0, 3600] seconds")
    _rounds(rounds)
    _alpha(alpha)   # before a program is started, not after the last round
    pa = _Party(argv_a, env, cwd, wrapper_a)
    try:
        pb = _Party(argv_b, env, cwd, wrapper_b)
    except BaseException:
        pa.close()
        raise
    try:
        recs = []
        for _ in range(rounds):
            x, y = secrets.randbelow(2), secrets.randbelow(2)
            pa.send(x, "A")
            pb.send(y, "B")
            recs.append((x, y, pa.answer(round_timeout, "A"), pb.answer(round_timeout, "B")))
        pa.finish("A")
        pb.finish("B")
        return chsh_statistic(recs, alpha)
    finally:
        try:
            pa.close()
        finally:
            pb.close()
