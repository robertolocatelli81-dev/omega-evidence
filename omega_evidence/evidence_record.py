# Copyright 2026 Roberto Locatelli
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""
omega_evidence.evidence_record — evidence records of RFC 4998 (Evidence Record Syntax) in DER, on files (0.19.0).

    omega-evidence-record verify RECORD FILE... [--ca-file PEM] [--untrusted PEM]
    omega-evidence-record create RECORD FILE... --tsa URL [--hash NAME]
    omega-evidence-record renew  RECORD NEW [FILE...] --tsa URL [--hash NAME]

The format other archives write and read, for any file; `preservation.py` keeps its own JSON record over packs. The rule
("Evidence records") and the code are those of the common core, `_nucleo/evidence_record.py` and `_nucleo/rfc3161.py`; here
are the files, the TSA and the receipt.

`verify` prints a receipt whose `outcome` is `verified` (exit 0), `violated` (exit 1: something is proven wrong, `violations`
says what) or `not_established` (exit 77: nothing proven wrong, something not proven, `missing` says what; without
`--ca-file` it is at best this, for no certificate taken from a record is trust). `renew` without `--hash` time-stamps the
last time-stamp again and needs no file; with `--hash` it hashes the files again with that hash, over every earlier
time-stamp, for when the old hash ages. Both write a new file, never over one that is there, and never a record that is
`violated`. Exit 74: the receipt was not written; 2: usage."""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import stat
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Sequence

from . import timestamp
from ._nucleo import evidence_record as core
from ._nucleo import rfc3161
from ._nucleo.files import ReadRefused, read_regular
from .verifier import EX_IOERR, CliParser, write_receipt

CERTIFICATES_MAX_BYTES = 16 << 20
VERDICTS = {"verified": ("PASS", 0), "violated": ("FAIL", 1), "not_established": ("NOT_ASSESSED", 77)}


class NotCreated(Exception):
    """No record was made. `violated`: because the record to renew, or its files, are proven wrong"""

    def __init__(self, why: str, violated: bool = False):
        super().__init__(why)
        self.violated = violated


def digest_of_file(path: str) -> Callable[[str], bytes]:
    """The digests of a regular file, read in pieces, each hash once; OSError when it cannot be read"""
    known: Dict[str, bytes] = {}

    def digest(name: str) -> bytes:
        if name not in known:
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
            with os.fdopen(os.open(path, flags), "rb") as f:
                if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                    raise OSError("not a regular file")   # a FIFO would wait for ever
                h = hashlib.new(name)
                for piece in iter(lambda: f.read(1 << 20), b""):
                    h.update(piece)
            known[name] = h.digest()
        return known[name]
    return digest


def _iso(microseconds: int) -> str:
    return (datetime.datetime(1970, 1, 1) + datetime.timedelta(microseconds=microseconds)).isoformat() + "Z"


def _time(t) -> Optional[Dict[str, Any]]:
    """genTime and, when the token states its accuracy, the end of the interval"""
    return t and {"gen_time": _iso(t.gen_time), "not_after": None if t.latest is None else _iso(t.latest)}


def verify(record: bytes, files: Sequence[str], ca_file: Optional[str] = None, untrusted: Optional[str] = None,
           now: Optional[int] = None, timeout: int = 15) -> Dict[str, Any]:
    """The receipt of the evidence record `record` (DER) for `files`, at `now` (seconds since 1970, else the clock's).
    `ca_file`: PEM of the TSA roots the caller trusts; `untrusted`: PEM to build a path with, never trust. OSError when a
    file cannot be read: no outcome is then known."""
    anchors = None if ca_file is None else read_regular(ca_file, CERTIFICATES_MAX_BYTES)
    more = b"" if untrusted is None else read_regular(untrusted, CERTIFICATES_MAX_BYTES)
    check = rfc3161.token_check(anchors, env=dict(os.environ), timeout=timeout, untrusted=more)
    got = core.verify_record(record, [digest_of_file(p) for p in files], check, int(time.time()) if now is None else now)

    def named(rows):
        return [dict(zip(("reason", "where", "detail"), r)) for r in rows]
    not_run = any(s["token"] and s["token"][1] == "not_run" for s in got["stamps"])
    what = timestamp.openssl_missing(timestamp._openssl_exe()) if not_run else None
    return {"type": "rfc4998-evidence-record", "outcome": got["outcome"], "verdict": VERDICTS[got["outcome"]][0],
            "existed": _time(got["time"]), "violations": named(got["violations"]), "missing": named(got["missing"]),
            "remarks": named(got["remarks"]), "files": len(files), "other_hashes": got["other_hashes"],
            "time_stamps": [{"chain": s["chain"], "stamp": s["stamp"], "hash": s["hash"], "claims": _time(s["time"]),
                             "checked_at": None if s["checked_at"] is None else _iso(s["checked_at"] * 10 ** 6),
                             "outcome": s["token"] and s["token"][0], "reason": s["token"] and (s["token"][1] or None)}
                            for s in got["stamps"]],
            **({"to_install": what} if what else {}),   # 0.20.0
            "honest_scope": "The record tells when the files existed, not who made them. Revocation of the TSA certificates "
                            "is not checked."}


def add_time_stamp(record: Optional[bytes], files: Sequence[str], tsa_url: str, hash_name: Optional[str] = None,
                   timeout: int = 20, before_asking: Callable[[], None] = lambda: None) -> bytes:
    """A new record over `files` (`record` None), or `record` with one more time-stamp of `tsa_url`: over the last one when
    `hash_name` is None, else over the files and every earlier one with that hash. NotCreated otherwise. `before_asking` is
    called when nothing is left but to ask the TSA; what it raises ends the work."""
    objects = [digest_of_file(p) for p in files]
    try:
        name, imprint = core.next_imprint(record, objects, hash_name)
    except ValueError as e:
        raise NotCreated(str(e), isinstance(e, core.RecordRefused) and e.reason in core.MALFORMED) from None

    def no_violation(der: bytes, at: int) -> None:
        got = core.verify_record(der, objects, rfc3161.token_check(None, env=dict(os.environ), timeout=timeout), at)
        if got["violations"]:
            raise NotCreated("the record is violated: " + ", ".join("%s (%s)" % v[:2] for v in got["violations"]), True)
    now = int(time.time())
    if record is not None:   # before the TSA is asked
        no_violation(record, now)
    before_asking()
    got = timestamp.stamp(imprint.hex(), tsa_url, timeout, hash_name=name)
    if not got["anchored"]:
        raise NotCreated(got["note"])
    try:
        out = core.append_stamp(record, objects, hash_name, rfc3161.token_of(base64.b64decode(got["tsr_b64"])))
    except ValueError as e:
        raise NotCreated(str(e)) from None
    no_violation(out, now)
    return out


def _write_new(path: str, data: bytes) -> None:
    """A file that was not there, whole or not at all"""
    f = open(path, "xb")
    try:
        with f:
            f.write(data)
    except OSError:
        os.unlink(path)
        raise


def _parser() -> CliParser:
    p = CliParser(allow_abbrev=False, prog="omega-evidence-record", description="Evidence records of RFC 4998, in DER.")
    sub = p.add_subparsers(dest="command", required=True)
    v = sub.add_parser("verify", allow_abbrev=False, help="check a record on the files it is of")
    v.add_argument("record")
    v.add_argument("files", nargs="+", metavar="FILE")
    v.add_argument("--ca-file", help="PEM of the TSA roots you trust")   # classe-ok: C19 a file not read is exit 77, tested
    v.add_argument("--untrusted", help="PEM of certificates to build a path with; never trusted")
    c = sub.add_parser("create", allow_abbrev=False, help="a new record over one file or a group")
    c.add_argument("record")
    c.add_argument("files", nargs="+", metavar="FILE")
    c.add_argument("--hash", choices=core.NEW_HASHES, default="sha256")
    r = sub.add_parser("renew", allow_abbrev=False, help="the record with one more time-stamp, in a new file")
    r.add_argument("record")
    r.add_argument("new")
    r.add_argument("files", nargs="*", metavar="FILE")
    r.add_argument("--hash", choices=core.NEW_HASHES, help="hash the files again with this one (they are then needed)")
    for q in (c, r):
        q.add_argument("--tsa", required=True, help="URL of the time-stamping authority (RFC 3161 over HTTP)")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    p = _parser()
    p.refuse_keys(raw)
    if "" in raw or "--" in raw or any(x.startswith("--") and x.endswith("=") for x in raw):   # an unset variable is no name
        p.error("an empty argument, or --")
    a = p.parse_args(raw)
    if a.command == "renew" and bool(a.files) != (a.hash is not None):
        p.error("--hash and the files go together: both to hash the files again, neither to renew the last time-stamp")
    out = a.record if a.command == "create" else getattr(a, "new", None)
    if out is not None and os.path.lexists(out):
        p.error("the file to write is already there")
    try:
        if a.command == "verify":
            receipt = verify(read_regular(a.record, core.MAX_RECORD + 1), a.files, a.ca_file, a.untrusted)
            code = VERDICTS[receipt["outcome"]][1]
        else:
            old = None if a.command == "create" else read_regular(a.record, core.MAX_RECORD + 1)

            def can_be_written() -> None:   # no time-stamp is asked for a record that then has no place
                _write_new(out, b"")
                os.unlink(out)
            der = add_time_stamp(old, a.files, a.tsa, a.hash, before_asking=can_be_written)
            _write_new(out, der)
            last = core.read_record(der).chains[-1][-1]
            receipt, code = {"type": "rfc4998-evidence-record", "written": True, "bytes": len(der),
                             "sha256": hashlib.sha256(der).hexdigest(), "claims": _time(last.time),
                             "note": "the time-stamp is not verified against a trusted root: use verify --ca-file"}, 0
    except NotCreated as e:
        receipt, code = {"type": "rfc4998-evidence-record", "written": False, "reason": str(e)}, 1 if e.violated else 77
    except Exception as e:  # noqa: BLE001 - a file not read, or a fault here: never a finding about the record
        why = os.strerror(e.errno) if isinstance(getattr(e, "errno", None), int) else str(e)
        if isinstance(e, ReadRefused):   # "<path>: <why>": the path stays out of a receipt, as for a file that is not there
            why = why.rpartition(": ")[2]
        no = {"verdict": "NOT_ASSESSED", "outcome": "not_established"} if a.command == "verify" else {"written": False}
        receipt, code = {"type": "rfc4998-evidence-record", **no, "reason": "%s: %s" % (type(e).__name__, why)}, 77
    return code if write_receipt(json.dumps(receipt, indent=1) + "\n") else EX_IOERR


if __name__ == "__main__":
    raise SystemExit(main())
