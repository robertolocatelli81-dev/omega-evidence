# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""A window of time for a document, and the renewal that keeps its upper bound readable when algorithms age.

Rule "A window of time and its renewal" in README.md (0.6.0), format omega-renewal/1.

`time_window`: a beacon pulse named in a document says "not written before"; a time-stamp over it says "not written
after"; together they are a window. `verify_renewal`: a list of time-stamps over the same data, each one made while
the algorithms of the one before were still allowed and covering it, after the procedure of RFC 4998 (Evidence
Record Syntax, Proposed Standard, August 2007, read on 2026-12-18), section 5.2, in its stronger form: every renewal
hashes the data again (the "Hash-Tree Renewal"), so a new link may also change the hash function; a renewal uses a
hash of 384 bits or more (ETSI TS 119 312 V2.1.1, clause 5.2.2, for archiving over 20 years). The container is
JSON, not the ASN.1 of RFC 4998: this module does not read or write an EvidenceRecord (evidence_record.py does).

The module does no cryptography but hashing and reads no clock, file or network: the caller gives the data's
digests, the time of the check, and a function that verifies one time-stamp token and says when it was made and on
which algorithms it rests. Closed: what the rule does not allow is RenewalRefused with a reason of REASONS."""
import base64
import binascii

from .canonical import canonical_json_sorted_ascii
from .jsonio import JsonRefused, json_loads_strict
from .registry import DEFAULT, DEPRECATED, DISALLOWED, NOT_AFTER, RegistryRefused

FORMAT = "omega-renewal/1"
REASONS = ("json", "shape", "unknown_key", "missing_key", "wrong_type", "format", "registry", "hash", "kind",
           "token", "digest", "bad_stamp", "algorithm", "time", "order", "future", "renewed_too_late", "expired",
           "empty_window", "too_many_links")
KEYS, LINK_KEYS = ("format", "links", "registry"), ("hash", "kind", "token")
MAX_LINKS, MAX_TOKEN, MAX_TIME = 64, 65536, 253402300799          # 9999-12-31T23:59:59Z
DOMAIN = b"omega-renewal/1\x00"


class RenewalRefused(ValueError):
    def __init__(self, reason: str, where: str):
        assert reason in REASONS, reason
        super().__init__("%s: %s" % (reason, where))     # a field or a position, never a value of the input
        self.reason = reason


def _seconds(value, reason, where):
    if type(value) is not int or not 0 <= value <= MAX_TIME:
        raise RenewalRefused(reason, where)
    return value


def time_window(not_before: int, not_after: int) -> dict:
    """The window [not_before, not_after] in seconds since 1970 (UTC); a lower bound above the upper one is
    `empty_window`: one of the two proofs is wrong, and none of the two is believed."""
    _seconds(not_before, "time", "not_before")
    _seconds(not_after, "time", "not_after")
    if not_before > not_after:
        raise RenewalRefused("empty_window", "not_before is after not_after")
    return {"not_before": not_before, "not_after": not_after, "width": not_after - not_before}


def _closed(obj, keys, where):
    if type(obj) is not dict:
        raise RenewalRefused("wrong_type", where)
    for k in obj:
        if k not in keys:
            raise RenewalRefused("unknown_key", where)
    for k in keys:
        if k not in obj:
            raise RenewalRefused("missing_key", where + "." + k)


def _links(text, registry):
    """[(hash name, kind, token bytes)] of a document of this format, every level closed."""
    if type(text) is not str:
        raise RenewalRefused("wrong_type", "document")
    try:
        doc = json_loads_strict(text)
    except (JsonRefused, ValueError, RecursionError):
        raise RenewalRefused("json", "document") from None
    _closed(doc, KEYS, "document")
    if doc["format"] != FORMAT:
        raise RenewalRefused("format", "document.format")
    if not registry.reads(doc["registry"]):
        raise RenewalRefused("registry", "document.registry")
    if type(doc["links"]) is not list or not doc["links"]:
        raise RenewalRefused("shape", "document.links")
    if len(doc["links"]) > MAX_LINKS:
        raise RenewalRefused("too_many_links", "document.links")
    out = []
    for n, link in enumerate(doc["links"]):
        where = "links[%d]" % n
        _closed(link, LINK_KEYS, where)
        _hash(registry, link["hash"], where + ".hash")
        _kind(registry, link["kind"], where + ".kind")
        out.append((link["hash"], link["kind"], _token(link["token"], where + ".token")))
    return out


def _hash(registry, name, where):
    try:
        return registry.hash_function(name)
    except RegistryRefused:
        raise RenewalRefused("hash", where) from None


def _kind(registry, kind, where):
    try:
        role = registry.time_source_role(kind)
    except RegistryRefused:
        raise RenewalRefused("kind", where) from None
    if role != NOT_AFTER:
        raise RenewalRefused("kind", where)


def _token(text, where):
    if type(text) is not str:
        raise RenewalRefused("wrong_type", where)
    try:
        raw = base64.b64decode(text.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        raise RenewalRefused("token", where) from None
    if not 1 <= len(raw) <= MAX_TOKEN or base64.b64encode(raw).decode("ascii") != text:   # one text for each value
        raise RenewalRefused("token", where)
    return raw


def _digest(digest_of, registry, name, where):
    new, size = _hash(registry, name, where)
    d = digest_of(name)
    if type(d) is not bytes or len(d) != size:
        raise RenewalRefused("digest", where)
    return new, d


def _imprint(digest_of, registry, name, earlier, where):
    """What link number len(earlier) stamps. The first: the digest of the data, as an ordinary time-stamp does. The
    others: H(domain || H(data) || H(every earlier token, each after its length on 8 bytes)), with H of this link."""
    new, d = _digest(digest_of, registry, name, where)
    if not earlier:
        return d
    if not registry.long_term_hash(name):          # a renewal is made to last: SHA-384 or longer
        raise RenewalRefused("hash", where)
    before = b"".join(len(t).to_bytes(8, "big") + t for t in earlier)
    return new(DOMAIN + d + new(before).digest()).digest()


def digest_of_bytes(data: bytes, registry=DEFAULT):
    """The `digest_of` of data held in memory."""
    if type(data) is not bytes:
        raise RenewalRefused("wrong_type", "data")
    return lambda name: registry.hash_function(name)[0](data).digest()


def next_imprint(text, digest_of, hash_name: str, registry=DEFAULT) -> bytes:
    """The bytes the next time-stamp must cover, with `hash_name`; `text` is the document so far, or None for the
    first link."""
    earlier = [] if text is None else [t for _, _, t in _links(text, registry)]
    if len(earlier) >= MAX_LINKS:
        raise RenewalRefused("too_many_links", "document.links")
    return _imprint(digest_of, registry, hash_name, earlier, "hash_name")


def append_link(text, hash_name: str, kind: str, token: bytes, registry=DEFAULT) -> str:
    """The document with one more link. It does not verify the token: verify_renewal does, on the whole document."""
    old = [] if text is None else _links(text, registry)
    if len(old) >= MAX_LINKS:
        raise RenewalRefused("too_many_links", "document.links")
    _hash(registry, hash_name, "hash_name")
    if old and not registry.long_term_hash(hash_name):
        raise RenewalRefused("hash", "hash_name")
    _kind(registry, kind, "kind")
    if type(token) is not bytes or not 1 <= len(token) <= MAX_TOKEN:
        raise RenewalRefused("token", "token")
    links = [{"hash": h, "kind": k, "token": base64.b64encode(t).decode("ascii")}
             for h, k, t in old + [(hash_name, kind, token)]]
    doc = {"format": FORMAT, "registry": registry.version, "links": links}
    return canonical_json_sorted_ascii(doc).decode("ascii")


def _year(seconds: int) -> int:
    """The UTC year of `seconds` (0 to MAX_TIME), by arithmetic: time.gmtime of Windows stops at the year 3000."""
    z = seconds // 86400 + 719468                     # days from 0000-03-01 (H. Hinnant, "civil_from_days")
    era, doe = divmod(z, 146097)
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    return era * 400 + yoe + (1 if (5 * doy + 2) // 153 >= 10 else 0)   # January and February: the next year


def verify_renewal(text, digest_of, check_stamp, now: int, registry=DEFAULT) -> dict:
    """The upper bound in time that the document proves for the data, at the time `now`.

    `digest_of(hash name)` gives the digest of the data. `check_stamp(kind, token, hash name, imprint)` verifies one
    token over `imprint` and returns (time in seconds, names of the signature algorithms it rests on: the token's
    signature and every certificate up to the anchor), or None when the token does not hold. Each link must have
    been covered by the next one in a year in which none of its algorithms was disallowed, and the last one must
    not be disallowed in the year of `now`."""
    _seconds(now, "time", "now")
    links = _links(text, registry)
    times, algorithms, earlier = [], [], []
    for n, (name, kind, token) in enumerate(links):
        where = "links[%d]" % n
        imprint = _imprint(digest_of, registry, name, earlier, where + ".hash")
        answer = check_stamp(kind, token, name, imprint)
        if type(answer) is not tuple or len(answer) != 2 or type(answer[1]) is not tuple or not answer[1]:
            raise RenewalRefused("bad_stamp", where)
        when = _seconds(answer[0], "time", where)
        for a in answer[1]:
            try:
                registry.allowed_until(a)
            except RegistryRefused:
                raise RenewalRefused("algorithm", where) from None
        if times and when < times[-1]:
            raise RenewalRefused("order", where)
        if when > now:
            raise RenewalRefused("future", where)
        times.append(when)
        algorithms.append(answer[1])
        earlier.append(token)
    for n, algs in enumerate(algorithms):
        last = n == len(algorithms) - 1
        year = _year(now if last else times[n + 1])
        if any(registry.signature_status(a, year) == DISALLOWED for a in algs):
            raise RenewalRefused("expired" if last else "renewed_too_late", "links[%d]" % n)
    ends = [registry.allowed_until(a) for a in algorithms[-1]]
    ends = [e for e in ends if e is not None]
    return {"not_after": times[0], "links": len(links), "last_stamp": times[-1],
            "renew_by": min(ends) if ends else None,
            "deprecated": sorted({a for a in algorithms[-1]
                                  if registry.signature_status(a, _year(now)) == DEPRECATED})}
