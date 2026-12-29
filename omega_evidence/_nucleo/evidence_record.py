# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""An EvidenceRecord of RFC 4998, in DER: read, verified, and built one Archive Timestamp at a time (0.11.0).

Rule "Evidence records" in README.md. RFC 4998 (Evidence Record Syntax, Proposed Standard, August 2007) with its one
erratum, 7411 (Reported), read on 2026-12-29. `read_record` takes the structure alone, closed. `verify_record` follows
sections 4.3 and 5.3 and answers `verified`, `violated` or `not_established`: a contradiction found is never hidden by
a proof that is missing, and a proof that is missing is never an acceptance. Each time-stamp goes to a function of the
caller, such as the one `rfc3161.token_check` makes. A certificate or a hint inside the record is never trust."""
import hashlib
from typing import Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple

from . import openssl as _o
from .registry import key_size_until
from .rfc3161 import HASHES, NOT_ESTABLISHED, OIDS as _OIDS, VERIFIED, VIOLATED, Check, day_of as _day, reply_of as _reply

MAX_RECORD = 16 << 20   # octets
MAX_STAMPS = 64         # Archive Timestamps of a record: each one is some runs of openssl
MAX_LISTS = 64          # lists of a reduced hash tree: 2^64 leaves of a binary one
# what read_record refuses. MALFORMED: read, and not what RFC 4998 defines. UNREAD: not read here, which proves nothing
# (the RFC asks DER of the chains it hashes, not of the record, and no bound of this module is the RFC's)
MALFORMED = ("shape", "algorithm", "hash_tree")
UNREAD = ("size", "not_der", "version", "too_many")
VIOLATIONS = MALFORMED + ("chain_hash", "imprint_algorithm", "root", "object", "time_stamp_renewal", "hash_tree_renewal",
                             "order", "token")
MISSING = UNREAD + ("no_object", "digest_not_given", "hash_unknown", "hash_weak", "hash_day", "time_stamp_not_read",
                    "future", "token", "token_at_gen_time")
REMARKS = ("digest_algorithms", "list_order", "renewal_sorted", "crypto_infos", "encryption_info", "attributes")

NEW_HASHES = tuple(n for n in _OIDS if n != "sha224")   # for an Archive Timestamp made now
Digest = Callable[[str], Optional[bytes]]   # hashlib's name -> the digest of one data object, None when not known


class RecordRefused(ValueError):
    """Not an EvidenceRecord this module reads: `reason` is one of MALFORMED or UNREAD."""

    def __init__(self, reason: str, where: str):
        assert reason in MALFORMED + UNREAD, reason
        super().__init__("%s: %s" % (reason, where))   # a field or a position, never a value of the input
        self.reason, self.where = reason, where


class Stamp(NamedTuple):
    """One ArchiveTimeStamp. `algorithm`: of its digestAlgorithm, else of the time-stamp's imprint; None: not read"""
    declared: Optional[str]
    algorithm: Optional[str]
    attributes: Tuple[str, ...]
    lists: Tuple[Tuple[bytes, ...], ...]   # reducedHashtree; empty when absent
    token: bytes                            # timeStamp, the whole ContentInfo
    imprint: Optional[Tuple[str, bytes]]
    time: Optional[_o.TokenTime]


class Record(NamedTuple):
    digest_algorithms: Tuple[str, ...]
    crypto_infos: Tuple[str, ...]          # the attribute types; their values are not read
    encryption_info: Optional[str]
    chains: Tuple[Tuple[Stamp, ...], ...]
    encoded: Tuple[bytes, ...]             # each ArchiveTimeStampChain as it is in the record
    head: Tuple[bytes, bytes]              # as they are: the elements of digestAlgorithms; cryptoInfos and encryptionInfo


def _items(buf: bytes, where: str) -> List[Tuple[int, bytes]]:
    try:
        return _o._der_items(buf)
    except _o._Bound:
        raise RecordRefused("too_many", where) from None
    except ValueError:
        raise RecordRefused("not_der", where) from None


def _seq(item: Tuple[int, bytes], where: str, tag: int = 0x30) -> List[Tuple[int, bytes]]:
    """The elements of a constructed value of this tag, one at least"""
    if item[0] != tag:
        raise RecordRefused("shape", where)
    out = _items(item[1], where)
    if not out:
        raise RecordRefused("shape", where)
    return out


def _identifier(item: Tuple[int, bytes], where: str) -> str:
    if item[0] != 0x06:
        raise RecordRefused("shape", where)
    try:
        return _o._oid(item[1])
    except _o._Bound:
        raise RecordRefused("too_many", where) from None
    except ValueError:
        raise RecordRefused("not_der", where) from None


def _algorithm(item: Tuple[int, bytes], where: str, tag: int = 0x30) -> str:
    oid, *params = _seq(item, where, tag)
    name = _identifier(oid, where)
    if len(params) > 1 or name in HASHES and params not in ([], [(0x05, b"")]):   # RFC 5754 2: absent, NULL also read
        raise RecordRefused("algorithm", where)
    return name


def _attributes(items: List[Tuple[int, bytes]], where: str) -> Tuple[str, ...]:
    """The types of a list of Attribute (RFC 5652 5.3), their values left as they are"""
    out = []
    for item in items:
        parts = _seq(item, where)
        if len(parts) != 2 or parts[1][0] != 0x31:
            raise RecordRefused("shape", where)
        out.append(_identifier(parts[0], where))
        _set_order(_items(parts[1][1], where), where)
    return tuple(out)


def _set_order(items: List[Tuple[int, bytes]], where: str) -> None:
    enc = [_o._tlv(t, v) for t, v in items]
    if enc != sorted(enc):   # X.690 11.6, a SET OF in DER
        raise RecordRefused("not_der", where)


def _stamp(item: Tuple[int, bytes], where: str) -> Stamp:
    *optional, last = _seq(item, where)
    tags = [t for t, _ in optional]
    if tags != sorted(set(tags)) or not set(tags) <= {0xA0, 0xA1, 0xA2}:
        raise RecordRefused("shape", where)
    fields = dict(optional)
    declared = _algorithm((0xA0, fields[0xA0]), where + ".digestAlgorithm", 0xA0) if 0xA0 in fields else None
    attributes: Tuple[str, ...] = ()
    if 0xA1 in fields:
        items = _seq((0xA1, fields[0xA1]), where + ".attributes", 0xA1)
        _set_order(items, where + ".attributes")
        attributes = _attributes(items, where + ".attributes")
    content = _seq(last, where + ".timeStamp")
    if len(content) != 2 or content[1][0] != 0xA0 or len(_items(content[1][1], where + ".timeStamp")) != 1:
        raise RecordRefused("shape", where + ".timeStamp")
    _identifier(content[0], where + ".timeStamp")
    token = _o._tlv(*last)
    imprint = time = None
    try:
        imprint, time = _o.token_imprint(_reply(token)), _o.token_time(_reply(token))
    except _o.TokenTimeRefused:   # another kind of time-stamp (RFC 4998 4.1 allows it), or a CMS not in DER
        imprint = None
    algorithm = declared or (imprint[0] if imprint else None)
    lists = []
    if 0xA2 in fields:
        where += ".reducedHashtree"
        partial = _seq((0xA2, fields[0xA2]), where, 0xA2)
        if len(partial) > MAX_LISTS:
            raise RecordRefused("too_many", where)
        size = hashlib.new(HASHES[algorithm]).digest_size if algorithm in HASHES else None
        for one in partial:
            values = _seq(one, where)
            if any(t != 0x04 or not v or size not in (None, len(v)) for t, v in values):
                raise RecordRefused("hash_tree", where)   # 4.2: "the complete output from the hash algorithm"
            lists.append(tuple(v for _, v in values))
    return Stamp(declared, algorithm, attributes, tuple(lists), token, imprint, time)


def read_record(der: bytes) -> Record:
    """The EvidenceRecord of `der` (RFC 4998 3.1), or RecordRefused. Nothing in it is verified yet."""
    der = bytes(memoryview(der))
    if len(der) > MAX_RECORD:
        raise RecordRefused("size", "EvidenceRecord")
    top = _items(der, "EvidenceRecord")
    if len(top) != 1:
        raise RecordRefused("shape", "EvidenceRecord")
    fields = _seq(top[0], "EvidenceRecord")
    tags = [t for t, _ in fields]
    if tags[0] == 0x02 and fields[0][1] != b"\x01":   # first: the fields of another version are not a wrong shape
        raise RecordRefused("version", "version")
    if tags[0] != 0x02 or tags[1:2] != [0x30] or tags[-1] != 0x30 or tags[2:-1] not in ([], [0xA0], [0xA1], [0xA0, 0xA1]) \
            or len(tags) < 3:
        raise RecordRefused("shape", "EvidenceRecord")
    algorithms = tuple(_algorithm(a, "digestAlgorithms") for a in _seq(fields[1], "digestAlgorithms"))
    middle = dict(fields[2:-1])
    infos = _attributes(_seq((0xA0, middle[0xA0]), "cryptoInfos", 0xA0), "cryptoInfos") if 0xA0 in middle else ()
    encryption = None
    if 0xA1 in middle:
        parts = _seq((0xA1, middle[0xA1]), "encryptionInfo", 0xA1)
        if len(parts) != 2:
            raise RecordRefused("shape", "encryptionInfo")
        encryption = _identifier(parts[0], "encryptionInfo")
    chains, encoded, count = [], [], 0
    for c, chain in enumerate(_seq(fields[-1], "archiveTimeStampSequence")):
        items = _seq(chain, "chain[%d]" % c)
        count += len(items)
        if count > MAX_STAMPS:
            raise RecordRefused("too_many", "chain[%d]" % c)
        chains.append(tuple(_stamp(s, "chain[%d].stamp[%d]" % (c, n)) for n, s in enumerate(items)))
        encoded.append(_o._tlv(*chain))
    head = fields[1][1], b"".join(_o._tlv(t, v) for t, v in fields[2:-1])
    return Record(algorithms, infos, encryption, tuple(chains), tuple(encoded), head)


def _root(lists: Sequence[Sequence[bytes]], new: Callable) -> bytes:
    """RFC 4998 4.3, step 3. A first list of one value is that value: a group of one document is not hashed again (4.2,
    steps 3 and 5.2, step 5; so the records of EU DSS and Bouncy Castle)."""
    value: Tuple[bytes, ...] = ()
    for one in lists:
        members = sorted(tuple(one) + value)
        value = (members[0] if len(members) == 1 else new(b"".join(members)).digest(),)
    return value[0]


def _renewed(new: Callable, digest: bytes, earlier: bytes) -> Tuple[bytes, bytes]:
    """What a Hash-Tree Renewal covers for one data object: H(h || ha), 5.2 step 4 as written, and the same in binary
    order, erratum 7411 (Reported) and Figure 4"""
    return new(digest + earlier).digest(), new(b"".join(sorted((digest, earlier)))).digest()


def digest_of_bytes(data: bytes) -> Digest:
    """The Digest of a data object held in memory"""
    return lambda name: hashlib.new(name, data).digest()


def _object_digest(digest_of: Digest, name: str) -> Optional[bytes]:
    d = digest_of(name)
    if d is not None and (type(d) is not bytes or len(d) != hashlib.new(name).digest_size):
        raise TypeError("a digest is bytes of the length of its hash, or None")
    return d


def verify_record(der: bytes, objects: Sequence[Digest], check_token: Check, now: int) -> Dict:
    """Verify the EvidenceRecord `der` for the data objects `objects` at the time `now` (seconds since 1970, UTC).

    `check_token(token, hash name, imprint, at)` verifies one time-stamp (a ContentInfo) over `imprint` as of the time
    `at` and answers (VERIFIED | VIOLATED | NOT_ESTABLISHED, a word on why). The answer is a dict: `outcome`;
    `violations` and `missing`, lists of (reason, where, detail), reasons of VIOLATIONS and MISSING; `remarks` (REMARKS),
    what the record holds that decides nothing here; `time`, the TokenTime of the first time-stamp when `outcome` is
    `verified`, else None; `other_hashes`, the values of the first list that belong to none of `objects` (4.3: other data
    objects of the group, or of the tree); `stamps`, one entry for each Archive Timestamp."""
    if type(now) is not int or not 0 <= now <= 253402300799:
        raise ValueError("now is whole seconds since 1970, up to the year 9999")
    out: Dict = {"outcome": NOT_ESTABLISHED, "violations": [], "missing": [], "remarks": [], "time": None,
                 "other_hashes": None, "stamps": []}
    try:
        record = read_record(der)
    except RecordRefused as e:
        proven = e.reason in MALFORMED
        out["violations" if proven else "missing"].append((e.reason, e.where, ""))
        out["outcome"] = VIOLATED if proven else NOT_ESTABLISHED
        return out

    def note(kind: str, reason: str, where: str, detail: str = "") -> None:
        out[kind].append((reason, where, detail))
    used = {s.algorithm for chain in record.chains for s in chain if s.algorithm}
    if len(set(record.digest_algorithms)) != len(record.digest_algorithms) or set(record.digest_algorithms) != used:
        note("remarks", "digest_algorithms", "digestAlgorithms")   # under no signature, and no step of 4.3 or 5.3 reads it
    if record.crypto_infos:
        note("remarks", "crypto_infos", "cryptoInfos", ", ".join(record.crypto_infos))
    if record.encryption_info:
        note("remarks", "encryption_info", "encryptionInfo", record.encryption_info)
    if not objects:
        note("missing", "no_object", "objects")

    flat = [(c, n, s) for c, chain in enumerate(record.chains) for n, s in enumerate(chain)]
    bound = []   # for each: its hashes were computed, and hold
    for c, n, s in flat:
        where = "chain[%d].stamp[%d]" % (c, n)
        before = len(out["violations"]) + len(out["missing"])
        if s.attributes:
            note("remarks", "attributes", where, ", ".join(s.attributes))
        if any(list(one) != sorted(one) for one in s.lists):
            note("remarks", "list_order", where)   # 4.2 step 2 stores them in order; 4.3 step 3 puts them in order
        if s.imprint is None:
            note("missing", "time_stamp_not_read", where)
        elif s.declared and s.declared != s.imprint[0]:
            note("violations", "imprint_algorithm", where)
        first = record.chains[c][0].algorithm
        if s.algorithm and first and s.algorithm != first:
            note("violations", "chain_hash", where)
        if s.algorithm is not None and s.algorithm not in HASHES:
            weak = _o.WEAK_DIGESTS.get(s.algorithm)   # classe-ok: C100 HASHES decides, this names it
            note("missing", "hash_weak" if weak else "hash_unknown", where, weak or s.algorithm)
        if s.algorithm in HASHES:
            name = HASHES[s.algorithm]

            def new(data: bytes, name: str = name):
                return hashlib.new(name, data)
            if s.lists and s.imprint and _root(s.lists, new) != s.imprint[1]:
                note("violations", "root", where)
            # without a tree the imprint is the one hash covered (4.1)
            covered = s.lists[0] if s.lists else (s.imprint[1],) if s.imprint else None
            if covered is not None and n:
                if new(record.chains[c][n - 1].token).digest() not in covered:
                    note("violations", "time_stamp_renewal", where)
            elif covered is not None:
                earlier = new(_o._tlv(0x30, b"".join(record.encoded[:c]))).digest() if c else None
                found = set()
                for k, digest_of in enumerate(objects):
                    d = _object_digest(digest_of, name)
                    if d is None:
                        note("missing", "digest_not_given", where, "object %d, %s" % (k, name))
                        continue
                    plain, in_order = _renewed(new, d, earlier) if earlier else (d, d)
                    if plain not in covered and in_order in covered:
                        note("remarks", "renewal_sorted", where, "object %d" % k)
                        plain = in_order
                    if plain in covered:
                        found.add(plain)
                    else:
                        note("violations", "hash_tree_renewal" if c else "object", where, "object %d" % k)
                if c == 0:
                    out["other_hashes"] = sum(v not in found for v in covered)
        bound.append(len(out["violations"]) + len(out["missing"]) == before and (n > 0 or bool(objects)))

    # 5.3: each time-stamp is valid at the time of the next one, the last one now. The time of a stamp that is not itself
    # established, or that does not hold the one before it, says nothing: the one before is then checked now
    known: List[Optional[int]] = [None] * len(flat)   # the time, in seconds, a stamp proves for the one before it
    for i in range(len(flat) - 1, -1, -1):
        c, n, s = flat[i]
        where = "chain[%d].stamp[%d]" % (c, n)
        entry = {"chain": c, "stamp": n, "hash": HASHES.get(s.algorithm or "", s.algorithm), "time": s.time,
                 "checked_at": None, "token": None}
        out["stamps"].insert(0, entry)
        if s.imprint is None or s.time is None:
            continue
        gen = s.time.gen_time // 10 ** 6
        later = flat[i + 1][2].time if i + 1 < len(flat) else None
        if later is not None and later.gen_time < s.time.gen_time:
            note("violations", "order", where)   # 5.1: "MUST be ordered ascending by time of timestamp"
        if s.imprint[0] not in HASHES:
            entry["token"] = (NOT_ESTABLISHED, "hash")   # said above
            continue
        at = known[i + 1] if i + 1 < len(flat) and known[i + 1] is not None else now
        verdict, why = check_token(s.token, HASHES[s.imprint[0]], s.imprint[1], at)
        entry["checked_at"], entry["token"] = at, (verdict, why)
        if verdict == VIOLATED:
            note("violations", "token", where, why)
        elif verdict != VERIFIED:
            note("missing", "token", where, why)
        elif gen > now:
            note("missing", "future", where)
        elif gen < 0:
            note("missing", "token_at_gen_time", where, "before 1970")
        else:   # openssl does not compare genTime with the validity of the certificates
            verdict, why = check_token(s.token, HASHES[s.imprint[0]], s.imprint[1], gen)
            if verdict != VERIFIED:
                note("missing", "token_at_gen_time", where, why)
            elif bound[i]:
                known[i] = gen
    # 5.3 step 2: the hash of a chain is secure at the time of the first stamp of the next chain; of the last one, now
    start = 0
    for c, chain in enumerate(record.chains):
        start += len(chain)
        name = _o.SIGNER_DIGESTS[chain[0].algorithm] if chain[0].algorithm in HASHES else None
        when = known[start] if start < len(flat) else None
        until = key_size_until(*name) if name else None
        if until is not None and _day(now if when is None else when) >= until:
            note("missing", "hash_day", "chain[%d]" % c, HASHES[chain[0].algorithm])
    out["outcome"] = VIOLATED if out["violations"] else NOT_ESTABLISHED if out["missing"] else VERIFIED
    if out["outcome"] == VERIFIED:
        out["time"] = flat[0][2].time
    return out


def _plan(der: Optional[bytes], objects: Sequence[Digest], hash_name: Optional[str]):
    """(the record so far or None, the hash, the first list, the imprint) of the next Archive Timestamp"""
    record = None if der is None else read_record(der)
    if hash_name is None:
        if record is None:
            raise ValueError("a first Archive Timestamp needs a hash")
        last = record.chains[-1][-1]
        name = HASHES.get(record.chains[-1][0].algorithm or "")
        if name not in NEW_HASHES:
            raise ValueError("the hash of the last chain is not one for a new time-stamp: renew the hash tree")
        values = [hashlib.new(name, last.token).digest()]
    else:
        name = hash_name
        if name not in NEW_HASHES:
            raise ValueError("the hash is one of " + ", ".join(NEW_HASHES))
        if not objects:
            raise ValueError("the data objects are needed")
        values = []
        for digest_of in objects:
            d = _object_digest(digest_of, name)
            if d is None:
                raise ValueError("a digest of a data object is not known")
            values.append(d)
        if record is not None:
            earlier = hashlib.new(name, _o._tlv(0x30, b"".join(record.encoded))).digest()
            values = [_renewed(lambda b: hashlib.new(name, b), d, earlier)[0] for d in values]
    values = sorted(set(values))
    return record, name, values, _root([values], lambda b: hashlib.new(name, b))


def next_imprint(der: Optional[bytes], objects: Sequence[Digest], hash_name: Optional[str]) -> Tuple[str, bytes]:
    """(hash name, the imprint the next time-stamp must cover). `der` None: the first Archive Timestamp of a new record over
    the group `objects`. A record and no `hash_name`: a Timestamp Renewal, over the last time-stamp (the data are not
    needed). A record and a `hash_name`: a Hash-Tree Renewal, over the data and every earlier chain."""
    _, name, _, imprint = _plan(der, objects, hash_name)
    return name, imprint


def append_stamp(der: Optional[bytes], objects: Sequence[Digest], hash_name: Optional[str], token: bytes) -> bytes:
    """The record with one more Archive Timestamp, whose `token` (the ContentInfo of a RFC 3161 time-stamp) covers
    next_imprint of the same arguments; ValueError when it covers something else. The token is not verified here:
    verify_record does it, on the whole record."""
    record, name, values, imprint = _plan(der, objects, hash_name)
    try:
        if _o.token_imprint(_reply(token)) != (_OIDS[name], imprint):
            raise ValueError("the token covers something else")
        _o.token_time(_reply(token))
    except _o.TokenTimeRefused:
        raise ValueError("the token is not read") from None
    algorithm = _o._tlv(0x06, bytes.fromhex("6086480165030402") + bytes([int(_OIDS[name].rpartition(".")[2])]))
    tree = b"" if len(values) == 1 else _o._tlv(0xA2, _o._tlv(0x30, b"".join(_o._tlv(0x04, v) for v in values)))
    stamp = _o._tlv(0x30, _o._tlv(0xA0, algorithm) + tree + token)
    chains = list(record.encoded) if record else []
    if hash_name is None:
        chains[-1] = _o._tlv(0x30, _o._der_items(chains[-1])[0][1] + stamp)
    else:
        chains.append(_o._tlv(0x30, stamp))
    listed, more = record.head if record else (b"", b"")
    if not record or _OIDS[name] not in record.digest_algorithms:
        listed += _o._tlv(0x30, algorithm)
    out = _o._tlv(0x30, b"\x02\x01\x01" + _o._tlv(0x30, listed) + more + _o._tlv(0x30, b"".join(chains)))
    read_record(out)   # what is written is read back under the same rule
    return out
