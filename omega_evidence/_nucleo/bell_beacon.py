# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""Offline check of Twine 1.0 data, the format of the CU Randomness Beacon (CURBy, random.colorado.edu).

What it checks: a chain record (strand) and its pulses (tixels) as the HTTP API of Twine serves them, DAG-JSON
inside {"cid", "data"}: the CID is the hash of the DAG-CBOR bytes of the record, the signature is a compact JWS whose
payload is the multihash of the DAG-CBOR bytes of the content, signed with the key the chain record carries, and a
run of pulses is linked (index + 1, links[0] = the CID of the pulse before). A document that names the CID of a
pulse was written after that pulse existed: a hash cannot be known before its data (Twine documentation, "Time
Ordering"). What it does not check: the Bell test behind a round of CURBy-Q, the payload's meaning, the timestamp the
beacon writes (signed, not proven) and whether the beacon is still running.

Sources read on 2026-12-18: twine-protocol/documentation commit 1fe6af5 (concepts/data-structures.md,
concepts/time-ordering.md, GPL-3.0, read only, no text copied), twine-protocol/twine-rs commit 648c132 (MIT;
twine_lib/src/schemas/v1/mod.rs, pulse.rs, chain.rs, crypto/jws.rs, crypto/hash.rs); DAG-CBOR and DAG-JSON as
the CURBy records are written (measured on 2026-12-18 on records of the live API). Rule "A Twine beacon" in
README.md (0.6.0): closed, what it does not allow is BeaconRefused with a reason of REASONS."""
import base64
import hashlib
import re

from .jsonio import JsonRefused, json_loads_strict

REASONS = ("json", "shape", "unknown_key", "missing_key", "wrong_type", "reserved_slash", "bad_bytes", "bad_cid",
           "hash_not_allowed", "cid_mismatch", "specification", "key", "alg_not_allowed", "bad_jws",
           "payload_mismatch", "bad_signature", "integer_range", "float", "mixin", "links", "wrong_chain",
           "not_pinned", "sequence")

# CID multihash codes allowed (multiformats table): code -> (hashlib name, digest length)
HASHES = {0x12: ("sha256", 32), 0x13: ("sha512", 64), 0x16: ("sha3_256", 32), 0x14: ("sha3_512", 64)}
DAG_CBOR = 0x71
MIN_RSA_BITS = 2048
MAX_RSA_BITS = 8192   # 0.9.1: the record carries its key and is verified before the pin: n of 4 194 304 bits took 27 s
SIGNATURE_ALGORITHM, TIME_SOURCE = "RS256", "twine/1.0"     # names of nucleo/registry.py

# The chains of the CURBy group and the Bell-experiment status chain, read from
# https://random.colorado.edu/api/chains on 2026-12-18 (their CIDs bind their keys).
CURBY_CHAINS = {
    "CURBy-Q":
        "bafyriqhijw5soalbtppuwwjbskfiriqy6swa5qd5trgbzx4nypnu7mp7iyh"
        "x7m2iin2nxnglmngvjgirzb7bvlisxq3uygoik7ozbybxnftiw",
    "CURBy-RNG":
        "bafyriqci6f3st2mg7gq733ho4zvvth32zpy2mtiylixwmhoz6d627eo3jfp"
        "mbxepe54u2zdvymonq5sp3armtm4rodxsynsirr5g3xsbd3q4s",
    "CURBy-Timestamp":
        "bafyriqgdssb6xcnhimkaosz2rndn4cqwqa4iute5ebyldwcucbk7pgzrrhs"
        "caslqc4omaqoqezhqp3r7yi2qcrvu6hwrjce7ccj77ukengwa2",
    "NIST-bell-experiment":
        "bafyriqe3zxf5g4ifgqhea5zozxpdcfi5qcpkfpogtxzbizmmuxdjuzuq44a"
        "2cifbr7xplo4kcfsdz2c5pxfxektavrqxxb3nvbmclxz7qiz6e",
    "drand Mirror":
        "bafyriqa5k2d3t3r774geicueaed2wc2fosjwqeexfhwbptfgq7rcn5mwucn"
        "hfeuxu2nxbrch3rl6yqjlozhuswo5ln3xwjm35iftt3tpqlcgs",
}

# Chains that publish no more, with the day of their last pulse as the beacon wrote it (read on 2026-12-18; the
# weekly sources-drift job of this repository reads the head of CURBy-Q and turns red when a new pulse is there).
CURBY_STOPPED = {"CURBy-Q": "2025-08-22", "NIST-bell-experiment": "2025-08-22", "CURBy-Timestamp": "2024-07-08"}

_SPEC = re.compile(r"twine/1\.0\.x(/[a-z0-9_-]{1,32}/[0-9]{1,3}\.[0-9]{1,3}\.x)?\Z")
_B32 = re.compile(r"b[a-z2-7]+\Z")
_B64URL = re.compile(r"[A-Za-z0-9_-]*\Z")
_B64STD = re.compile(r"[A-Za-z0-9+/]*\Z")
_SHA256_DIGESTINFO = bytes.fromhex("3031300d060960864801650304020105000420")
_INT_MIN, _INT_MAX = -(2 ** 64), 2 ** 64 - 1


class BeaconRefused(ValueError):
    """Refused, with `reason` one of REASONS. The message names the field, never a value of the input."""

    def __init__(self, reason: str, where: str = ""):
        assert reason in REASONS
        self.reason = reason
        super().__init__("%s%s" % (reason, (" at " + where) if where else ""))


class Cid:
    """A CIDv1 of DAG-CBOR data: `text` (base32, multibase "b"), `raw` bytes, `code` of its hash, `digest`."""
    __slots__ = ("text", "raw", "code", "digest")

    def __init__(self, text, raw, code, digest):
        self.text, self.raw, self.code, self.digest = text, raw, code, digest

    def __eq__(self, other):
        return isinstance(other, Cid) and self.raw == other.raw

    def __hash__(self):
        return hash(self.raw)

    def __repr__(self):
        return "Cid(%s)" % self.text


def _varint(b: bytes, i: int, where: str):
    value = shift = 0
    start = i
    while True:
        if i >= len(b) or i - start >= 9:
            raise BeaconRefused("bad_cid", where)
        x = b[i]
        i += 1
        value |= (x & 0x7F) << shift
        shift += 7
        if x < 0x80:
            if x == 0 and i - start > 1:            # not the shortest form
                raise BeaconRefused("bad_cid", where)
            return value, i


def parse_cid(text, where: str = "cid") -> Cid:
    """A CIDv1, DAG-CBOR, base32 lower case without padding, a hash of HASHES with its full length; anything else refused."""
    if not isinstance(text, str) or not _B32.match(text) or len(text) > 256:
        raise BeaconRefused("bad_cid", where)
    body = text[1:].upper()
    try:
        raw = base64.b32decode(body + "=" * (-len(body) % 8))
    except ValueError:
        raise BeaconRefused("bad_cid", where) from None
    if base64.b32encode(raw).decode().rstrip("=").lower() != text[1:]:
        raise BeaconRefused("bad_cid", where)       # bits left over: two texts for one CID
    version, i = _varint(raw, 0, where)
    codec, i = _varint(raw, i, where)
    code, i = _varint(raw, i, where)
    length, i = _varint(raw, i, where)
    if version != 1 or codec != DAG_CBOR:
        raise BeaconRefused("bad_cid", where)
    if code not in HASHES:
        raise BeaconRefused("hash_not_allowed", where)
    if length != HASHES[code][1] or len(raw) - i != length:
        raise BeaconRefused("bad_cid", where)
    return Cid(text, raw, code, raw[i:])


def multihash(code: int, data: bytes) -> bytes:
    name, length = HASHES[code]
    return bytes([code, length]) + hashlib.new(name, data).digest()   # both codes and lengths are < 0x80


def _b64std(text, where):
    if not isinstance(text, str) or not _B64STD.match(text) or len(text) % 4 == 1:
        raise BeaconRefused("bad_bytes", where)
    raw = base64.b64decode(text + "=" * (-len(text) % 4))
    if base64.b64encode(raw).decode().rstrip("=") != text:
        raise BeaconRefused("bad_bytes", where)
    return raw


def _b64url(text, where):
    if not _B64URL.match(text) or len(text) % 4 == 1:
        raise BeaconRefused("bad_jws", where)
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if base64.urlsafe_b64encode(raw).decode().rstrip("=") != text:
        raise BeaconRefused("bad_jws", where)
    return raw


def from_dag_json(value, where: str = "$"):
    """The JSON value read by json_loads_strict as IPLD: {"/": cid} a Cid, {"/": {"bytes": b64}} bytes; any other object
    with the name "/" is refused (DAG-JSON reserves it)."""
    if isinstance(value, dict):
        if "/" in value:
            if len(value) == 1 and isinstance(value["/"], str):
                return parse_cid(value["/"], where)
            inner = value["/"]
            if len(value) == 1 and isinstance(inner, dict) and list(inner) == ["bytes"]:
                return _b64std(inner["bytes"], where)
            raise BeaconRefused("reserved_slash", where)
        return {k: from_dag_json(v, where + "." + k) for k, v in value.items()}
    if isinstance(value, list):
        return [from_dag_json(v, "%s[%d]" % (where, n)) for n, v in enumerate(value)]
    return value


def _head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    for extra, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | extra]) + n.to_bytes(size, "big")
    raise BeaconRefused("integer_range")


def dag_cbor(value) -> bytes:
    """DAG-CBOR bytes: shortest heads, map keys by length then by bytes, every float as binary64, a Cid as tag 42."""
    import struct
    if value is None:
        return b"\xf6"
    if value is True:
        return b"\xf5"
    if value is False:
        return b"\xf4"
    if isinstance(value, int):
        if not _INT_MIN <= value <= _INT_MAX:
            raise BeaconRefused("integer_range")
        return _head(0, value) if value >= 0 else _head(1, -1 - value)
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise BeaconRefused("float")
        return b"\xfb" + struct.pack(">d", value)
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _head(3, len(raw)) + raw
    if isinstance(value, (bytes, bytearray)):
        return _head(2, len(value)) + bytes(value)
    if isinstance(value, Cid):
        raw = b"\x00" + value.raw
        return b"\xd8\x2a" + _head(2, len(raw)) + raw
    if isinstance(value, list):
        return _head(4, len(value)) + b"".join(dag_cbor(v) for v in value)
    if isinstance(value, dict):
        if any(not isinstance(k, str) for k in value):
            raise BeaconRefused("wrong_type")
        keys = sorted(value, key=lambda k: (len(k.encode("utf-8")), k.encode("utf-8")))
        return _head(5, len(keys)) + b"".join(dag_cbor(k) + dag_cbor(value[k]) for k in keys)
    raise BeaconRefused("wrong_type")


def _closed(obj, keys, where):
    if not isinstance(obj, dict):
        raise BeaconRefused("wrong_type", where)
    extra = set(obj) - set(keys)
    if extra:
        raise BeaconRefused("unknown_key", where)
    missing = set(keys) - set(obj)
    if missing:
        raise BeaconRefused("missing_key", where)


def _typed(value, kind, where):
    if kind is int:
        ok = isinstance(value, int) and not isinstance(value, bool)
    else:
        ok = isinstance(value, kind)
    if not ok:
        raise BeaconRefused("wrong_type", where)
    return value


def _rsa_key(jwk, where):
    _closed(jwk, ("alg", "e", "kty", "n"), where)
    for k in jwk:
        _typed(jwk[k], str, where + "." + k)
    if jwk["kty"] != "RSA":
        raise BeaconRefused("key", where + ".kty")
    if jwk["alg"] != "RS256":
        raise BeaconRefused("alg_not_allowed", where + ".alg")
    if jwk["e"] != "AQAB":                       # 65537 in its one text (RFC 7518 §6.3.1.2: no leading zero byte)
        raise BeaconRefused("key", where + ".e")
    try:
        raw = _b64url(jwk["n"], where + ".n")
    except BeaconRefused:
        raise BeaconRefused("key", where + ".n") from None
    n = int.from_bytes(raw, "big")
    if not raw or raw[0] == 0 or not MIN_RSA_BITS <= n.bit_length() <= MAX_RSA_BITS or n % 2 == 0:
        raise BeaconRefused("key", where + ".n")
    return n, 65537


def _check_jws(token, key, expected_payload: bytes, where: str):
    """A compact JWS with the header {"alg":"RS256"} and nothing else, the payload `expected_payload`, an RSASSA-PKCS1-v1_5
    SHA-256 signature by `key` (RFC 7515 §3.1, RFC 7518 §3.3, RFC 8017 §8.2.2: the whole encoded block compared)."""
    if not isinstance(token, str) or token.count(".") != 2:
        raise BeaconRefused("bad_jws", where)
    h64, p64, s64 = token.split(".")
    try:
        header = json_loads_strict(_b64url(h64, where))
    except JsonRefused:
        raise BeaconRefused("bad_jws", where) from None
    if not isinstance(header, dict) or set(header) != {"alg"}:
        raise BeaconRefused("bad_jws", where)
    if header["alg"] != "RS256":
        raise BeaconRefused("alg_not_allowed", where)
    if _b64url(p64, where) != expected_payload:
        raise BeaconRefused("payload_mismatch", where)
    sig = _b64url(s64, where)
    n, e = key
    k = (n.bit_length() + 7) // 8
    s = int.from_bytes(sig, "big")
    if len(sig) != k or s >= n:
        raise BeaconRefused("bad_signature", where)
    digest = hashlib.sha256((h64 + "." + p64).encode("ascii")).digest()
    t = _SHA256_DIGESTINFO + digest
    expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    if pow(s, e, n).to_bytes(k, "big") != expected:
        raise BeaconRefused("bad_signature", where)


def _container(text, where):
    try:
        doc = json_loads_strict(text)
    except JsonRefused:
        raise BeaconRefused("json", where) from None
    _closed(doc, ("cid", "data"), where)
    _closed(doc["data"], ("content", "signature"), where + ".data")
    cid = from_dag_json(doc["cid"], where + ".cid")
    if not isinstance(cid, Cid):
        raise BeaconRefused("bad_cid", where + ".cid")
    data = from_dag_json(doc["data"], where + ".data")
    _typed(data["signature"], str, where + ".data.signature")
    if multihash(cid.code, dag_cbor(data))[2:] != cid.digest:
        raise BeaconRefused("cid_mismatch", where)
    return cid, data


def _mixins(value, own, where):
    _typed(value, list, where)
    chains = set()
    for n, m in enumerate(value):
        w = "%s[%d]" % (where, n)
        _closed(m, ("chain", "value"), w)
        if not isinstance(m["chain"], Cid) or not isinstance(m["value"], Cid):
            raise BeaconRefused("wrong_type", w)
        if m["chain"] in chains or m["chain"] == own:
            raise BeaconRefused("mixin", w)
        chains.add(m["chain"])
    return value


class Strand:
    """A verified chain record: `cid`, `specification`, `meta`, `source`, `links_radix`, `mixins`, `key` (n, e)."""

    def __init__(self, cid, content, key):
        self.cid, self.key = cid, key
        self.specification = content["specification"]
        self.meta, self.source = content["meta"], content["source"]
        self.links_radix, self.mixins = content["links_radix"], content["mixins"]


class Tixel:
    """A verified pulse: `cid`, `chain`, `index`, `links`, `mixins`, `payload`, `source`, `declared_timestamp` (the
    payload's "timestamp" string, signed by the beacon and not proven by this check, else None)."""

    def __init__(self, cid, content):
        self.cid = cid
        for k in ("chain", "index", "links", "mixins", "payload", "source"):
            setattr(self, k, content[k])
        ts = self.payload.get("timestamp") if isinstance(self.payload, dict) else None
        self.declared_timestamp = ts if isinstance(ts, str) else None


def verify_strand(text, pinned=None) -> Strand:
    """A chain record as the API serves it (`GET chains/<cid>` or one element of `GET chains`, as JSON text), signed with
    the key it carries; `pinned`, a CID text, refuses any other chain (without it the check proves consistency, not
    whose chain it is)."""
    cid, data = _container(text, "strand")
    content = data["content"]
    _closed(content, ("specification", "key", "links_radix", "meta", "mixins", "source"), "strand.content")
    if not isinstance(content["specification"], str) or not _SPEC.match(content["specification"]):
        raise BeaconRefused("specification", "strand.content.specification")
    _typed(content["links_radix"], int, "strand.content.links_radix")
    if not 0 <= content["links_radix"] <= 256 or content["links_radix"] == 1:     # 1: twine-rs chain.rs refuses it
        raise BeaconRefused("integer_range", "strand.content.links_radix")
    _typed(content["meta"], dict, "strand.content.meta")
    _typed(content["source"], str, "strand.content.source")
    _mixins(content["mixins"], cid, "strand.content.mixins")
    key = _rsa_key(content["key"], "strand.content.key")
    _check_jws(data["signature"], key, multihash(cid.code, dag_cbor(content)), "strand.data.signature")
    if pinned is not None and cid != parse_cid(pinned, "pinned"):
        raise BeaconRefused("not_pinned", "strand.cid")
    return Strand(cid, content, key)


def verify_tixel(text, strand: Strand) -> Tixel:
    """A pulse as the API serves it (`GET chains/<chain>/pulses/<index>`), on `strand` and signed with its key."""
    if not isinstance(strand, Strand):
        raise BeaconRefused("wrong_type", "strand")
    cid, data = _container(text, "tixel")
    content = data["content"]
    _closed(content, ("chain", "index", "links", "mixins", "payload", "source"), "tixel.content")
    if not isinstance(content["chain"], Cid):
        raise BeaconRefused("wrong_type", "tixel.content.chain")
    if content["chain"] != strand.cid:
        raise BeaconRefused("wrong_chain", "tixel.content.chain")
    _typed(content["index"], int, "tixel.content.index")
    if not 0 <= content["index"] < 2 ** 32:
        raise BeaconRefused("integer_range", "tixel.content.index")
    _typed(content["source"], str, "tixel.content.source")
    _typed(content["links"], list, "tixel.content.links")
    if any(not isinstance(x, Cid) for x in content["links"]):  # one CID twice is allowed: links of a skip list
        raise BeaconRefused("links", "tixel.content.links")      # can meet (CURBy-Q pulse 84000, twine-rs pulse.rs)
    if (len(content["links"]) == 0) != (content["index"] == 0):
        raise BeaconRefused("links", "tixel.content.links")
    _mixins(content["mixins"], strand.cid, "tixel.content.mixins")
    _check_jws(data["signature"], strand.key, multihash(cid.code, dag_cbor(content)), "tixel.data.signature")
    return Tixel(cid, content)


def verify_run(strand: Strand, texts) -> list:
    """Pulses of one chain, each verified, in order of index: each one index + 1 and links[0] = the CID of the one
    before (a gap, a fork, a pulse left out or put twice is `sequence`)."""
    if not isinstance(texts, (list, tuple)):
        raise BeaconRefused("wrong_type", "texts")
    tixels = [verify_tixel(t, strand) for t in texts]
    for n in range(1, len(tixels)):
        prev, cur = tixels[n - 1], tixels[n]
        if cur.index != prev.index + 1 or cur.links[0] != prev.cid:
            raise BeaconRefused("sequence", "tixels[%d]" % n)       # a position, not a value of the input
    return tixels


def not_before(strand_text, tixel_text, pinned: str) -> dict:
    """What a document that names this pulse's CID can claim: written after the pulse existed. The pulse is checked
    against the pinned chain; `declared_timestamp` is the beacon's word, signed, not a proof of time.
    `signature_algorithm` and `time_source` are names of nucleo/registry.py: the pulse proves what it proves while
    that algorithm is allowed, or longer if the pulse itself was time-stamped before (README, "A window of time")."""
    if pinned is None:                   # verify_strand without a pin proves consistency, not whose chain it is
        raise BeaconRefused("not_pinned", "pinned")
    strand = verify_strand(strand_text, pinned=pinned)
    tixel = verify_tixel(tixel_text, strand)
    return {"chain": strand.cid.text, "index": tixel.index, "cid": tixel.cid.text,
            "declared_timestamp": tixel.declared_timestamp, "signature_algorithm": SIGNATURE_ALGORITHM,
            "time_source": TIME_SOURCE}
