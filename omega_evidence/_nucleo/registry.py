# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""Closed, versioned lists of what a proof may rest on: signature algorithms, hash functions, sources of time.

Rule "Algorithms and sources of time" in README.md (0.6.0). A name that is not in the registry is refused with a
reason, never read as something else; MD5 and SHA-1 are named, to be refused as weak. An entry is never changed or
removed: `Registry.extended` gives a registry with another version name, the entries of this one and new ones, and
remembers the versions it comes from, so that what was written under an older version is still read.

The years are a schedule, not a forecast. Source, read on 2026-12-18: NIST IR 8547, "Transition to Post-Quantum
Cryptography Standards" (final, October 2026, doi:10.6028/NIST.IR.8547; its initial public draft is of 2024-11-12),
section 4.1.1, Table 2: ECDSA, EdDSA and RSA signatures "Deprecated after 2030, Disallowed after 2035"; Table 3:
ML-DSA (FIPS 204), SLH-DSA (FIPS 205); Table 8: the hash functions. A signature that mixes ML-DSA with a
traditional algorithm (RFC 10073) is listed with no end year: it holds while one of its two parts holds."""
import hashlib

REASONS = ("unknown_algorithm", "unknown_hash", "weak_hash", "unknown_time_source", "bad_year", "bad_extension")
QV_DEPRECATED_AFTER, QV_DISALLOWED_AFTER = 2030, 2035     # NIST IR 8547 (October 2026), Table 2
ACCEPTABLE, DEPRECATED, DISALLOWED = "acceptable", "deprecated", "disallowed"
WEAK_HASHES = ("md5", "sha1")
NOT_BEFORE, NOT_AFTER = "not_before", "not_after"


class RegistryRefused(ValueError):
    def __init__(self, reason: str, where: str):
        assert reason in REASONS, reason
        super().__init__("%s: %s" % (reason, where))
        self.reason = reason


_QV = ("quantum-vulnerable", QV_DEPRECATED_AFTER, QV_DISALLOWED_AFTER)
_PQ = ("post-quantum", None, None)
_MIXED = ("composite", None, None)
# name -> (family, last year it is acceptable or None, last year it is not disallowed or None)
_SIGNATURES = {
    "RS256": _QV, "RS384": _QV, "RS512": _QV, "PS256": _QV, "PS384": _QV, "PS512": _QV,
    "ES256": _QV, "ES384": _QV, "ES512": _QV, "Ed25519": _QV, "Ed448": _QV,
    "ML-DSA-44": _PQ, "ML-DSA-65": _PQ, "ML-DSA-87": _PQ,
    "MLDSA65-ECDSA-P256-SHA512": _MIXED, "MLDSA65-ECDSA-P384-SHA512": _MIXED,
    "MLDSA65-Ed25519-SHA512": _MIXED, "MLDSA87-ECDSA-P384-SHA512": _MIXED,
}
_SIGNATURES.update({"SLH-DSA-%s-%s%s" % (h, n, v): _PQ                # FIPS 205, the twelve parameter sets
                    for h in ("SHA2", "SHAKE") for n in ("128", "192", "256") for v in ("s", "f")})
# name -> (hashlib name, digest bytes); NIST IR 8547 Table 8: collision strength of 128 bits or more
LONG_TERM_DIGEST = 48    # ETSI TS 119 312 V2.1.1 (2026-06) clause 5.2.2: archiving over 20 years, SHA-384 or longer
_HASHES = {"sha256": ("sha256", 32), "sha384": ("sha384", 48), "sha512": ("sha512", 64),
           "sha3_256": ("sha3_256", 32), "sha3_384": ("sha3_384", 48), "sha3_512": ("sha3_512", 64)}
# name -> what a proof from it bounds: the time before which, or after which, a document cannot have been written
_TIME_SOURCES = {"twine/1.0": NOT_BEFORE, "nist-beacon/2.0": NOT_BEFORE, "drand": NOT_BEFORE,
                 "rfc3161": NOT_AFTER}

# 0.8.0, the keys of a certificate path (rule 6 of "A check by openssl"): family -> (least bits, the first day on which
# such a key is no longer reliable, or None), the largest first. ECCG Agreed Cryptographic Mechanisms v3.0 (December
# 2026), section 4.1: RSA with n >= 3000 agreed; 1900 to 2999 bits not agreed, a deadline left to each state (Note
# 32-LegacyRSA), here 2029-01-01 as in EU DSS 6.5.2 constraint.xml; 1024 to 1899 bits up to 2019-10-01 (DSS, ETSI TS
# 119 312). A key is reliable on a day before its date; below the last entry, on no day.
# The digest of a token's signature (rule 5), by its bits: SHA-224 L[2028] in ETSI TS 119 312 V2.1.1 Table 1, 2029-01-01
# in EU DSS 6.5.2; SHA-512/224 and SHA3-224 are not in that Table 1, which "shall be used" (clause 5.1), and DSS refuses
# them: no size of theirs is admitted, so on no day
_224 = ((224, "2029-01-01"),)
KEY_SIZES = {"RSA": ((3000, None), (1900, "2029-01-01"), (1024, "2019-10-01")),
             "RSA-PSS": ((3000, None), (1900, "2029-01-01"), (1024, "2019-10-01")),
             "SHA-224": _224, "SHA-512/224": (), "SHA3-224": (),
             **{name: ((bits, None),) for name, bits in (("SHA-256", 256), ("SHA-384", 384), ("SHA-512", 512),
                                                         ("SHA-512/256", 256), ("SHA3-256", 256), ("SHA3-384", 384),
                                                         ("SHA3-512", 512))}}
NEVER = "0000-01-01"


def key_size_until(family, bits):
    """The first day ("YYYY-MM-DD") on which a key, or a digest, of `family` and `bits` is no longer reliable, None when no
    day is given, NEVER below the smallest size (at every size when the family has none). A family outside KEY_SIZES is
    refused."""
    if type(family) is not str or family not in KEY_SIZES:
        raise RegistryRefused("unknown_algorithm", "key family")
    if type(bits) is not int:
        raise TypeError("bits is an int")
    for least, until in KEY_SIZES[family]:
        if bits >= least:
            return until
    return NEVER


def _year(year, where="year"):
    if type(year) is not int or not 1970 <= year <= 9999:
        raise RegistryRefused("bad_year", where)
    return year


class Registry:
    """One version of the lists. Read with the methods; the mappings are copies and cannot change the registry."""

    def __init__(self, version, signatures, hashes, time_sources, lineage=()):
        self.version = version
        self.lineage = tuple(lineage) + (version,)       # every version whose documents this registry reads
        self._signatures, self._hashes, self._time_sources = dict(signatures), dict(hashes), dict(time_sources)

    def signatures(self):
        return dict(self._signatures)

    def hashes(self):
        return dict(self._hashes)

    def time_sources(self):
        return dict(self._time_sources)

    def reads(self, version) -> bool:
        return type(version) is str and version in self.lineage

    def signature_status(self, name, year: int) -> str:
        """acceptable, deprecated or disallowed in `year`; a name outside the list is refused."""
        _year(year)
        if type(name) is not str or name not in self._signatures:
            raise RegistryRefused("unknown_algorithm", "signature algorithm")
        _, acceptable_until, allowed_until = self._signatures[name]
        if allowed_until is not None and year > allowed_until:
            return DISALLOWED
        if acceptable_until is not None and year > acceptable_until:
            return DEPRECATED
        return ACCEPTABLE

    def allowed_until(self, name):
        """The last year in which `name` is not disallowed, or None when the registry gives it no end."""
        if type(name) is not str or name not in self._signatures:
            raise RegistryRefused("unknown_algorithm", "signature algorithm")
        return self._signatures[name][2]

    def family(self, name) -> str:
        if type(name) is not str or name not in self._signatures:
            raise RegistryRefused("unknown_algorithm", "signature algorithm")
        return self._signatures[name][0]

    def hash_function(self, name):
        """(constructor of hashlib, digest length) of a hash of the list; MD5 and SHA-1 are weak_hash."""
        if type(name) is not str:
            raise RegistryRefused("unknown_hash", "hash")
        if name.lower().replace("-", "").replace("_", "") in WEAK_HASHES:
            raise RegistryRefused("weak_hash", "hash")
        if name not in self._hashes:
            raise RegistryRefused("unknown_hash", "hash")
        lib, size = self._hashes[name]
        return getattr(hashlib, lib), size

    def long_term_hash(self, name) -> bool:
        """True for a hash of the list whose digest is 384 bits or more: the ones for what has to hold over 20 years."""
        return self.hash_function(name)[1] >= LONG_TERM_DIGEST

    def time_source_role(self, kind) -> str:
        if type(kind) is not str or kind not in self._time_sources:
            raise RegistryRefused("unknown_time_source", "time source")
        return self._time_sources[kind]

    def extended(self, version, signatures=None, hashes=None, time_sources=None):
        """A registry named `version` with these entries added. It adds: a name already there, a weak hash, a hash
        hashlib does not have, a shape that is not the one above, or a version already in the lineage is refused."""
        if type(version) is not str or not version or version in self.lineage:
            raise RegistryRefused("bad_extension", "version")
        new = [dict(self._signatures), dict(self._hashes), dict(self._time_sources)]
        for target, extra, check in ((new[0], signatures, _signature_entry), (new[1], hashes, _hash_entry),
                                     (new[2], time_sources, _time_entry)):
            for name, entry in (extra or {}).items():
                if type(name) is not str or not name or name in target:
                    raise RegistryRefused("bad_extension", "a name that is not new")
                target[name] = check(name, entry)
        return Registry(version, new[0], new[1], new[2], self.lineage)


def _signature_entry(name, entry):
    if (type(entry) is not tuple or len(entry) != 3 or type(entry[0]) is not str or not entry[0]
            or any(y is not None and (type(y) is not int or not 1970 <= y <= 9999) for y in entry[1:])
            or (entry[1] is not None and entry[2] is not None and entry[1] > entry[2])
            or (entry[1] is not None and entry[2] is None)):
        raise RegistryRefused("bad_extension", "signature entry")
    return entry


def _hash_entry(name, entry):
    if (type(entry) is not tuple or len(entry) != 2 or type(entry[0]) is not str or type(entry[1]) is not int
            or name.lower().replace("-", "").replace("_", "") in WEAK_HASHES or entry[0] in WEAK_HASHES
            or entry[0] not in hashlib.algorithms_guaranteed or entry[0].startswith("shake")
            or hashlib.new(entry[0]).digest_size != entry[1] or entry[1] < 32):
        raise RegistryRefused("bad_extension", "hash entry")
    return entry


def _time_entry(name, entry):
    if entry not in (NOT_BEFORE, NOT_AFTER):
        raise RegistryRefused("bad_extension", "time source entry")
    return entry


DEFAULT = Registry("omega-registry/1", _SIGNATURES, _HASHES, _TIME_SOURCES)
