# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""One RFC 3161 time-stamp token checked step by step: `token_check` (0.11.0). Rule 9 of "A check by openssl" in README.md.
`token_problem` is the part of it for a work with its own check of the signature and the path: rule 10.

`openssl ts -verify` reads the token as PKCS #7. It cannot check a token signed with RSASSA-PSS, one that carries an OCSP
response among its revocation data, one whose signer is named by subjectKeyIdentifier: all three are RFC 5652, and the
first two are in the evidence records of EU DSS (measured with OpenSSL 3.0.22 on 2026-12-29). So the signature goes to
`openssl cms -verify`, the path to `openssl verify`, and what `ts -verify` adds to them is read here. After omega-evidence
`_tsa_keyid` (a5770ec), which did it for the third kind alone; DIFFERENZE.md."""
import base64
import datetime
import hashlib
import os
import re
import shutil
from typing import Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from . import openssl as _o
from .files import private_tmpdir

VERIFIED, VIOLATED, NOT_ESTABLISHED = "verified", "violated", "not_established"
_P = "2.16.840.1.101.3.4.2."
HASHES = {_P + "4": "sha224", _P + "1": "sha256", _P + "2": "sha384", _P + "3": "sha512",
          _P + "8": "sha3_256", _P + "9": "sha3_384", _P + "10": "sha3_512"}
OIDS = {name: oid for oid, name in HASHES.items()}
# violated: `imprint`, `signature`; any other word is a check not made, or not passed, that proves nothing against the token
WHY = ("imprint", "signature", "not_read", "no_signer", "signature_not_checked", "signature_digest", "signer_attributes",
       "tsa_name", "no_trust_anchor", "key", "path", "not_run")
# token_problem: `named_certificate` is of signingCertificate, the others of the TSTInfo
PROBLEMS = ("not_read", "gen_time", "critical_extension", "named_certificate")
_GRANTED = b"\x30\x03\x02\x01\x00"   # PKIStatusInfo: openssl.py reads a TimeStampResp, a token is a part of it
_CONTENT_TYPE, _TST_INFO = "1.2.840.113549.1.9.3", "1.2.840.113549.1.9.16.1.4"
_ESS, _ESS_V2 = "1.2.840.113549.1.9.16.2.12", "1.2.840.113549.1.9.16.2.47"   # RFC 2634 5.4 (SHA-1), RFC 5035 3
_ALT_NAME = "2.5.29.17"
MAX_NAMED = 8   # ESSCertIDs after the signer's in one attribute: each one is some runs of openssl
# openssl's own words for a signature, or a messageDigest, that does not hold; any other failure is a check not made
_BAD = re.compile(rb":(?:verification failure|content verify error|digest failure|signature failure|bad signature)\b")
# a library that will not compute with this key or digest (a FIPS provider, a policy of the system) also ends in _BAD
_UNFIT = re.compile(rb"unsupported|disallowed|invalid digest|invalid key length|not supported|disabled|not approved", re.I)
Check = Callable[[bytes, str, bytes, int], Tuple[str, str]]


def reply_of(token: bytes) -> bytes:
    """The TimeStampResp, status granted, of a token (a ContentInfo): the form the functions of openssl.py read"""
    return _o._tlv(0x30, _GRANTED + token)


def token_of(reply: bytes) -> bytes:
    """The token (a ContentInfo) of a TimeStampResp whose status is granted or grantedWithMods (RFC 3161 2.4.2: only these
    hold one); TokenTimeRefused `no_token` or `not_read` otherwise. Nothing is verified."""
    _o._tst_fields(reply)
    status, token = _o._der_items(_o._der_items(reply)[0][1])
    if _o._der_items(status[1])[0] not in ((0x02, b"\0"), (0x02, b"\1")):
        raise _o.TokenTimeRefused("no_token")
    return _o._tlv(*token)


def day_of(seconds: int) -> str:
    d = datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=seconds)
    return "%04d-%02d-%02d" % (d.year, d.month, d.day)


class _Token(NamedTuple):
    certificates: List[bytes]
    attributes: Dict[str, List[List[Tuple[int, bytes]]]]   # signedAttrs: type -> the values of each attribute of that type
    tst: List[Tuple[int, bytes]]


def _read(token: bytes) -> _Token:
    """The parts of a token with one SignerInfo and signed attributes (RFC 3161 2.4.2); ValueError otherwise"""
    items, inside = _o._der_items, _o._inside
    tst = _o._tst_fields(reply_of(token))
    top, = items(token)
    content = inside(top, 0x30)[1]
    signed = inside(inside(content, 0xA0)[0], 0x30)
    if [t for t, _ in signed[3:]] not in ([0x31], [0xA0, 0x31], [0xA1, 0x31], [0xA0, 0xA1, 0x31]):
        raise ValueError("not a SignedData")
    info, = inside(signed[-1], 0x31)
    info = inside(info, 0x30)
    tags = [t for t, _ in info]
    if (tags[:1] != [0x02] or tags[1] not in (0x30, 0x80) or tags[2:6] != [0x30, 0xA0, 0x30, 0x04]
            or tags[6:] not in ([], [0xA1])):
        raise ValueError("not a SignerInfo with signed attributes")
    attributes: Dict[str, List[List[Tuple[int, bytes]]]] = {}
    for a in items(info[3][1]):
        kind, values = inside(a, 0x30)
        if kind[0] != 0x06:
            raise ValueError("not an Attribute")
        attributes.setdefault(_o._oid(kind[1]), []).append(inside(values, 0x31))
    certs = [_o._tlv(t, v) for tag, val in signed[3:-1] if tag == 0xA0 for t, v in items(val) if t == 0x30]
    return _Token(certs, attributes, tst)


# the comparison of two Names that openssl makes (crypto/x509/x_name.c, x509_name_canon and asn1_string_canon): each string
# in UTF-8, white space trimmed and folded, ASCII letters in lower case; the attributes of one RDN in any order
_STRING = {0x0C: "utf-8", 0x13: "latin-1", 0x14: "latin-1", 0x16: "latin-1", 0x1A: "latin-1", 0x1E: "utf-16-be",
           0x1C: "utf-32-be"}
_SPACE = b" \t\n\v\f\r"


def _canonical_name(name: bytes) -> Tuple:
    out = []
    for tag, rdn in _o._inside(_o._der_items(name)[0], 0x30):
        attrs = []
        for one in _o._inside((tag, rdn), 0x31):
            kind, (t, v) = _o._inside(one, 0x30)
            text = _STRING.get(t)
            if text is not None:
                t, v = 0, re.sub(b"[%s]+" % _SPACE, b" ", v.decode(text).encode("utf-8").strip(_SPACE)).lower()
            attrs.append((kind, (t, v)))
        out.append(tuple(sorted(attrs)))
    return tuple(out)


def _same(a: Tuple[int, bytes], b: Tuple[int, bytes]) -> bool:
    """Two GeneralNames: a directoryName [4] as a Name, the others by their bytes"""
    return a[0] == b[0] and (_canonical_name(a[1]) == _canonical_name(b[1]) if a[0] == 0xA4 else a[1] == b[1])


def _names(cert_id: List[Tuple[int, bytes]], kind: str, cert: bytes) -> bool:
    """One ESSCertID (RFC 2634 5.4.1) or ESSCertIDv2 (RFC 5035 4) is of this certificate: its hash, and its issuer and
    serial number when given. ValueError or IndexError: not read"""
    inside = _o._inside
    cert_id, name = list(cert_id), "sha1" if kind == _ESS else "sha256"
    if kind == _ESS_V2 and cert_id[0][0] == 0x30:
        name = HASHES.get(_o._oid(inside(cert_id.pop(0), 0x30)[0][1]), "")
    if not name or cert_id[0] != (0x04, hashlib.new(name, cert, usedforsecurity=False).digest()) or len(cert_id) > 2:
        return False
    if len(cert_id) == 2:
        tbs = inside(inside(_o._der_items(cert)[0], 0x30)[0], 0x30)
        names, number = inside(cert_id[1], 0x30)
        one, = inside(names, 0x30)
        return number == tbs[1] and _same(one, (0xA4, _o._tlv(*tbs[3])))
    return True


def _essids(token: _Token) -> List[Tuple[str, List[List[Tuple[int, bytes]]]]]:
    """(attribute, its ESSCertIDs) of signingCertificate and signingCertificateV2, each at most once; none when neither is
    there or one is there twice. ValueError: not read"""
    inside = _o._inside
    named = [(kind, one) for kind in (_ESS, _ESS_V2) for one in token.attributes.get(kind, [])]
    if not named or len({kind for kind, _ in named}) != len(named):
        return []
    out = []
    for kind, values in named:
        value, = values
        out.append((kind, [inside(one, 0x30) for one in inside(inside(value, 0x30)[0], 0x30)]))
    return out


def _signer_problem(token: _Token, signer: bytes) -> Optional[str]:
    """What `ts -verify` asks beside the signature and the path: the signed attributes name this content (RFC 5652 11.1)
    and this certificate (RFC 3161 2.4.2, RFC 5816), and the field tsa, when there, one of its names. The certificates
    named after the signer's are for the path: `_off_path`, in token_check. ValueError or IndexError: not read"""
    items, inside = _o._der_items, _o._inside
    tbs = inside(inside(items(signer)[0], 0x30)[0], 0x30)
    # of version 3: without extensions a certificate has no timeStamping, and its path is refused below
    subject = (0xA4, _o._tlv(*tbs[5]))
    if [[(t, _o._oid(v)) for t, v in one] for one in token.attributes.get(_CONTENT_TYPE, [])] != [[(0x06, _TST_INFO)]]:
        return "signer_attributes"
    named = _essids(token)
    # the first of each is the signer's (RFC 5035 3)
    if not named or any(not _names(ids[0], kind, signer) or len(ids) > 1 + MAX_NAMED for kind, ids in named):
        return "signer_attributes"
    tsa = [v for t, v in token.tst[5:] if t == 0xA0]
    if tsa:
        one, = items(tsa[0])
        names = [subject]
        for extensions in [v for t, v in tbs[7:] if t == 0xA3]:
            for e in inside(items(extensions)[0], 0x30):
                parts = inside(e, 0x30)
                if _o._oid(parts[0][1]) == _ALT_NAME:
                    names += inside(items(parts[-1][1])[0], 0x30)
        if not any(_same(one, n) for n in names):
            return "tsa_name"
    return None


def _form_problem(token: bytes, parts: _Token) -> Optional[str]:
    """Rule 10, the TSTInfo: genTime in the form of RFC 3161 2.4.2, no critical extension. ValueError for one that is not
    an Extension of RFC 5280 4.1, and for a policy, serialNumber, ordering or nonce that is not DER; a BOOLEAN FALSE
    (`critical`, ordering) may be written out, which DER does not do"""
    try:
        _o.token_time(reply_of(token))
    except _o.TokenTimeRefused as e:
        if e.reason != "accuracy":   # not of this rule: token_check asks for it itself
            return e.reason
    # the members nothing else reads (`cms -verify` takes the TSTInfo as octets): policy, serialNumber, ordering, nonce
    for tag, v in [parts.tst[1], parts.tst[3], *(f for f in parts.tst[5:] if f[0] in (0x01, 0x02))]:
        if tag == 0x06:
            _o._oid(v)
        elif v not in (b"\0", b"\xff") if tag == 0x01 else not v or len(v) > 1 and (v[0], v[1] >> 7) in ((0, 0), (255, 1)):
            raise ValueError("not DER")
    for field in parts.tst[5:]:
        for extension in _o._inside(field, 0xA1) if field[0] == 0xA1 else []:
            kind, *critical, value = _o._inside(extension, 0x30)
            if kind[0] != 0x06 or value[0] != 0x04 or critical not in ([], [(0x01, b"\0")], [(0x01, b"\xff")]):
                raise ValueError("not an Extension")
            _o._oid(kind[1])
            if critical == [(0x01, b"\xff")]:
                return "critical_extension"
    return None


def _subject(cert: bytes) -> Optional[Tuple]:
    """The subject of a certificate as openssl compares it; None when it is not read"""
    try:
        tbs = _o._inside(_o._inside(_o._der_items(cert)[0], 0x30)[0], 0x30)
        return _canonical_name(_o._tlv(*tbs[5 if tbs[0][0] == 0xA0 else 4]))
    except (ValueError, IndexError):
        return None


Stands = Callable[[List[bytes], List[bytes]], bool]


def _limited(ids: Sequence[Tuple[str, List[List[Tuple[int, bytes]]]]], others: Sequence[bytes]) -> List[bytes]:
    """Rule 10, second half of `named_certificate`, and the only place of it: an attribute that names more than the signer
    limits the path to what it names and the anchors (RFC 5035 3 and 5). `return list(others)` takes it away"""
    return [c for c in others if all(any(_names(one, kind, c) for one in named) for kind, named in ids if len(named) > 1)]


def _off_path(parts: _Token, signer: bytes, anchors: Sequence[bytes], others: Sequence[bytes], stands: Stands) -> bool:
    """Rule 10, `named_certificate`: whether no path made of `anchors` and `others` agrees with the certificates named after
    the signer's. ValueError or IndexError: not read"""
    named = _essids(parts)
    if not named or any(len(ids) > 1 + MAX_NAMED for _, ids in named):
        return True
    given = _limited(named, others)
    each: List[List[bytes]] = []
    for kind, ids in named:
        for one in ids[1:]:
            certs = [c for c in dict.fromkeys([*anchors, *given]) if _names(one, kind, c)]
            each += [certs] if certs not in each else []
    if not each:
        return False
    hit = dict.fromkeys(c for certs in each for c in certs)
    # a certificate not named with the subject of one that is (a cross-certificate, a root made again) is another way up,
    # and would hide that the named one is of a path
    subjects = {_subject(c) for c in hit}
    free = [c for c in anchors if c not in hit and _subject(c) not in subjects]
    below = [c for c in given if c in hit or _subject(c) not in subjects]
    below += [c for c in anchors if c in hit and c not in below]   # an anchor may also be in the middle of a longer path

    def through_all(top: List[bytes], below: List[bytes]) -> bool:
        return stands(top, below) and not any(
            stands([c for c in top if c not in certs], [c for c in below if c not in certs]) for certs in each)

    def beyond(top: bytes) -> bool:
        """the path goes on above an anchor (or the signer, when it is one) up to `top`, which is named"""
        way = [c for c in [*below, *free] if c != top]
        return through_all([top], way) and (signer in anchors or not stands([top], [c for c in way if c not in anchors]))
    # a named one that is not given takes nothing away, so the path still stands without it: refused
    return not (any(through_all(top, below) for top in [*([c] for c in anchors if c in hit), free] if top)
                or any(beyond(c) for c in hit))


def token_problem(token: bytes, signer: bytes, anchors: Sequence[bytes], others: Sequence[bytes],
                  stands: Stands) -> Optional[str]:
    """Rule 10: one of PROBLEMS, or None. For a work that has verified the signature of `token` (a ContentInfo) with the
    certificate `signer`, and a path of it; the signature, the path and the imprint are not looked at here.

    `signer`, `anchors` and `others`: certificates in DER; `others` are those a path may go through (the token's, those
    given to build it). `stands(tops, below)`: whether a valid path of `signer` ends in one of `tops`, going through
    `below` alone (both taken from `anchors` and `others`); it is asked only when the token names more than its signer."""
    try:
        parts = _read(token)
        why = _form_problem(token, parts)
        if why is None and (not all(_names(ids[0], kind, signer) for kind, ids in _essids(parts))
                            or _off_path(parts, signer, anchors, others, stands)):
            why = "named_certificate"
        return why
    except (ValueError, IndexError):
        return "not_read"


def _ders(pem: bytes) -> List[Tuple[bytes, bytes]]:
    """(block, DER) of each certificate of a PEM that admitted_certificates gave"""
    return [(b, base64.b64decode(b"".join(b.split(b"\n")[1:-1]))) for b in _o._certificates(pem)]


def _pem(der: bytes) -> bytes:
    return b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"


def token_check(anchors: Optional[bytes], *, env: Mapping[str, str], timeout: float, untrusted: bytes = b"") -> Check:
    """The function that checks a token: check(token, hash name, imprint, at) -> (one of VERIFIED, VIOLATED and
    NOT_ESTABLISHED, one of WHY or "").

    `token` is a ContentInfo (a TimeStampResp holds it after its status), `at` the time the path and the algorithms are
    judged at (seconds since 1970, UTC). `anchors`: the certificates (PEM) the caller trusts, never one taken from the
    token; None: everything else is checked, and the answer is at best NOT_ESTABLISHED, `no_trust_anchor`. `untrusted`:
    certificates (PEM) to find the signer or build the path with. VIOLATED only for an imprint that is not the one
    asked and for a signature openssl finds false. Revocation is not checked."""
    def run(args: Sequence[str]):
        return _o.run_openssl(args, env=env, timeout=timeout)

    def by_openssl(folder: str, token: bytes, parts: _Token, at: int) -> Tuple[str, str]:
        def put(name: str, data: bytes) -> str:
            path = os.path.join(folder, name)
            with open(path, "wb") as f:
                f.write(data)
            return path
        signer, day = os.path.join(folder, "signer.pem"), day_of(at)
        r = run(["cms", "-verify", "-noverify", "-binary", "-inform", "DER", "-in", put("token.der", token), "-out",
                 os.devnull, "-signer", signer, *(["-certfile", put("given.pem", untrusted)] if untrusted else [])])
        if r.returncode != 0:
            if _BAD.search(r.stderr) and not _UNFIT.search(r.stderr):
                return VIOLATED, "signature"
            return NOT_ESTABLISHED, "no_signer" if b"signer certificate not found" in r.stderr else "signature_not_checked"
        if b"erification successful" not in r.stderr:   # exit 0 alone is no answer (rule 1)
            return NOT_ESTABLISHED, "signature_not_checked"
        with open(signer, "rb") as f:
            leaf = f.read()
        der = base64.b64decode(b"".join(leaf.split(b"-----")[2].split()))
        try:
            why = _signer_problem(parts, der)
        except (ValueError, IndexError):
            why = "signer_attributes"
        if why or _o.weak_token_signature(reply_of(token), at=day):
            return NOT_ESTABLISHED, why or "signature_digest"
        if anchors is None:
            return NOT_ESTABLISHED, "no_trust_anchor"
        if _o.path_key_problem([der], at=day):
            return NOT_ESTABLISHED, "key"
        roots, left = _o.admitted_certificates(anchors, at=day)
        if not roots:
            return NOT_ESTABLISHED, "key" if set(left) & set(_o.KEY_REASONS) else "no_trust_anchor"
        below, more = _o.admitted_certificates(b"".join(map(_pem, parts.certificates)) + untrusted, at=day)

        # shortcut: openssl builds on the first of two certificates of one name in `below` and does not go back; a valid
        # path beside it is then `path`, not established. Search the paths, as omega-evidence `another_path`, if a token
        # needs it
        def path(roots: bytes, below: bytes, above: bool = True) -> int:
            """0: none; 1: the path openssl builds on these files; 2: one of rule 3"""
            options = ["-attime", str(at), *(["-untrusted", put("below.pem", below)] if below else [])]

            def whole(ca_file: str) -> bool:
                return run(["verify", *_o.LOOSE, "-purpose", "timestampsign", "-CAfile", ca_file, "-no-CApath",
                            "-no-CAstore", *options, signer]).returncode == 0
            ca_file = put("anchors.pem", roots)
            if whole(ca_file):
                return 1
            one = above and _o.anchors_above(signer, ca_file, options, folder, run)
            return 2 if one and whole(one) else 0
        how = path(roots, below)
        if not how:
            # rule 6: `key` when a key left out is why. One that is only weak may be of a certificate off the path (a
            # file of many roots has some): then the files as given have no path either, and the word is `path`
            out = set(left + more) & set(_o.KEY_REASONS)
            if out == {"weak_key"} and not path(anchors, b"".join(map(_pem, parts.certificates)) + untrusted, False):
                out = set()
            return NOT_ESTABLISHED, "key" if out else "path"
        try:
            tops, rest = ([c for _, c in _ders(pem)] for pem in (roots, below))
            if _off_path(parts, der, tops, rest, lambda a, b: path(b"".join(map(_pem, a)), b"".join(map(_pem, b))) > 0):
                return NOT_ESTABLISHED, "signer_attributes"
        except (ValueError, IndexError):
            return NOT_ESTABLISHED, "signer_attributes"
        return VERIFIED, ""

    def check(token: bytes, name: str, imprint: bytes, at: int) -> Tuple[str, str]:
        if name not in OIDS:   # not a hash of HASHES: nothing is compared, so nothing is proven false
            return NOT_ESTABLISHED, "not_read"
        try:
            if _o.token_imprint(reply_of(token)) != (OIDS[name], imprint):
                return VIOLATED, "imprint"
            parts = _read(token)
            _o.token_time(reply_of(token))   # the accuracy too (rule 7)
            if _form_problem(token, parts):
                return NOT_ESTABLISHED, "not_read"
        except (ValueError, IndexError):
            return NOT_ESTABLISHED, "not_read"
        folder = private_tmpdir("nucleo-tst-")
        try:
            return by_openssl(folder, token, parts, at)
        except _o.NotRun:
            return NOT_ESTABLISHED, "not_run"
        finally:
            shutil.rmtree(folder, ignore_errors=True)
    return check
