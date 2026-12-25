#!/usr/bin/env python3
# Copyright 2026 Roberto Locatelli — Apache-2.0
"""interop.sigstore.verify_bundle(trusted_root=..., identity=...): a whole sigstore instance made here (CA, CT log, Rekor v1
and v2, timestamp authorities, with their keys, so that a lie can be signed as the truth is), and 49 vectors of
sigstore-conformance (tests/fixtures/sigstore_conformance_20261211.json, see NOTICE)."""
import base64
import copy
import datetime
import hashlib
import itertools
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from omega_evidence import timestamp  # noqa: E402
from omega_evidence.interop import dsse, sigstore as S  # noqa: E402

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519
    from cryptography.x509.oid import ExtendedKeyUsageOID as EKU, NameOID, ObjectIdentifier
    HAVE = True
except ImportError:
    HAVE = False

NOW = int(time.time())
HOUR = 3600
SAN = "https://github.com/o/r/.github/workflows/w.yml@refs/heads/main"
ISSUER = "https://token.actions.githubusercontent.com"
F = "1.3.6.1.4.1.57264.1."
WHO = {"san": SAN, "issuer": ISSUER}
ARTIFACT = b"an artifact"
SCT_LIST = "1.3.6.1.4.1.11129.2.4.2"


def b64(b):
    return base64.b64encode(b).decode()


def sha(b):
    return hashlib.sha256(b).digest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()


def when(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc)


def iso(t):
    return when(t).strftime("%Y-%m-%dT%H:%M:%SZ")


def spki(key):
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def der(c):
    return c.public_bytes(serialization.Encoding.DER)


def pem(c):
    return c.public_bytes(serialization.Encoding.PEM)


def sign(key, data):
    return key.sign(data) if isinstance(key, ed25519.Ed25519PrivateKey) else key.sign(data, ec.ECDSA(
        {256: hashes.SHA256, 384: hashes.SHA384, 521: hashes.SHA512}[key.curve.key_size]()))


# RFC 6962 section 2.1 and 2.1.1, as the recursion the RFC writes (the module walks the path the way RFC 9162 does)
def mth(d):
    if len(d) == 1:
        return sha(b"\0" + d[0])
    k = 1
    while k * 2 < len(d):
        k *= 2
    return sha(b"\1" + mth(d[:k]) + mth(d[k:]))


def path(m, d):
    if len(d) == 1:
        return []
    k = 1
    while k * 2 < len(d):
        k *= 2
    return path(m, d[:k]) + [mth(d[k:])] if m < k else path(m - k, d[k:]) + [mth(d[:k])]


class Instance:
    """a sigstore instance and everything it signs"""

    def __init__(self, d):
        self.d = d
        self.keys = {n: ec.generate_private_key(ec.SECP256R1()) for n in (
            "root", "int", "ct", "rekor", "tsaroot", "tsa1", "tsa2", "leaf", "leaf2", "managed")}
        self.keys["log2"] = ed25519.Ed25519PrivateKey.generate()
        self.certs = {}
        self.cert("root", ca=True)
        self.cert("int", "root", ca=True)
        self.cert("tsaroot", ca=True)
        self.cert("tsa1", "tsaroot", eku=EKU.TIME_STAMPING)
        self.cert("tsa2", "tsaroot", eku=EKU.TIME_STAMPING)
        self.leaf("leaf")
        self.leaf("leaf2")

    def cert(self, name, by=None, ca=False, eku=None, start=-HOUR * 24, end=HOUR * 24, cn=None, key=None, more=(), usage=True, bc=True,
             pathlen=None):
        key = self.keys[key or name]
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn or name)] if cn != "" else [])
        b = x509.CertificateBuilder(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, by)]) if by else subject, subject,
                                    key.public_key(), x509.random_serial_number(), when(NOW + start), when(NOW + end))
        if bc:
            b = b.add_extension(x509.BasicConstraints(ca, pathlen), True)
        b = b.add_extension(x509.KeyUsage(usage and not ca, False, False, False, not usage, ca, False, False, False), True)
        if eku:
            b = b.add_extension(x509.ExtendedKeyUsage([eku]), True)
        for oid, v in more:
            b = b.add_extension(v if isinstance(v, x509.ExtensionType) else x509.UnrecognizedExtension(
                ObjectIdentifier(oid), v), False)
        c = b.sign(self.keys[by or name], hashes.SHA256())
        self.certs[name] = c
        return c

    def sct(self, tbs, at=None, key="ct", ext=b"", issuer="int", log="ct"):
        at = (NOW if at is None else at) * 1000
        signed = (b"\0\0" + at.to_bytes(8, "big") + b"\0\1" + sha(spki(self.keys[issuer])) + len(tbs).to_bytes(3, "big") + tbs
                  + len(ext).to_bytes(2, "big") + ext)
        sig = sign(self.keys[key], signed)
        raw = (b"\0" + sha(spki(self.keys[log])) + at.to_bytes(8, "big") + len(ext).to_bytes(2, "big") + ext + b"\4\3"
               + len(sig).to_bytes(2, "big") + sig)
        return len(raw).to_bytes(2, "big") + raw

    def leaf(self, name, scts=({},), eku="code", start=-600, end=600, by="int", exts=None, san=None, **kw):
        eku = EKU.CODE_SIGNING if eku == "code" else eku
        exts = {F + "1": ISSUER.encode(), F + "8": b"\x0c" + bytes([len(ISSUER)]) + ISSUER.encode(),
                F + "12": b"\x0c\x03o/r"} if exts is None else exts
        more = [("", x509.SubjectAlternativeName(san or [x509.UniformResourceIdentifier(SAN)]))] + list(exts.items())
        self.keys.setdefault(name, ec.generate_private_key(ec.SECP256R1()))
        c = self.cert(name, by, eku=eku, start=start, end=end, cn="", more=more, **kw)
        if scts:
            # the same certificate with the SCT list in it: serial and dates are those of the precertificate
            blob = b"".join(self.sct(c.tbs_certificate_bytes, **s) for s in scts)
            blob = len(blob).to_bytes(2, "big") + blob
            size = len(blob).to_bytes(2, "big").lstrip(b"\0")
            octets = b"\x04" + (b"" if len(blob) < 128 else bytes([128 + len(size)])) + size + blob
            b = x509.CertificateBuilder(c.issuer, c.subject, c.public_key(), c.serial_number, c.not_valid_before_utc,
                                        c.not_valid_after_utc)
            for e in c.extensions:
                b = b.add_extension(e.value, e.critical)
            c = b.add_extension(x509.UnrecognizedExtension(ObjectIdentifier(SCT_LIST), octets), False).sign(
                self.keys[by], hashes.SHA256())
            self.certs[name] = c
        return c

    def token(self, data, tsa="tsa1", embed=False):
        def p(n):
            return os.path.join(self.d, n)
        for n, v in (("tsa.pem", pem(self.certs[tsa])), ("serial", b"01\n"), ("tsa.key", self.keys[tsa].private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())), ("ts.cnf", (
                    "[t]\nserial = %s\nsigner_digest = sha256\ndefault_policy = 1.2.3.4\ndigests = sha256\n"
                    "ess_cert_id_alg = sha256\n" % p("serial").replace("\\", "/")).encode())):
            with open(p(n), "wb") as f:
                f.write(v)
        subprocess.run(["openssl", "ts", "-query", "-digest", sha(data).hex(), "-sha256", "-no_nonce", "-out", p("q")]
                       + ["-cert"] * embed, check=True, capture_output=True)
        subprocess.run(["openssl", "ts", "-reply", "-config", p("ts.cnf"), "-section", "t", "-queryfile", p("q"), "-signer",
                        p("tsa.pem"), "-inkey", p("tsa.key"), "-out", p("r")], check=True, capture_output=True)
        with open(p("r"), "rb") as f:
            return b64(f.read())

    def checkpoint(self, log, size, root, origin=None, name=None, hint=None, signer=None, edit=str):
        name = name or log + ".mock"
        text = edit(f"{origin or name}\n{size}\n{b64(root)}\n")     # `edit` before the signature: a note the log signed so
        return text + f"\n— {name} {b64((hint or sha(spki(self.keys[log]))[:4]) + sign(self.keys[signer or log], text.encode()))}\n"

    def entry(self, body, log="rekor", at=None, promise=True, proof=True, others=6, index=3, at_log=77, **cp):
        at = NOW if at is None else at
        raw = body if isinstance(body, bytes) else canon(body)
        parsed = body if isinstance(body, dict) else {}
        log_id = sha(spki(self.keys[log]))
        e = {"logIndex": str(at_log), "logId": {"keyId": b64(log_id)}, "canonicalizedBody": b64(raw),
             "kindVersion": {"kind": str(parsed.get("kind", "dsse")), "version": str(parsed.get("apiVersion", "0.0.1"))}}
        if promise:
            e["integratedTime"] = str(at)
            e["inclusionPromise"] = {"signedEntryTimestamp": b64(sign(self.keys[log], canon(
                {"body": b64(raw), "integratedTime": at, "logID": log_id.hex(), "logIndex": at_log})))}
        if proof:
            leaves = [b"other %d" % i for i in range(others)]
            leaves.insert(index, raw)
            e["inclusionProof"] = {"logIndex": str(index), "rootHash": b64(mth(leaves)), "treeSize": str(len(leaves)),
                                   "hashes": [b64(h) for h in path(index, leaves)],
                                   "checkpoint": {"envelope": self.checkpoint(log, len(leaves), mth(leaves), **cp)}}
        return e

    def bundle(self, kind="dsse", key="leaf", token=None, version=".v0.3+json", lie=None, artifact=ARTIFACT, **kw):
        """a bundle signed by `key`, logged as `kind`; `lie(body)` changes the body BEFORE the log signs it"""
        managed = key.startswith("managed")
        verifier = (b"-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(spki(self.keys[key])) + b"-----END PUBLIC KEY-----\n"
                    if managed else pem(self.certs[key]))
        if kind in ("dsse", "intoto", "pae2"):
            payload = canon({"_type": dsse.STATEMENT_TYPE, "subject": [{"name": "a", "digest": {
                "sha256": sha(artifact).hex()}}], "predicateType": "https://example.org/p", "predicate": {}})
            signed = dsse.pae(dsse.PAYLOAD_TYPE, payload)
        else:
            payload, signed = None, artifact
        sig = sign(self.keys[key], signed)
        alg = {384: "384", 521: "512"}.get(getattr(getattr(self.keys[key], "curve", None), "key_size", 0), "256")
        digest = hashlib.new("sha" + alg, signed).digest()
        if kind == "dsse":
            body = {"apiVersion": "0.0.1", "kind": "dsse", "spec": {
                "envelopeHash": {"algorithm": "sha256", "value": "0" * 64},
                "payloadHash": {"algorithm": "sha256", "value": sha(payload).hex()},
                "signatures": [{"signature": b64(sig), "verifier": b64(verifier)}]}}
        elif kind == "intoto":
            body = {"apiVersion": "0.0.2", "kind": "intoto", "spec": {"content": {
                "envelope": {"payload": b64(b64(payload).encode()), "payloadType": dsse.PAYLOAD_TYPE, "signatures": [
                    {"sig": b64(b64(sig).encode()), "publicKey": b64(verifier)}]},
                "hash": {"algorithm": "sha256", "value": "0" * 64},
                "payloadHash": {"algorithm": "sha256", "value": sha(payload).hex()}}}}
        elif kind == "hashed1":
            body = {"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": {
                "data": {"hash": {"algorithm": "sha" + alg, "value": digest.hex()}},
                "signature": {"content": b64(sig), "publicKey": {"content": b64(verifier)}}}}
        else:   # hashed2, pae2: Rekor v2
            kw = {"log": "log2", "promise": False, **kw}
            raw = {"rawBytes": b64(spki(self.keys[key]) if managed else der(self.certs[key]))}
            body = {"apiVersion": "0.0.2", "kind": "hashedrekord", "spec": {"hashedRekordV002": {
                "data": {"algorithm": "SHA2_" + alg, "digest": b64(digest)},
                "signature": {"content": b64(sig), "verifier": {"keyDetails": {
                    "256": "PKIX_ECDSA_P256_SHA_256", "384": "PKIX_ECDSA_P384_SHA_384", "512": "PKIX_ECDSA_P521_SHA_512"}[alg], **(
                    {"publicKey": raw} if managed else {"x509Certificate": raw})}}}}}
        if lie:
            body = lie(body) or body
        vm = {"tlogEntries": [self.entry(body, **kw)]}
        vm.update({"publicKey": {"hint": "k"}} if managed else {"certificate": {"rawBytes": b64(der(self.certs[key]))}})
        if token:
            vm["timestampVerificationData"] = {"rfc3161Timestamps": [{"signedTimestamp": self.token(sig, token)}]}
        out = {"mediaType": "application/vnd.dev.sigstore.bundle" + version, "verificationMaterial": vm}
        if payload is None:
            out["messageSignature"] = {"messageDigest": {"algorithm": "SHA2_" + alg, "digest": b64(digest)},
                                       "signature": b64(sig)}
        else:
            out["dsseEnvelope"] = {"payload": b64(payload), "payloadType": dsse.PAYLOAD_TYPE, "signatures": [
                {"sig": b64(sig), **({"keyid": "k"} if managed else {})}]}
        return out

    def log(self, name, details="PKIX_ECDSA_P256_SHA_256"):
        return {"baseUrl": "https://%s.mock" % name, "hashAlgorithm": "SHA2_256", "publicKey": {
            "rawBytes": b64(spki(self.keys[name])), "keyDetails": details, "validFor": {"start": iso(NOW - HOUR * 9)}},
            "logId": {"keyId": b64(sha(spki(self.keys[name])))}}

    def authority(self, *names, start=-HOUR * 9, end=HOUR * 9):
        return {"subject": {"organization": "mock", "commonName": names[-1]}, "uri": "https://" + names[0],
                "certChain": {"certificates": [{"rawBytes": b64(der(self.certs[n]))} for n in names]},
                "validFor": {"start": iso(NOW + start), "end": iso(NOW + end)}}

    def root(self):
        return {"mediaType": S.TRUSTED_ROOT_MEDIA_TYPES[0], "tlogs": [self.log("rekor"), self.log("log2", "PKIX_ED25519")],
                "certificateAuthorities": [self.authority("int", "root")], "ctlogs": [self.log("ct")],
                "timestampAuthorities": [self.authority("tsa1", "tsaroot")]}


def failed(r):
    return {k: v for k, v in r["checks"].items() if v is not True}


@unittest.skipUnless(HAVE and shutil.which("openssl"), "needs the cryptography package and openssl")
class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        global NOW   # each class its own: certificates last ten minutes, and the file runs openssl over 2,000 times
        NOW = int(time.time())
        td = tempfile.TemporaryDirectory()
        cls.addClassCleanup(td.cleanup)
        cls.m = Instance(td.name)
        cls.tr = cls.m.root()

    def go(self, b, root=None, artifact=ARTIFACT, **kw):
        return S.verify_bundle(b, artifact=artifact, trusted_root=self.tr if root is None else root, **kw)

    def ok(self, b, *a, **kw):
        r = self.go(b, *a, **kw)
        self.assertIs(r["verified"], True, (r["error"], r["checks"]))
        return r

    def refused(self, why, want, b, *a, **kw):
        """verified False, EXACTLY the checks `want` not True, and the reason"""
        r = self.go(b, *a, **kw)
        self.assertIs(r["verified"], False)
        self.assertEqual(failed(r), want, r["error"])
        self.assertIn(why, r["error"])
        return r

    def changed(self, change):
        r = copy.deepcopy(self.tr)
        change(r)
        return r


BODY, PROMISE, CHECKPOINT, PROOF = ("tlog[0]." + n for n in ("body", "inclusion_promise", "checkpoint", "inclusion_proof"))
TIME, CHAIN = "signing_time_in_certificate", "certificate_chain"


class Accepted(Base):
    def test_every_kind_of_entry(self):
        for kind, token, promise in (("dsse", None, True), ("intoto", None, True), ("hashed1", None, True),
                                     ("hashed2", "tsa1", False), ("pae2", "tsa1", False), ("dsse", "tsa1", True),
                                     ("dsse", "tsa1", False)):
            with self.subTest(kind=kind, token=token, promise=promise):
                b = self.m.bundle(kind, token=token, promise=promise)
                r = self.ok(json.dumps(b), json.dumps(self.tr).encode(), identity=WHO)
                names = {"signature", "artifact", TIME, CHAIN, "sct", CHECKPOINT, PROOF, BODY, "identity"}
                names |= ({PROMISE} if promise else set()) | ({"rfc3161[0]"} if token else set())
                self.assertEqual(set(r["checks"]), names)
                self.assertEqual([e["verified"] for e in r["tlog_entries"]], [True])
                # revocation, the root itself, witnesses; and the index and time of the entry, when no promise signs them
                self.assertEqual(len(r["not_verified"]), 3 if promise else 4, r["not_verified"])
                self.assertIs("the log_index and integrated_time of tlog[0]" in "".join(r["not_verified"]), not promise)
                self.assertEqual([(t["verified"], t["authority"], "gen_time" in t, t.get("imprint_ok")) for t in r["timestamps"]],
                                 [(True, "https://tsa1", True, True)] if token else [])

    def test_without_identity_the_result_says_so(self):
        r = self.ok(self.m.bundle())
        self.assertIn(S.NO_IDENTITY, r["not_verified"])
        self.assertIn("anyone can get a Fulcio certificate", S.NO_IDENTITY)
        self.assertEqual((r["certificate"]["san"], r["certificate"]["fulcio"]),
                         ([SAN], {F + "1": ISSUER, F + "8": ISSUER, F + "12": "o/r"}))

    def test_a_key_the_caller_manages(self):
        key = self.m.keys["managed"].public_key().public_bytes(serialization.Encoding.PEM,
                                                               serialization.PublicFormat.SubjectPublicKeyInfo)
        for kind in ("dsse", "hashed1", "hashed2"):
            r = self.ok(self.m.bundle(kind, "managed"), public_key=key)
            self.assertFalse({TIME, CHAIN, "sct"} & set(r["checks"]))
            self.assertIn("whose key signed", "".join(r["not_verified"]))
            self.assertEqual(len(r["not_verified"]), 5 if kind == "hashed2" else 4, r["not_verified"])
        self.refused("no certificate, so no identity", {"identity": False}, self.m.bundle("dsse", "managed"), public_key=key,
                     identity=WHO)
        self.m.keys["managed ed"] = ed25519.Ed25519PrivateKey.generate()
        self.ok(self.m.bundle("dsse", "managed ed"), public_key=self.m.keys["managed ed"].public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        # no time in the bundle: the log's key must be valid now
        ended = self.changed(lambda r: r["tlogs"][1]["publicKey"]["validFor"].update(end=iso(NOW - 60)))
        self.refused("outside the validFor of the log's key", {CHECKPOINT: False}, self.m.bundle("hashed2", "managed"), ended,
                     public_key=key)

    def test_the_pairs_of_curve_and_hash_of_the_registry(self):
        for curve, alg, other in ((ec.SECP384R1(), "384", hashes.SHA256()), (ec.SECP521R1(), "512", hashes.SHA384())):
            self.m.keys["big"] = self.m.keys["managed big"] = big = ec.generate_private_key(curve)
            self.m.leaf("big")
            key = big.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
            for kind in ("dsse", "intoto", "hashed1", "hashed2", "pae2"):
                with self.subTest(alg=alg, kind=kind):
                    token = "tsa1" if kind in ("hashed2", "pae2") else None
                    self.ok(self.m.bundle(kind, "big", token))
                    self.ok(self.m.bundle(kind, "big", token), public_key=key)
                    self.ok(self.m.bundle(kind, "managed big"), public_key=key)
            b = self.m.bundle("hashed1", "big")
            self.ok(b, artifact=None)                                    # over the bundle's messageDigest
            self.refused("pass the artifact's bytes", {"artifact": None}, b, artifact=None, artifact_sha256=sha(ARTIFACT).hex())
            self.refused("its SHA-%s differs" % alg, {"signature": False, "artifact": False, BODY: False}, b, artifact=b"other")
            del b["messageSignature"]["messageDigest"]
            self.ok(b)
            self.refused("pass the artifact's bytes", {"signature": None, "artifact": None, BODY: None}, b, artifact=None,
                         artifact_sha256=sha(ARTIFACT).hex())
            # the same key with another hash: P-384 with SHA-256 is a pair sigstore_common.proto deprecates
            b = self.m.bundle("hashed1", "big")
            b["messageSignature"]["signature"] = b64(big.sign(ARTIFACT, ec.ECDSA(other)))
            self.refused("does not verify over the artifact", {"signature": False, BODY: False}, b)
            self.refused("does not verify over the digest", {"signature": False, BODY: False}, b, artifact=None)
            b["messageSignature"]["messageDigest"] = {"algorithm": "SHA2_256", "digest": b64(sha(ARTIFACT))}
            self.refused("SHA-%s only" % alg, {"signature": None, BODY: None}, b)
            b = self.m.bundle("dsse", "big")
            e = b["dsseEnvelope"]
            e["signatures"][0]["sig"] = b64(big.sign(dsse.pae(e["payloadType"], base64.b64decode(e["payload"])), ec.ECDSA(other)))
            self.refused("does not verify with the key (ecdsa-p%d" % curve.key_size, {"signature": False, BODY: False}, b)
            # a log that signed an entry with another algorithm than the key's

            def details(body):
                body["spec"]["hashedRekordV002"]["signature"]["verifier"]["keyDetails"] = "PKIX_ECDSA_P384_SHA_256"

            def digest(body):
                body["spec"]["hashedRekordV002"]["data"] = {"algorithm": "SHA2_256", "digest": b64(sha(ARTIFACT))}

            def digest1(body):
                body["spec"]["data"]["hash"] = {"algorithm": "sha256", "value": sha(ARTIFACT).hex()}
            for kind, lie in (("hashed2", details), ("hashed2", digest), ("hashed1", digest1)):
                self.refused("entry body", {BODY: False}, self.m.bundle(kind, "big", "tsa1", lie=lie))
            # DSSE names no algorithm: interop.dsse, for every other caller, reads the keys it read before
            env = self.m.bundle("dsse", "big")["dsseEnvelope"]
            self.assertIn("unsupported key: ECDSA on " + curve.name, dsse.from_dsse(env, public_key=key)["error"])
            with self.assertRaisesRegex(ValueError, r"\(supported: Ed25519, ECDSA P-256 with SHA-256\)"):
                dsse.load_public_key(key)
            self.assertIs(dsse.from_dsse(env, public_key=key, sigstore_keys=True)["verified"], True)

    def test_an_ed25519_key_has_no_hashedrekord(self):
        self.m.keys["managed ed"] = k = ed25519.Ed25519PrivateKey.generate()
        key = k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.refused("pure Ed25519", {BODY: False}, self.m.bundle("pae2", "managed ed"), public_key=key)
        self.refused("with ECDSA only", {"signature": None, BODY: None}, self.m.bundle("hashed1", "managed ed"), public_key=key)

    def test_a_signature_is_not_an_identity(self):
        """(r, n-s) is as valid as (r, s) to ECDSA: it is another signature for the log entry, which names one"""
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
        n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
        b = self.m.bundle("hashed1")
        self.ok(b)
        r, s = decode_dss_signature(base64.b64decode(b["messageSignature"]["signature"]))
        b["messageSignature"]["signature"] = b64(encode_dss_signature(r, n - s))
        self.refused("its signature is not the one", {BODY: False}, b)
        # an entry given twice is two entries in the result, and no check counts them
        b = self.m.bundle("hashed1")
        b["verificationMaterial"]["tlogEntries"] *= 2
        self.ok(b)

    def test_the_entry_whose_check_fails_is_named(self):
        b = self.m.bundle()
        b["verificationMaterial"]["tlogEntries"][0]["logIndex"] = "6"     # the promise signs another
        r = self.go(b)
        self.assertEqual((r["verified"], r["tlog_entries"][0]["verified"]), (False, False))
        b = self.m.bundle(token="tsa1")
        b["dsseEnvelope"]["signatures"][0]["sig"] = b64(b"0")
        r = self.go(b)
        self.assertIs(r["checks"]["signing_time_in_certificate"], True)
        self.assertNotIn("falls outside", r["error"])

    def test_no_artifact_given_is_said(self):
        for kind in ("dsse", "hashed1"):
            for kw in ({}, {"trusted_root": self.tr, "identity": WHO}):
                b = self.m.bundle(kind)
                r = S.verify_bundle(b, **kw)
                self.assertEqual((r["verified"], r["not_verified"].count(S.NO_ARTIFACT)), (True, 1))
                for given in ({"artifact": ARTIFACT}, {"artifact_sha256": sha(ARTIFACT).hex()}):
                    self.assertNotIn(S.NO_ARTIFACT, S.verify_bundle(b, **given, **kw)["not_verified"])

    def test_index_and_time_no_promise_signs(self):
        b = self.m.bundle("hashed2", token="tsa1")
        b["verificationMaterial"]["tlogEntries"][0].update(logIndex="999999", integratedTime="1")     # anyone can write them
        self.assertIn("the log_index and integrated_time of tlog[0]", "".join(self.ok(b)["not_verified"]))

    def test_a_chain_in_a_v03_bundle(self):
        """sigstore_bundle.proto: "form (3) MUST be used"; sigstore-python, sigstore-js and sigstore-go refuse it too"""
        for v, want in ((".v0.3+json", False), ("+json;version=0.3", False), ("+json;version=0.2", True)):
            b = self.m.bundle(version=v)
            vm = b["verificationMaterial"]
            vm["x509CertificateChain"] = {"certificates": [vm.pop("certificate")]}
            for r in (self.go(b), S.verify_bundle(b, artifact=ARTIFACT)):
                self.assertIs(r["verified"], want, r["error"])
                self.assertTrue(want or "not x509CertificateChain" in r["error"])

    def test_what_anyone_can_write_is_a_reason_not_a_traceback(self):
        b = self.m.bundle()
        b["dsseEnvelope"]["payloadType"] = "\ud800"
        for r in (self.go(b), S.verify_bundle(b)):
            self.assertIs(r["verified"], False)
        leaf = der(self.m.certs["leaf"])
        for old, new, why in ((b"\x0c\x03int", b"\x0c\x03\xff\xff\xff", "names are not read"),
                              (b"\x0c\x03int", b"\x02\x03int", "names are not read"),
                              (bytes.fromhex("2a8648ce3d030107"), bytes.fromhex("2a8648ce3d03017f"), "unsupported key")):
            self.assertIn(old, leaf)
            bad = leaf.replace(old, new)
            b = self.m.bundle()
            b["verificationMaterial"]["certificate"]["rawBytes"] = b64(bad)
            for r in (self.go(b), S.verify_bundle(b)):
                self.assertIs(r["verified"], False)
                self.assertIn(why, r["error"])
        self.assertIn("unsupported key", dsse.from_dsse(b["dsseEnvelope"], public_key=bad)["error"])
        ca = der(self.m.certs["int"])
        self.assertIn("is not read", self.go(self.m.bundle(), self.changed(lambda r: r["certificateAuthorities"][0]["certChain"][
            "certificates"][0].update(rawBytes=b64(ca.replace(b"\x0c\x03int", b"\x0c\x03\xff\xff\xff")))))["error"])

    def test_a_statement_v01_is_refused_with_its_reason(self):
        b = self.m.bundle()
        b["dsseEnvelope"]["payload"] = b64(canon({"_type": "https://in-toto.io/Statement/v0.1", "subject": [], "predicateType": "x"}))
        for root in (None, self.tr):
            r = S.verify_bundle(b, trusted_root=root)
            self.assertIs(r["verified"], False)
            self.assertIn("https://in-toto.io/Statement/v0.1", r["error"])
            self.assertIn(S.OLD_STATEMENT, r["not_verified"])
        self.assertIn("npm's publish attestations", S.OLD_STATEMENT)
        self.assertNotIn(S.OLD_STATEMENT, self.ok(self.m.bundle())["not_verified"])
        b = self.m.bundle()
        b["dsseEnvelope"]["signatures"][0]["sig"] = self.m.bundle()["dsseEnvelope"]["signatures"][0]["sig"][:-8] + "AAAAAAA="
        r = self.refused("does not verify", {"signature": False, BODY: False}, b)
        self.assertNotIn(S.OLD_STATEMENT, r["not_verified"])

    def test_the_old_result_without_a_trusted_root(self):
        r = S.verify_bundle(self.m.bundle(token="tsa1"), artifact=ARTIFACT)
        self.assertEqual(r["checks"], {"signature": True, "artifact": True, "rfc3161[0]": None, TIME: None})
        self.assertEqual(r["not_verified"], list(S.NOT_VERIFIED))
        self.assertEqual(set(r["certificate"]), {"sha256", "read", "subject", "issuer", "not_before", "not_after", "san"})
        self.assertEqual([e["verified"] for e in r["tlog_entries"]], [None])

    def test_v01_promise_alone(self):
        v = "+json;version=0.1"
        r = self.ok(self.m.bundle(version=v, proof=False))
        self.assertIn("the log's signed promise only", "".join(r["not_verified"]))
        b = self.m.bundle(version=v)
        del b["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["checkpoint"]
        self.assertIn("no signed checkpoint", "".join(self.ok(b)["not_verified"]))
        self.refused("must carry the log's inclusion promise", {PROMISE: False},
                     self.m.bundle(version=v, promise=False, token="tsa1"))
        for v in ("+json;version=0.2", "+json;version=0.3", ".v0.3+json"):
            self.refused("no inclusion proof", {PROOF: False}, self.m.bundle(version=v, proof=False))

    def test_certificates_a_bundle_carries_are_not_used(self):
        b = self.m.bundle(version="+json;version=0.2")
        vm = b["verificationMaterial"]
        chain = [vm.pop("certificate")] + [{"rawBytes": b64(der(self.m.certs[n]))} for n in ("int", "root")]
        vm["x509CertificateChain"] = {"certificates": chain}
        self.ok(b)                       # superfluous: ignored, as sigstore_bundle.proto says
        self.refused("no valid chain", {CHAIN: False, "sct": False}, b, self.changed(      # and no help
            lambda r: r["certificateAuthorities"][0]["certChain"]["certificates"].pop(0)))

    def test_the_artifact_or_its_digest(self):
        for b in (self.m.bundle("hashed1"), self.m.bundle("hashed2", token="tsa1")):
            self.ok(b, artifact=None)                                    # over the bundle's messageDigest
            self.ok(b, artifact=None, artifact_sha256=sha(ARTIFACT).hex())
            del b["messageSignature"]["messageDigest"]
            self.ok(b)
            self.ok(b, artifact=None, artifact_sha256=sha(ARTIFACT).hex())
            self.refused("no artifact", {"signature": None, BODY: None}, b, artifact=None)

    def test_the_first_entry_of_a_log(self):
        b = self.m.bundle(at_log=0, index=0)
        e = b["verificationMaterial"]["tlogEntries"][0]
        del e["logIndex"], e["inclusionProof"]["logIndex"]      # proto3 JSON leaves a 0 out
        self.ok(b)

    def test_null_is_not_set_in_a_trusted_root(self):
        def nulls(r):
            r["tlogs"][0].update(checkpointKeyId=None, operator=None)
            r["tlogs"][0]["publicKey"]["validFor"]["end"] = None
        self.ok(self.m.bundle(), self.changed(nulls))

    def test_null_is_not_set_in_a_bundle(self):
        """ProtoJSON; npm's bundles of 2023 carry "timestampVerificationData": null and "inclusionProof": null"""
        b = self.m.bundle(version="+json;version=0.1", proof=False)
        b["verificationMaterial"].update(timestampVerificationData=None, publicKey=None)
        b["verificationMaterial"]["tlogEntries"][0]["inclusionProof"] = None
        b["messageSignature"] = None
        self.ok(b)
        self.assertIs(S.verify_bundle(b, artifact=ARTIFACT)["verified"], True)
        for change, why in (({"zz": None}, "unknown field 'zz' in VerificationMaterial"),        # still closed
                            ({"tlog_entries": None}, "'tlogEntries' given twice")):
            self.assertIn(why, self.go(dict(b, verificationMaterial=dict(b["verificationMaterial"], **change)))["error"])
        self.assertIn("unknown field 'zz'", self.go(self.m.bundle(), dict(self.tr, zz=None))["error"])

    def test_trusted_root_forms(self):
        b = self.m.bundle()
        for mt in (".v0.1+json", ".v0.2+json", "+json;version=0.1"):
            self.ok(b, dict(self.tr, mediaType="application/vnd.dev.sigstore.trustedroot" + mt))

        def operators(r):
            for x in (r["tlogs"][0], r["ctlogs"][0], r["certificateAuthorities"][0], r["timestampAuthorities"][0]):
                x["operator"] = "sigstore.example"
        self.ok(b, self.changed(operators))
        self.assertIn("operator is not a string", self.go(b, self.changed(lambda r: r["ctlogs"][0].update(operator=5)))["error"])
        self.ok(b, self.changed(lambda r: r["tlogs"][0].update(baseUrl="https://rekor.mock/")))
        # the proto's own field names
        self.ok(b, json.loads(json.dumps(self.tr).replace("publicKey", "public_key").replace("validFor", "valid_for")))

    def test_log_keys(self):
        for curve, details in ((ec.SECP384R1(), "PKIX_ECDSA_P384_SHA_384"), (ec.SECP521R1(), "PKIX_ECDSA_P521_SHA_512")):
            self.m.keys["big"] = ec.generate_private_key(curve)
            root = self.changed(lambda r: r["tlogs"].append(self.m.log("big", details)))   # noqa: B023
            b = self.m.bundle(log="big")
            self.ok(b, root)
            root["tlogs"][-1]["publicKey"]["keyDetails"] = "PKIX_RSA_PKCS1V15_2048_SHA256"
            self.refused("not checked here", {PROMISE: None, TIME: None, CHAIN: None, CHECKPOINT: None}, b, root)
            root["tlogs"][-1]["publicKey"]["keyDetails"] = "PKIX_ECDSA_P256_SHA_256"
            self.assertIn("is not a PKIX_ECDSA_P256_SHA_256 key", self.go(b, root)["error"])

    def test_checkpoint_key_id(self):
        b = self.m.bundle()
        self.ok(b, self.changed(lambda r: r["tlogs"][0].update(checkpointKeyId={"keyId": r["tlogs"][0]["logId"]["keyId"]})))
        self.refused("no signature by 'rekor.mock'", {CHECKPOINT: False}, b,
                     self.changed(lambda r: r["tlogs"][0].update(checkpointKeyId={"keyId": b64(b"abcd")})))


class Identity(Base):
    def test_exact(self):
        b = self.m.bundle()
        self.ok(b, identity=dict(WHO, **{F + "12": "o/r"}))
        for change, why in (({"san": SAN + "x"}, "subjectAltName"), ({"san": SAN[:-1]}, "subjectAltName"),
                            ({"issuer": ISSUER + "/"}, "OIDC issuer"), ({F + "12": "o/R"}, F + "12"), ({F + "13": "x"}, F + "13")):
            r = self.refused(why, {"identity": False}, b, identity=dict(WHO, **change))
            self.assertIn("that the identity in the certificate is the expected one", r["not_verified"])

    def test_issuer_extensions(self):
        good = b"\x0c" + bytes([len(ISSUER)]) + ISSUER.encode()
        for n, (exts, want) in enumerate((({F + "1": ISSUER.encode()}, True), ({F + "8": good}, True), ({}, False),
                                          ({F + "1": b"https://evil", F + "8": good}, False),
                                          ({F + "1": ISSUER.encode(), F + "8": good[2:]}, False),
                                          ({F + "1": b"\xff"}, False))):
            self.m.leaf("id%d" % n, exts=exts)
            r = self.go(self.m.bundle(key="id%d" % n), identity=WHO)
            self.assertEqual((r["verified"], r["checks"]["identity"]), (want, want), (n, r["error"]))

    def test_extensions_that_hold_a_raw_string(self):
        raw = {F + n: "value " + n for n in "23456"}                # oid-info.md: 1.1 to 1.6; from 1.8 a DER UTF8String
        self.m.leaf("raw", exts={F + "1": ISSUER.encode(), F + "9": b"value 9", **{k: v.encode() for k, v in raw.items()}})
        b = self.m.bundle(key="raw")
        self.assertIsNone(self.ok(b, identity=dict(WHO, **raw))["certificate"]["fulcio"][F + "9"])
        self.refused(F + "9", {"identity": False}, b, identity=dict(WHO, **{F + "9": "value 9"}))

    def test_other_name(self):
        self.m.leaf("on", san=[x509.OtherName(ObjectIdentifier(F + "7"), b"\x0c\x04user")])
        self.ok(self.m.bundle(key="on"), identity=dict(WHO, san="user"))
        self.m.leaf("on2", san=[x509.OtherName(ObjectIdentifier("1.2.3"), b"\x0c\x04user")])      # not Fulcio's type
        self.refused("subjectAltName", {"identity": False}, self.m.bundle(key="on2"), identity=dict(WHO, san="user"))

    def test_arguments(self):
        b = self.m.bundle()
        for bad in ({}, {"san": SAN}, {"issuer": ISSUER}, dict(WHO, email="x"), dict(WHO, san=""), dict(WHO, san=1), [WHO], "x",
                    dict(WHO, **{"2.5.29.17": "x"}), dict(WHO, **{F + "12\n": "x"}), dict(WHO, **{F[:-1]: "x"}),
                    {"san": SAN, "issuer": ISSUER, 5: "x"}):
            self.assertIn("identity needs", self.go(b, identity=bad)["error"], bad)
        self.assertIn("identity needs trusted_root", S.verify_bundle(b, artifact=ARTIFACT, identity=WHO)["error"])
        for kw in ({"tsa_ca_file": "x"}, {"tsa_untrusted": "x"}, {"tsa_at_gen_time": False}):
            self.assertIn("trusted_root names the timestamp", self.go(b, **kw)["error"])


class Times(Base):
    def gen(self, b):
        return timestamp.gen_time_of(b["verificationMaterial"]["timestampVerificationData"]["rfc3161Timestamps"][0][
            "signedTimestamp"])

    def test_every_window_is_checked_and_closed(self):
        one, v2 = self.m.bundle(), self.m.bundle("hashed2", token="tsa1")
        g = self.gen(v2)
        no_time = {TIME: None, CHAIN: None, CHECKPOINT: None}
        for b, t, at, want in (
                (one, NOW, lambda r: r["tlogs"][0]["publicKey"], {PROMISE: False, **no_time}),
                (one, NOW, lambda r: r["certificateAuthorities"][0], {CHAIN: False}),
                (one, NOW, lambda r: r["ctlogs"][0]["publicKey"], {"sct": False}),
                (v2, g, lambda r: r["timestampAuthorities"][0], {"rfc3161[0]": False, **no_time}),
                (v2, g, lambda r: r["certificateAuthorities"][0], {CHAIN: False}),
                (v2, g, lambda r: r["tlogs"][1]["publicKey"], {CHECKPOINT: False})):
            def window(**kw):
                return self.changed(lambda r: at(r).update(validFor=kw))   # noqa: B023
            self.ok(b, window(start=iso(t), end=iso(t)))
            self.refused("validFor", want, b, window(start=iso(t + 1)))
            self.refused("validFor", want, b, window(start=iso(t - 9), end=iso(t - 1)))
            self.refused("validFor", want, b, window(start=iso(t - 9), end=iso(t - 1)[:-1] + ".999999999Z"))

    def test_both_times_count(self):
        # a token now, an entry ten hours ago: the certificate was not valid at both
        self.refused("falls outside", {TIME: False, CHAIN: False}, self.m.bundle(token="tsa1", at=NOW - 601))
        self.refused("falls outside", {TIME: False, CHAIN: False}, self.m.bundle(at=NOW + 601))
        # proto3 JSON leaves a 0 out: an integratedTime the log signed as 0 is 1970, not "no time"
        b = self.m.bundle(at=0)
        del b["verificationMaterial"]["tlogEntries"][0]["integratedTime"]
        self.refused("integratedTime 1970-01-01T00:00:00Z is outside", {PROMISE: False, TIME: None, CHAIN: None, CHECKPOINT: None}, b)
        self.ok(self.m.bundle(token="tsa1", at=NOW - 600))
        self.assertIs(self.go(self.m.bundle(at=NOW + 600))["checks"][TIME], True)    # notAfter is inside

    def test_no_time(self):
        self.refused("no time to verify", {TIME: False, CHAIN: None, CHECKPOINT: None}, self.m.bundle("hashed2"))
        b = self.m.bundle("hashed2")
        b["verificationMaterial"]["tlogEntries"][0]["integratedTime"] = str(NOW)     # without a promise it is no time
        self.refused("no time to verify", {TIME: False, CHAIN: None, CHECKPOINT: None}, b)

    def test_a_token_of_another_authority_of_the_same_root(self):
        b = self.m.bundle("hashed2", token="tsa2")
        both = self.changed(lambda r: r["timestampAuthorities"].append(self.m.authority("tsa2", "tsaroot")))
        self.ok(b, both)
        ended = self.changed(lambda r: r["timestampAuthorities"].append(self.m.authority("tsa2", "tsaroot", end=-60)))
        want = {"rfc3161[0]": False, TIME: None, CHAIN: None, CHECKPOINT: None}
        self.refused("", want, b, ended)
        # the token carries its own certificate, which the shared root certifies: still not the authority valid now
        sig = base64.b64decode(b["messageSignature"]["signature"])
        b["verificationMaterial"]["timestampVerificationData"]["rfc3161Timestamps"][0]["signedTimestamp"] = self.m.token(
            sig, "tsa2", embed=True)
        self.ok(b, both)
        r = self.refused("signed by another certificate", want, b, ended)
        self.assertEqual((r["timestamps"][0]["verified"], "authority" in r["timestamps"][0]), (False, False))
        self.assertIn("the RFC 3161 token 0", r["not_verified"])
        # a TSA certificate without basicConstraints is an authority's own certificate too
        good = self.m.certs["tsa1"]
        self.m.cert("tsa1", "tsaroot", eku=EKU.TIME_STAMPING, bc=False)
        ended["timestampAuthorities"][0] = self.m.authority("tsa1", "tsaroot")
        self.m.certs["tsa1"] = good
        self.refused("signed by another certificate", want, b, ended)
        # an authority that lists no certificate of its own: any the root certifies
        self.ok(b, self.changed(lambda r: r.update(timestampAuthorities=[self.m.authority("tsaroot")])))

    def test_token_refused(self):
        b = self.m.bundle("hashed2", token="tsa1")
        vm, want = b["verificationMaterial"], {"rfc3161[0]": False, TIME: None, CHAIN: None, CHECKPOINT: None}
        tok = vm["timestampVerificationData"]["rfc3161Timestamps"]
        good = tok[0]["signedTimestamp"]
        tok[0]["signedTimestamp"] = self.m.token(b"another signature")
        self.refused("imprint", want, b)
        tok[0]["signedTimestamp"] = b64(b"not a token")
        self.refused("genTime is not read", want, b)
        tok[0]["signedTimestamp"] = good
        self.refused("trust anchor is not self-signed", dict(want, **{"rfc3161[0]": None}), b, self.changed(
            lambda r: r["timestampAuthorities"][0]["certChain"]["certificates"].pop()))
        r = self.refused("no timestamp authority of the trusted root is valid", want, b, self.changed(
            lambda r: r.pop("timestampAuthorities")))
        self.assertIs(r["timestamps"][0]["verified"], False)
        tok.append({"signedTimestamp": self.m.token(b"another signature")})       # one good, one not
        self.refused("imprint", {"rfc3161[1]": False}, b)


class Chain(Base):
    def test_leaf(self):
        why = "not for code signing"
        for name, kw in (("eku", {"eku": EKU.SERVER_AUTH}), ("noeku", {"eku": None}), ("anyeku", {
                "eku": ObjectIdentifier("2.5.29.37.0")}), ("usage", {"usage": False})):
            self.m.leaf(name, **kw)
            self.refused(why, {CHAIN: False}, self.m.bundle(key=name))

    def test_every_certificate_at_the_time(self):
        for name in ("root", "int"):
            for kw in ({"end": -60}, {"start": 60}):
                old = self.m.certs[name]
                self.m.cert(name, None if name == "root" else "root", ca=True, **kw)
                tr = self.m.root()
                self.m.certs[name] = old
                self.refused("no valid chain", {CHAIN: False}, self.m.bundle(), tr)
        self.m.leaf("old", start=-900, end=-60)
        self.refused("falls outside", {TIME: False, CHAIN: False}, self.m.bundle(key="old"))

    def test_another_authority(self):
        other = Instance(self.m.d)                       # the same names, other keys
        self.refused("no valid chain", {CHAIN: False, "sct": False}, self.m.bundle(), self.changed(
            lambda r: r.update(certificateAuthorities=other.root()["certificateAuthorities"])))
        r = self.refused("issuer is not in the trusted root", {CHAIN: False, "sct": False}, self.m.bundle(), self.changed(
            lambda r: r["certificateAuthorities"][0]["certChain"]["certificates"].pop(0)))
        for text in ("chain to a certificate authority", "signed certificate timestamps"):
            self.assertIn(text, " ".join(r["not_verified"]))
        both = self.changed(lambda r: r["certificateAuthorities"].insert(0, other.root()["certificateAuthorities"][0]))
        self.ok(self.m.bundle(), both)                   # the second of two with one name
        both["certificateAuthorities"].reverse()
        self.ok(self.m.bundle(), both)

    def test_two_certificates_of_one_ca(self):
        """one of them, with a pathlen, refuses the path: its place in the trusted root does not decide"""
        for top, low, name in (("root", "sub", "deep"), ("tsaroot", "tsasub", "tsa3")):
            for n in (low, low + "mid", name):
                self.m.keys[n] = ec.generate_private_key(ec.SECP256R1())
            mid = low + "mid"
            self.m.cert(mid + " 0", top, ca=True, cn=mid, key=mid, pathlen=0)
            self.m.cert(mid, top, ca=True)
            self.m.cert(low, mid, ca=True)
        self.m.leaf("deep", scts=({"issuer": "sub"},), by="sub")
        self.m.cert("tsa3", "tsasub", eku=EKU.TIME_STAMPING)
        b = self.m.bundle("hashed2", "deep", token="tsa3")

        def go(*cas, tsas=("tsasub", "tsasubmid", "tsa3")):
            return self.changed(lambda r: r.update(certificateAuthorities=[self.m.authority(*cas, "root")],
                                                   timestampAuthorities=[self.m.authority(*tsas, "tsaroot")]))
        for cas in itertools.permutations(("sub", "submid", "submid 0")):
            self.ok(b, go(*cas))
        for tsas in itertools.permutations(("tsa3", "tsasub", "tsasubmid", "tsasubmid 0")):
            r = self.ok(b, go("sub", "submid", tsas=tsas))
            self.assertFalse({"reason", "note"} & set(r["timestamps"][0]))       # of the order that failed before
        # the control: alone, the one with the pathlen does refuse
        self.refused("no valid chain", {CHAIN: False}, b, go("sub", "submid 0"))
        self.refused("", {"rfc3161[0]": False, TIME: None, CHAIN: None, CHECKPOINT: None}, b, go(
            "sub", "submid", tsas=("tsa3", "tsasub", "tsasubmid 0")))

    def test_two_tsa_certificates_of_one_name_at_a_past_time(self):
        """timestamp.verify(at_time=): every link above an anchor is looked for at that time too, not now"""
        past, m = {"start": -9 * 24 * HOUR, "end": -3 * 24 * HOUR}, self.m
        for k in ("gone", "past", "I", "tsapast"):
            m.keys[k] = ec.generate_private_key(ec.SECP256R1())
        for name, by, kw in (("gone", None, {"ca": True}), ("past", None, {"ca": True}), ("i1", "gone", {"ca": True, "cn": "I", "key": "I"}),
                             ("i2", "past", {"ca": True, "cn": "I", "key": "I"}), ("tsapast", "I", {"eku": EKU.TIME_STAMPING})):
            m.cert(name, by, **past, **kw)
        token = m.token(b"x", "tsapast")
        with tempfile.TemporaryDirectory() as d:
            up, ca = os.path.join(d, "u.pem"), os.path.join(d, "ca.pem")
            with open(up, "wb") as f:
                f.write(pem(m.certs["tsapast"]))
            for order in itertools.permutations(("i1", "i2", "past")):
                with open(ca, "wb") as f:
                    f.write(b"".join(pem(m.certs[n]) for n in order))
                for at, want in ((NOW - 5 * 24 * HOUR, True), (NOW, False)):
                    r = timestamp.verify(token, sha(b"x").hex(), ca_file=ca, untrusted=up, at_time=at)
                    self.assertIs(r["verified"], want, (order, at, r))

    def test_many_certificates_of_one_name(self):
        """no more than 256 orders are made, not only used: of eleven certificates there are 39,916,800"""
        real = itertools.permutations

        def counted(x):
            for n, order in enumerate(real(x)):
                self.assertLess(n, 1000)
                yield order
        for i in range(11):
            self.m.cert("int %d" % i, "root", ca=True, cn="int", key="int")
        tr = self.changed(lambda r: r.update(certificateAuthorities=[self.m.authority(*("int %d" % i for i in range(11)), "root")]))
        with unittest.mock.patch.object(itertools, "permutations", counted):
            self.ok(self.m.bundle(), tr)
            self.assertEqual(len(S._read_root(tr)["certificateAuthorities"][0]["below"]), 256)

    def test_an_intermediate_as_anchor(self):
        self.ok(self.m.bundle(), self.changed(lambda r: r["certificateAuthorities"][0]["certChain"]["certificates"].pop()))

    def test_self_signed(self):
        self.m.keys["self"] = ec.generate_private_key(ec.SECP256R1())
        self.m.cert("self", eku=EKU.CODE_SIGNING)
        self.refused("no valid chain", {CHAIN: False, "sct": False}, self.m.bundle(key="self"))


class Sct(Base):
    def test_scts(self):
        for n, (scts, why) in enumerate((((), "carries no signed"), (({"key": "rekor"},), "not signed by the log's key"),
                                         (({"log": "rekor"},), "no CT log"), (({"issuer": "root"},), "not signed"),
                                         (({}, {"key": "rekor"}), "not signed"), (({"key": "rekor"}, {}), "not signed"))):
            self.m.leaf("s%d" % n, scts=scts)
            self.refused(why, {"sct": False}, self.m.bundle(key="s%d" % n))
        self.m.leaf("s2", scts=({}, {"at": NOW - 5}))
        self.ok(self.m.bundle(key="s2"))
        self.m.leaf("ext", scts=({"ext": b"\0\0\1"},))
        self.ok(self.m.bundle(key="ext"))

    def test_an_instance_without_ct_or_rekor_logs(self):
        self.m.leaf("nosct", scts=())
        b = self.m.bundle(key="nosct", token="tsa1")
        b["verificationMaterial"]["tlogEntries"] = []
        r = self.ok(b, self.changed(lambda r: (r.pop("ctlogs"), r.pop("tlogs"))))
        text = "\n".join(r["not_verified"])
        self.assertIn("certificate transparency log (the trusted root lists none)", text)
        self.assertIn("any transparency log entry", text)
        self.refused("no log entry", {"tlog": False, "sct": False}, b)


class Entry(Base):
    def test_a_lie_the_log_signed(self):
        """the body changed BEFORE the log signed it: promise, proof and checkpoint are right, and only the body is not"""
        sig2 = b64(sign(self.m.keys["leaf"], b"other"))
        cert2 = b64(pem(self.m.certs["leaf2"]))

        def put(*where, value):
            def lie(body):
                at = body
                for k in where[:-1]:
                    at = at[k]
                at[where[-1]] = value
            return lie

        def more(*where, name="extra"):
            def lie(body):
                at = body
                for k in where:
                    at = at[k]
                at[name] = "x"
            return lie
        h0 = {"algorithm": "sha256", "value": "0" * 64}
        v2, env = ("spec", "hashedRekordV002"), ("spec", "content", "envelope")
        good = {"algorithm": "sha512", "value": sha(ARTIFACT).hex()}
        cases = {
            "dsse": [put("spec", "signatures", 0, "signature", value=sig2), put("spec", "signatures", 0, "verifier", value=cert2),
                     put("spec", "payloadHash", value=h0), put("spec", "signatures", value=[]), more(), more("spec"),
                     lambda b: b["spec"]["signatures"].append(b["spec"]["signatures"][0]), more("spec", "signatures", 0),
                     more("spec", "payloadHash"), lambda b: [b], lambda b: b["spec"].pop("envelopeHash") and None],
            "hashed1": [put("spec", "signature", "content", value=sig2), put("spec", "data", "hash", value=h0),
                        put("spec", "data", "hash", value=good), more("spec", "signature", "publicKey"),
                        put("spec", "signature", "publicKey", "content", value=cert2),
                        put("spec", "signature", "publicKey", "content", value=b64(pem(self.m.certs["leaf"]) * 2)),
                        more("spec", "data"), more("spec", "signature")],
            "hashed2": [put(*v2, "signature", "content", value=sig2), put(*v2, "data", "digest", value=b64(b"0" * 32)),
                        put(*v2, "data", "algorithm", value="SHA2_512"), more(*v2), more(*v2, "signature", "verifier"),
                        put(*v2, "signature", "verifier", "keyDetails", value="PKIX_ECDSA_P384_SHA_256"),
                        put(*v2, "signature", "verifier", "x509Certificate", "rawBytes", value=b64(der(self.m.certs["leaf2"]))),
                        lambda b: b["spec"]["hashedRekordV002"]["signature"].update(verifier={
                            "keyDetails": "PKIX_ECDSA_P256_SHA_256", "publicKey": {"rawBytes": b64(spki(self.m.keys["leaf"]))}})],
            "intoto": [put(*env, "signatures", 0, "sig", value=b64(sig2.encode())), put(*env, "payloadType", value="x"),
                       put(*env, "payload", value=b64(b64(b"{}").encode())), put("spec", "content", "payloadHash", value=h0),
                       put(*env, "signatures", 0, "publicKey", value=cert2), more(*env), more("spec", "content")]}
        for kind, lies in cases.items():
            for n, lie in enumerate(lies):
                with self.subTest(kind=kind, n=n):
                    self.refused("entry body", {BODY: False}, self.m.bundle(kind, lie=lie, token="tsa1" if kind == "hashed2"
                                                                            else None))
        self.ok(self.m.bundle("intoto", lie=lambda b: b["spec"]["content"]["envelope"].pop("payload") and None))
        self.ok(self.m.bundle("intoto", lie=more(*env, "signatures", 0, name="keyid")))

    def test_types_not_read(self):
        for kind, version in (("rekord", "0.0.1"), ("dsse", "0.0.2"), ("intoto", "0.0.1"), ("hashedrekord", "0.0.3")):
            self.refused("not a type read here", {BODY: None}, self.m.bundle(
                lie=lambda b: b.update(kind=kind, apiVersion=version)))   # noqa: B023
        for kind, version in (("dsse", "0.0.1"), ("intoto", "0.0.2")):      # a DSSE type under a message signature
            self.refused("not a type read here", {BODY: None}, self.m.bundle(
                "hashed1", lie=lambda b: b.update(kind=kind, apiVersion=version)))   # noqa: B023
        self.refused("not exactly one signature", {BODY: False}, self.m.bundle(
            lie=lambda b: b["spec"].update(signatures={"0": b["spec"]["signatures"][0]})))
        b = self.m.bundle()
        b["verificationMaterial"]["tlogEntries"][0]["kindVersion"]["version"] = "0.0.2"
        self.refused("kindVersion", {BODY: False}, b)
        del b["verificationMaterial"]["tlogEntries"][0]["canonicalizedBody"]
        self.refused("no canonicalizedBody", {PROMISE: None, TIME: None, CHAIN: None, CHECKPOINT: None, PROOF: None, BODY: None}, b)
        self.refused("entry body is not JSON", {BODY: False}, self.m.bundle(lie=lambda b: b"{"))
        self.refused("given twice", {BODY: False}, self.m.bundle(lie=lambda b: b'{"kind":"dsse",' + canon(b)[1:]))

    def test_proof_of_every_index(self):
        raw = canon({"kind": "dsse", "apiVersion": "0.0.1"})
        logs = S._read_root(self.tr)["tlogs"]
        for others in range(0, 18):
            for index in range(others + 1):
                e = self.m.entry(raw, others=others, index=index, promise=False)
                S._check_proof(e, logs)
                p = e["inclusionProof"]
                for other in set(range(others + 3)) - {index}:
                    with self.assertRaises(S._Bad):
                        S._check_proof(dict(e, inclusionProof=dict(p, logIndex=other)), logs)
                for hs in [p["hashes"] + [b64(b"0" * 32)], p["hashes"] + [p["rootHash"]]] + [
                        p["hashes"][:i] + p["hashes"][i + 1:] for i in range(len(p["hashes"]))] + [
                        p["hashes"][:i] + [b64(b"\1" * 32)] + p["hashes"][i + 1:] for i in range(len(p["hashes"]))] + [
                        p["hashes"][:i] + [b64(b"\1" * 31)] + p["hashes"][i + 1:] for i in range(len(p["hashes"]))]:
                    with self.assertRaises(S._Bad):
                        S._check_proof(dict(e, inclusionProof=dict(p, hashes=hs)), logs)

        # a proof one level too long for the size it names: its hashes lead to the root of a larger tree
        e = self.m.entry(raw, others=1, index=1, promise=False)
        e["inclusionProof"].update(logIndex="0", treeSize="1")
        with self.assertRaisesRegex(S._Bad, "more hashes than the tree has levels"):
            S._check_proof(e, logs)
        for bad, why in (("x", "not a list"), ({}, "not a list"), ([b64(b"0" * 32)] * 64, "at most 63"), ([b64(b"0" * 31)] * 3,
                            "not 32 bytes"), ([5], "not base64")):
            b = self.m.bundle()
            b["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["hashes"] = bad
            self.refused(why, {PROOF: False}, b)

    def test_tree_hash(self):
        self.refused("SHA2_256 as its tree hash", {PROOF: None}, self.m.bundle(),
                     self.changed(lambda r: r["tlogs"][0].update(hashAlgorithm="SHA2_512")))

    def test_checkpoint_signed_but_not_the_one(self):
        for kw, why in (({"origin": "other.mock"}, "its origin"), ({"origin": "rekor.mock - x"}, "its origin"),
                        ({"origin": "rekor.mock.evil - 1"}, "its origin"), ({"name": "other.mock"}, "no signature by"),
                        ({"hint": b"abcd"}, "no signature by"), ({"signer": "ct"}, "not signed by the log's key")):
            self.refused(why, {CHECKPOINT: False}, self.m.bundle(**kw))
        self.ok(self.m.bundle(origin="rekor.mock - 1193050959916656506"))
        self.m.keys["ed"] = ed25519.Ed25519PrivateKey.generate()
        self.refused("not signed by the log's key", {CHECKPOINT: False}, self.m.bundle("hashed2", token="tsa1", signer="ed"))
        b, other = self.m.bundle(), self.m.bundle(others=9)
        for size, root in ((8, None), (None, b"0" * 32)):        # a head the log signed, not the one of the proof
            proof = b["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]
            c = copy.deepcopy(b)
            c["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["checkpoint"]["envelope"] = self.m.checkpoint(
                "rekor", size or int(proof["treeSize"]), root or base64.b64decode(proof["rootHash"]))
            self.refused("not those of the inclusion proof", {CHECKPOINT: False}, c)
        self.ok(other)

    def test_checkpoint_note(self):
        b = self.m.bundle()
        proof = b["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]
        good = proof["checkpoint"]["envelope"]
        line = good.split("\n\n")[1]
        witness = "— witness.example/w1 " + b64(b"wit1" + b"x" * 64) + "\n"
        forged = "— rekor.mock " + b64(b"zzzz" + b"x" * 64) + "\n"
        for env in (good + witness, good.replace("\n\n", "\n\n" + witness), good.replace("\n\n", "\n\n" + forged)):
            proof["checkpoint"]["envelope"] = env               # keys the trusted root does not know: ignored
            self.ok(b)
        sig = line.split(" ")[2].strip()
        loose = sig[:-2] + chr(ord(sig[-2]) + 1) + "=" if sig.endswith("=") and not sig.endswith("==") else None
        note, lines, sign_line = "not a signed note", "not an origin, a tree size", "a signature line is not"
        head = "those of the inclusion proof"
        for env, why in (
                (good + line, "the same key name and key ID"),
                (good + line.replace(sig, b64(base64.b64decode(sig)[:4] + b"x" * 64)), "the same key name and key ID"), (good[:-1], note), (good.replace("\n\n", "\n"), note), ("", note),
                ("\x00" + good, note), (good.replace("\n", "\r\n"), note), (good + "\ud800\n", note), (line, note),
                (good + "\n", sign_line), (good.replace("\u2014", "-"), sign_line), (good + "x\n", sign_line),
                (good.replace("\u2014 rekor", "\u2014 re+kor"), sign_line), (good.replace(sig, b64(b"abcd")), sign_line),
                (good.replace(sig, b64(b"abcde")), "no signature by"), (good.replace(sig, b64(base64.b64decode(sig)[:5])), "not signed"),
                (None, "not a string"), (5, "not a string"), ([good], "not a string"),
                ("x" * (S._MAX_CHECKPOINT + 1), "not a string of at most"), (good.replace("\n7\n", "\n07\n"), lines),
                (good.replace("\n7\n", "\n-7\n"), lines), (good.replace("\n7\n", "\n7 \n"), lines),
                (good.replace("\n7\n", "\n\u0667\n"), lines), (good.replace("\n7\n", "\n" + "7" * 20 + "\n"), lines),
                (good.replace("\n7\n", "\n8\n"), "not signed"), (good.replace("\n\n", "\next\n\n"), "not signed")) + (
                ((good.replace(sig, loose), "not canonical base64"),) if loose else ()):
            proof["checkpoint"]["envelope"] = env
            self.refused(why, {CHECKPOINT: False}, b)
        del proof["checkpoint"]
        self.refused("has no checkpoint", {CHECKPOINT: False}, b)
        # the same signed by the log itself: extension lines are read over, what is not a checkpoint is refused
        self.ok(self.m.bundle(edit=lambda t: t + "extension\n"))
        for edit, why in ((lambda t: t + "\next\n", lines), (lambda t: t + "e\x01xt\n", note), (lambda t: t + "e\x1fxt\n", note),
                          (lambda t: t.replace("\n7\n", "\n07\n"), lines), (lambda t: t.split("\n")[0] + "\n7\n", lines),
                          (lambda t: t.replace("=\n", "\n"), "not canonical base64"), (lambda t: t.replace("\n7\n", "\n8\n"), head)):
            self.refused(why, {CHECKPOINT: False}, self.m.bundle(edit=edit))

    def test_parts_of_two_bundles(self):
        kinds = ("dsse", "hashed2")
        for kind in kinds:
            a = self.m.bundle(kind, token="tsa1")
            for key in ("leaf", "leaf2"):
                c = self.m.bundle(kind, key=key, token="tsa1", artifact=ARTIFACT if key == "leaf2" else b"another")
                for part in a["verificationMaterial"]:
                    m = copy.deepcopy(a)
                    m["verificationMaterial"][part] = c["verificationMaterial"][part]
                    if m != a:
                        self.assertIs(self.go(m)["verified"], False, (kind, key, part))
                ea, ec_ = (x["verificationMaterial"]["tlogEntries"][0] for x in (a, c))
                for part in ea:
                    if ea[part] != ec_[part]:
                        m = copy.deepcopy(a)
                        m["verificationMaterial"]["tlogEntries"][0][part] = ec_[part]
                        self.assertIs(self.go(m)["verified"], False, (kind, key, part))
                m = copy.deepcopy(a)                             # a right entry, then another's
                m["verificationMaterial"]["tlogEntries"].append(ec_)
                r = self.go(m)
                self.assertEqual((r["verified"], failed(r)), (False, {"tlog[1].body": False}), r["error"])
                self.assertEqual([e["verified"] for e in r["tlog_entries"]], [True, False])
                self.assertIn("the transparency log entries", r["not_verified"])

    def test_bounds(self):
        b = self.m.bundle()
        e = b["verificationMaterial"]["tlogEntries"]
        b["verificationMaterial"]["tlogEntries"] = e * S._MAX_ENTRIES
        self.ok(b)
        b["verificationMaterial"]["tlogEntries"] = e * (S._MAX_ENTRIES + 1)
        self.assertIn("more than 32", self.go(b)["error"])
        b = self.m.bundle()
        b["verificationMaterial"]["timestampVerificationData"] = {"rfc3161Timestamps": [{"signedTimestamp": "AA=="}] * 33}
        self.assertIn("more than 32", self.go(b)["error"])
        self.assertIn("more than", self.go(self.m.bundle(), " " * (S._MAX_TRUSTED_ROOT + 1))["error"])
        for n in (-1, 2**63, "-1", "9" * 30, "9" * 5000):
            b = self.m.bundle()
            b["verificationMaterial"]["tlogEntries"][0]["logIndex"] = n
            r = self.go(b)
            self.assertIs(r["verified"], False)
            self.assertIn("not a non-negative int64" if len(str(n)) < 5000 or not hasattr(sys, "set_int_max_str_digits")
                          else "is not an integer", r["error"])
        self.assertEqual((S._MAX_ENTRIES, S._MAX_CHECKPOINT, S._MAX_TRUSTED_ROOT, S._MAX_INSTANCES), (32, 2**18, 2**22, 256))


class NotHere(Base):
    """a check that cannot be made is None, never a verdict"""
    WITH_OPENSSL = {"rfc3161[0]", TIME, CHAIN, CHECKPOINT}

    def test_no_openssl(self):
        b = self.m.bundle("hashed2", token="tsa1")
        with unittest.mock.patch.object(shutil, "which", return_value=None):
            self.refused("openssl is not on PATH", dict.fromkeys(self.WITH_OPENSSL), b)

    def test_openssl_gives_no_verdict(self):
        b = self.m.bundle("hashed2", token="tsa1")
        one = self.m.bundle()
        for kw in ({"side_effect": OSError(11, "fork")}, {"side_effect": subprocess.TimeoutExpired("openssl", 1)},
                   {"return_value": subprocess.CompletedProcess([], -11, b"", b"")},
                   {"return_value": subprocess.CompletedProcess([], 0, b"", b"")},
                   {"return_value": subprocess.CompletedProcess([], 1, b"", b"verify: Unrecognized flag propquery\n")}):
            with unittest.mock.patch.object(timestamp.subprocess, "run", **kw):
                self.refused("not checked here", {CHAIN: None}, one)
            if "side_effect" in kw:
                with unittest.mock.patch.object(timestamp.subprocess, "run", **kw):
                    self.refused("not checked here", dict.fromkeys(self.WITH_OPENSSL), b)

    def test_the_token_is_not_checked(self):
        b = self.m.bundle("hashed2", token="tsa2")                # nor is its signer, then
        with unittest.mock.patch.object(timestamp, "verify", return_value={"verified": None, "note": "no openssl here"}):
            self.refused("not checked here: no openssl here", dict.fromkeys(self.WITH_OPENSSL), b)

    def test_a_key_or_a_digest_not_read(self):
        self.m.keys["k1"] = ec.generate_private_key(ec.SECP256K1())       # 256 bits, and not a curve of the registry
        self.m.leaf("k1")
        for kind, art in (("dsse", {"artifact": None}), ("hashed1", {})):
            self.refused("unsupported key: ECDSA on secp256k1 (supported: Ed25519, ECDSA P-256 with SHA-256, ECDSA P-384",
                         dict(art, **{"signature": None, BODY: None, CHAIN: False}),   # 0.18.0: no key of a certificate path either
                         self.m.bundle(kind, key="k1"))
        b = self.m.bundle("hashed1")
        b["messageSignature"]["messageDigest"] = {"algorithm": "SHA2_512", "digest": b64(hashlib.sha512(ARTIFACT).digest())}
        self.refused("SHA-256 only", {"signature": None, BODY: None}, b, artifact=None)
        self.refused("pass the artifact's bytes", {"signature": None, "artifact": None, BODY: None}, b, artifact=None,
                     artifact_sha256=sha(ARTIFACT).hex())
        b = self.m.bundle()
        b["dsseEnvelope"]["payloadType"] = 5
        r = self.go(b)
        self.assertEqual((r["verified"], r["checks"]["signature"], r["checks"][BODY]), (False, False, None))

    def test_a_shape_not_foreseen_is_never_a_yes(self):
        for e in (TypeError, AttributeError, KeyError, IndexError, ValueError, OverflowError):
            with unittest.mock.patch.object(S, "_check_body", side_effect=e("x")):
                self.refused("not read: " + e.__name__, {BODY: False}, self.m.bundle())

    def test_no_temporary_file(self):
        with unittest.mock.patch.object(tempfile, "TemporaryDirectory", side_effect=OSError(28, "full")):
            self.refused("not checked here", {CHAIN: None}, self.m.bundle())


class Generative(Base):
    """every member of the bundle and of the trusted root: dropped, of another type, beside an unknown one, one bit changed"""
    # every change of the trusted root that leaves a bundle verified: names, which no check reads; a window made wider, or moved
    # by seconds; CT logs not listed, hence not asked for; an intermediate as anchor; the anchor's signature over itself
    FREE = {(at, how) for at in ("certificateAuthorities.0", "timestampAuthorities.0") for at, hows in (
        (at + ".subject", ("drop", "type {}")), (at + ".subject.commonName", ("drop", "type 'x'")),
        (at + ".subject.organization", ("drop", "type 'x'")), (at + ".uri", ("char", "drop", "type 'x'")),
        (at + ".validFor.start", ("char",)), (at + ".validFor.end", ("char", "drop")),
        (at + ".certChain.certificates.1.rawBytes", ("last bit",))) for how in hows} | {
        (at, how) for at in ("tlogs.0", "ctlogs.0") for at, hows in (
            (at + ".publicKey.validFor", ("drop",)), (at + ".publicKey.validFor.start", ("char",)),
            (at + ".publicKey.validFor.end", ("char", "drop"))) for how in hows} | {
        ("ctlogs.0." + at, how) for at in ("baseUrl", "hashAlgorithm") for how in ("char", "drop", "type 'x'")} | {
        ("ctlogs", "drop"), ("ctlogs", "type []"), ("ctlogs.0", "drop"),
        ("certificateAuthorities.0.certChain.certificates.1", "drop")}

    def walk(self, node, at=()):
        yield at, node
        for k, v in node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ():
            yield from self.walk(v, at + (k,))

    def put(self, doc, at, value=None, drop=False):
        doc = copy.deepcopy(doc)
        node = doc
        for k in at[:-1]:
            node = node[k]
        if drop:
            del node[at[-1]]
        else:
            node[at[-1]] = value
        return doc

    def variants(self, doc):
        for at, v in self.walk(doc):
            if isinstance(v, dict):
                yield at, "unknown", self.put(doc, at + ("zzUnknown",), 1) if at else dict(doc, zzUnknown=1)
            if not at:
                continue
            yield at, "drop", self.put(doc, at, drop=True)
            for x in (5, "x", [], {}, True, [5], 1.5):
                if type(x) is not type(v) or x != v:
                    yield at, "type %r" % (x,), self.put(doc, at, x)
            if isinstance(v, str) and len(v) > 7:
                try:
                    raw = bytearray(base64.b64decode(v, validate=True))
                except ValueError:
                    raw = None
                if raw and len(v) % 4 == 0:
                    for i in (0, len(raw) // 2, len(raw) - 1):
                        raw[i] ^= 1
                        yield at, "bit %d" % i, self.put(doc, at, b64(raw))
                        raw[i] ^= 1
                else:
                    yield at, "char", self.put(doc, at, v[:-2] + ("1" if v[-2] != "1" else "2") + v[-1])

    def test_bundle(self):
        seen = 0
        for doc in (self.m.bundle(), self.m.bundle("hashed1")):
            for at, how, b in self.variants(doc):
                seen += 1
                r = self.go(b)
                if at[-1:] == ("messageDigest",) and how == "drop":
                    continue                                  # "intended solely for identification": the artifact was given
                self.assertIs(r["verified"], False, (at, how))
                self.assertIsInstance(r["error"], str, (at, how))
        self.assertGreater(seen, 350)

    def test_trusted_root(self):
        seen, free, b = 0, set(), self.m.bundle(token="tsa1")
        doc = self.changed(lambda r: r["tlogs"].pop())
        doc["ctlogs"][0]["publicKey"]["validFor"]["end"] = doc["tlogs"][0]["publicKey"]["validFor"]["end"] = iso(NOW + HOUR)
        for at, how, root in self.variants(doc):
            seen += 1
            r = self.go(b, root)
            self.assertIn(r["verified"], (True, False))
            if r["verified"]:
                free.add((".".join(str(k) for k in at), "last bit" if how.startswith("bit") else how))
            if how == "unknown":
                self.assertIn("unknown field 'zzUnknown'", r["error"], at)
        self.assertGreater(seen, 300)
        self.assertEqual(free, self.FREE)

    def test_trusted_root_refused(self):
        b = self.m.bundle()
        for root, why in (("{", "not JSON"), (b"\xff", "not UTF-8"), ("[]", "not a JSON object"), (5, "not a JSON object"),
                          ('{"tlogs":[],"tlogs":[]}', "given twice"), ({}, "mediaType"), ("", "not JSON"),
                          (json.dumps(self.tr) * 2, "not JSON"), ("/etc/trusted_root.json", "not its path"),
                          (dict(self.tr, mediaType=S.TRUSTED_ROOT_MEDIA_TYPES[0] + "x"), "mediaType"),
                          (dict(self.tr, tlogs=self.tr["tlogs"] * 129), "at most 256"),
                          (self.changed(lambda r: r["tlogs"][1]["publicKey"].update(validFor={})), "has no start"),
                          (self.changed(lambda r: r["tlogs"][1]["publicKey"].update(
                              keyDetails="PKIX_ECDSA_P256_SHA_256")), "is not a PKIX_ECDSA_P256_SHA_256 key"),
                          (self.changed(lambda r: r["tlogs"][0]["publicKey"].update(keyDetails="PKIX_ED25519")),
                           "is not a PKIX_ED25519 key"),
                          (self.changed(lambda r: r["tlogs"][0]["publicKey"].update(rawBytes="AAAA")), "not a DER public key"),
                          (self.changed(lambda r: r["timestampAuthorities"][0].pop("validFor")), "no validFor"),
                          (self.changed(lambda r: r["timestampAuthorities"][0]["certChain"].update(certificates=[])),
                           "no certificate"),
                          (self.changed(lambda r: r["tlogs"][0].pop("logId")), "no logId"),
                          (self.changed(lambda r: r["tlogs"][0]["logId"].update(keyId="AAAA")), "at least 4 bytes")):
            r = self.go(b, root)
            self.assertEqual((r["verified"], r["checks"]), (False, {}), why)
            self.assertIn(why, r["error"])
            self.assertTrue(r["error"].startswith("trusted_root: "), r["error"])

    def test_times(self):
        for text, want in (("1970-01-01T00:00:01Z", 10**9), ("1970-01-01T00:00:00.5Z", 5 * 10**8), ("1970-01-01T01:00:00+01:00", 0),
                           ("1970-01-01T00:00:00.000000001Z", 1), ("1969-12-31T23:59:59.9Z", -10**8)):
            self.assertEqual(S._ns(text, "t"), want)
        self.assertEqual(S._iso(NOW * 10**9 + 5), iso(NOW))
        for text in ("1970-01-01", "1970-01-01T00:00:00", "1970-01-01 00:00:00Z", "1970-13-01T00:00:00Z", "1970-01-01T00:00:00Z\n",
                     "1970-01-01T00:00:00.Z", "1970-01-01T00:00:00.0000000001Z", "١970-01-01T00:00:00Z", 5, None):
            with self.assertRaises(S._Bad):
                S._ns(text, "t")

    def test_a_certificate_with_an_extension_twice(self):
        # an input anyone can write: a reason, not a traceback, with and without a trusted root
        c = der(self.m.certs["leaf"])
        twice = c.replace(b"\x55\x1d\x25", b"\x55\x1d\x0f")   # extKeyUsage becomes keyUsage
        self.assertNotEqual(twice, c)
        b = self.m.bundle()
        b["verificationMaterial"]["certificate"]["rawBytes"] = b64(twice)
        for r in (self.go(b), S.verify_bundle(b)):
            self.assertIs(r["verified"], False)
            self.assertIn("certificate", r["error"])


class NoCryptography(unittest.TestCase):
    def test_none(self):
        code = ("import sys\nfor m in [m for m in sys.modules if m.split('.')[0] == 'cryptography']: del sys.modules[m]\n"
                "sys.modules['cryptography'] = None\nsys.path.insert(0, sys.argv[1])\nimport json\n"
                "from omega_evidence.interop import sigstore\nv = json.load(open(sys.argv[2], encoding='utf-8'))\n"
                "c = v['vectors']['rekor2-dsse-happy-path']\n"
                "r = sigstore.verify_bundle(c['bundle'], trusted_root=v['trusted_roots'][c['trusted_root']])\n"
                "assert r['verified'] is False and set(r['checks'].values()) == {None}, r\n"
                "assert 'cryptography' in r['error'] and r['checks']['trusted_root'] is None, r\n")
        p = subprocess.run([sys.executable, "-c", code, os.path.join(HERE, ".."), VECTORS], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)


VECTORS = os.path.join(HERE, "fixtures", "sigstore_conformance_20261211.json")


@unittest.skipUnless(HAVE and shutil.which("openssl"), "needs the cryptography package and openssl")
class Conformance(unittest.TestCase):
    # the checks that are False on each vector that must be refused: refused for the reason its README gives, not another
    WHY = {
        "bundle-from-wrong-instance_fail": {PROMISE, "sct", CHECKPOINT, PROOF},
        "checkpoint-bad-keyhint_fail": {CHECKPOINT}, "checkpoint-wrong-roothash_fail": {CHECKPOINT},
        "inclusion-proof-corrupted-hash_fail": {PROOF}, "incorrect-public-key_fail": {PROMISE, PROOF, BODY},
        "intoto-expired-certificate_fail": {TIME, CHAIN}, "intoto-log-entry-mismatch_fail": {BODY},
        "intoto-missing-inclusion-proof_fail": {PROOF}, "intoto-set-outside-signing-cert-validity_fail": {TIME, CHAIN},
        "intoto-tsa-timestamp-outside-cert-validity_fail": {TIME, CHAIN}, "invalid-checkpoint-signature_fail": {CHECKPOINT},
        "invalid-ct-key_fail": {"sct"}, "rekor2-checkpoint-no-matching-signature_fail": {CHECKPOINT},
        "rekor2-checkpoint-missing-origin_fail": {CHECKPOINT}, "rekor2-dsse-mismatch-envelope_fail": {BODY},
        "rekor2-dsse-mismatch-sig_fail": {BODY}, "rekor2-no-inclusion-proof_fail": {PROOF}, "rekor2-no-timestamp_fail": {TIME},
        "rekor2-timestamp-outside-trust-root-tsa-validity_fail": {"rfc3161[0]"},
        "rekor2-timestamp-outside-tsa-cert-validity_fail": {"rfc3161[0]"},
        "rekor2-timestamp-payload-mismatch_fail": {"rfc3161[0]"}, "set-invalid-signature_fail": {PROMISE},
        "trust-root-tlog-missing-validity-start_fail": "tlogs[1].validFor has no start",
        "rekor2-timestamp-wrong-tsa-validity-borrow_fail": "timestampAuthorities[1].certChain has no certificate"}

    def test_vectors(self):
        with open(VECTORS, encoding="utf-8") as f:
            v = json.load(f)
        passed = 0
        for name, c in v["vectors"].items():
            with self.subTest(name):
                art = base64.b64decode(v["artifacts"][c["artifact"]])
                r = S.verify_bundle(c["bundle"], artifact=art, trusted_root=v["trusted_roots"][c["trusted_root"]],
                                    public_key=c.get("key"), identity=None if c.get("key") else c.get("identity", v["identity"]))
                if not name.endswith("_fail"):
                    passed += 1
                    self.assertIs(r["verified"], True, (r["error"], r["checks"]))
                    continue
                self.assertIs(r["verified"], False)
                want = self.WHY[name]
                if isinstance(want, str):
                    self.assertIn(want, r["error"])
                else:
                    self.assertEqual({k for k, x in r["checks"].items() if x is False}, want, r["error"])
        self.assertEqual((passed, len(v["vectors"])), (25, 25 + len(self.WHY)))


if __name__ == "__main__":
    unittest.main()
