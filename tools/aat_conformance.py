#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Adapter between omega_evidence.interop.aat and the Agent Audit Trail conformance corpus of the draft's author
(https://github.com/razashariff/aat-conformance, named in Appendix E of draft-sharif-agent-audit-trail-12).

    python run.py --cmd "python /path/to/tools/aat_conformance.py --revision 09"        # in a clone of the corpus

The corpus calls `<cmd> <trail.jsonl> <context.json>` and reads one JSON object {"verdict", "completeness", "merkle",
"errors", "warnings"}. No file of the corpus is in this repository (its code is BUSL-1.1; its README lets the vectors,
keys and notes be used to test any implementation); this adapter was written from the corpus README and the
context.json / vector.json files, without reading its verifier (aatc/), as the README asks of independent ones.

What the adapter decides, each a reading of the corpus and not of the draft:
  * the key set of the context is given to verify_chain only when a record of the trail is signed (the corpus lets
    signed and unsigned chains share one key set; verify_chain, given keys, requires every record to be signed);
  * every key of that key set may sign a tombstone (the corpus has a key named "deleter" and no option naming it);
  * the agent's key is agent_kids[agent_id of the first record];
  * option mixed_revision -> the revision is inferred (no principal anywhere = -06); otherwise --revision (the corpus
    is written for -09), or verify_chain's own choice without it;
  * strict=False, the draft's minimum (see verify_chain), unless --strict.
"""
import base64
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from omega_evidence.interop import aat  # noqa: E402
from omega_evidence._nucleo.arguments import KeyParser  # noqa: E402


def _b64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def load_keys(path: str) -> dict:
    """{kid: key} from a JWK set: EC P-256 -> public PEM, OKP Ed25519 and AKP ML-DSA-65 -> the raw public key."""
    keys = {}
    with open(path, encoding="utf-8") as f:
        jwks = json.load(f)["keys"]
    for k in jwks:
        if k.get("kty") == "EC":
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            pub = ec.EllipticCurvePublicNumbers(int.from_bytes(_b64u(k["x"]), "big"), int.from_bytes(_b64u(k["y"]), "big"),
                                                ec.SECP256R1()).public_key()
            keys[k["kid"]] = pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        elif k.get("kty") == "OKP":
            keys[k["kid"]] = _b64u(k["x"])
        elif k.get("kty") == "AKP":
            keys[k["kid"]] = _b64u(k["pub"])
    return keys


def run(trail: str, context: str, revision=None, strict: bool = False) -> dict:
    out = {"verdict": "reject", "completeness": "n/a", "merkle": "absent", "errors": [], "warnings": []}
    with open(context, encoding="utf-8") as f:
        ctx = json.load(f)
    opts = ctx.get("options") or {}
    try:
        with open(trail, "rb") as f:
            text = f.read().decode("utf-8")
        records = aat.from_jsonl(text)
    except (ValueError, UnicodeDecodeError) as ex:
        out["errors"] = [f"{type(ex).__name__}: {ex}"]
        return out
    signed = any(isinstance(r, dict) and "signature" in r for r in records)
    keys = load_keys(os.path.join(os.path.dirname(os.path.abspath(context)), ctx["keyset"])) if signed else None
    first = records[0] if records and isinstance(records[0], dict) else {}
    agent_id = first.get("agent_id")
    v = aat.verify_chain(
        records, keys=keys, strict=strict,
        agent_kid=(ctx.get("agent_kids") or {}).get(agent_id) if signed and isinstance(agent_id, str) else None,
        tombstone_kids=sorted(keys) if keys else None,
        revision=None if opts.get("mixed_revision") else revision,
        anchored_head=opts.get("anchored_head"),
        heartbeat_tolerance=opts.get("heartbeat_tolerance", aat.HEARTBEAT_TOLERANCE))
    out["errors"] = [p["why"] for p in v["problems"]]
    out["warnings"] = [w["why"] for w in v["warnings"]] + (["byte order mark"] if text[:1] == "﻿" else [])
    out["merkle"] = v["merkle"]
    out["revision"] = v["revision"]
    if v["ok"]:
        out["verdict"], out["completeness"] = "accept", v["completeness"]
    return out


def main(argv=None) -> int:
    ap = KeyParser(description=__doc__.split("\n")[0])
    ap.add_argument("--revision", choices=aat.AAT_REVISIONS)
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("trail")
    ap.add_argument("context")
    a = ap.parse_args(argv)
    print(json.dumps(run(a.trail, a.context, a.revision, a.strict)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
