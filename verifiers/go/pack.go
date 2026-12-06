// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Roberto Locatelli
//
// pack.go — independent Go verifier of omega-evidence packs (0.7.0), the same layers and verdicts as
// omega_evidence/verifier.py: pack-json (strict acceptance profile), honest-scope, pack-sha3 (canonical JSON of the
// pack without pack_sha3, SHA3-256), ledger-chain (strict chain + the pack anchored by a dedicated
// anchored_pack_sha3 entry), producer-signature (Ed25519 sidecar over the pack_sha3 hex bytes), pq-signature
// (ML-DSA-65, empty context, PINNED tri-state), trusted-signer (the hash-chained trust registry), authenticity.
// RFC 3161 timestamp sidecars are NOT verified here (declared: SKIP "not verified by this verifier").
package oeverify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// MaxInputBytes bounds every file this verifier reads (pack, sidecars, ledger, trust store — and so any ledger line):
// the same number in the four verifiers (25/09/2026). It replaces the 64 MiB bufio.Scanner line buffer, which was an
// undeclared bound on a ledger line only (a longer line was FAIL here and PASS in Python and Java).
const MaxInputBytes = 64 << 20

// InjectEnv is the test hook of the four verifiers (README): set to "1" it raises an internal error after pack-sha3.
const InjectEnv = "OEVERIFY_INJECT_INTERNAL_ERROR"

// readInput reads one verifier input (25/09/2026, NEMESIS: a FIFO in place of a sidecar blocked the four verifiers, a
// symlink to /dev/zero exhausted memory): opened O_NONBLOCK so a FIFO does not block the open, accepted only if the
// OPENED file is regular, read to at most MaxInputBytes+1 bytes. Every refusal is an error, reported by the caller as it
// reports an unreadable file.
// small-order / non-canonical Ed25519 keys (with the identity key R=identity, S=0 verifies on every message and OpenSSL accepts it, measured 25/09/2026; with any small-order key a signature on any message can be built by choosing R, measured 26/09/2026) — same list as omega_evidence/signing.py WEAK_ED25519_KEYS
var weakEd25519Keys = map[string]bool{"0100000000000000000000000000000000000000000000000000000000000000": true, "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": true, "0000000000000000000000000000000000000000000000000000000000000000": true, "0000000000000000000000000000000000000000000000000000000000000080": true, "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05": true, "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a": true, "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85": true, "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa": true, "0100000000000000000000000000000000000000000000000000000000000080": true, "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff": true}

func weakEd25519(pk []byte) bool {
	if len(pk) != 32 || weakEd25519Keys[hex.EncodeToString(pk)] {
		return true
	}
	if pk[31]&0x7f != 0x7f || pk[0] < 0xed {
		return false
	}
	for i := 1; i < 31; i++ {
		if pk[i] != 0xff {
			return false
		}
	}
	return true
}

// supportedSigAlgs: the classical producer-signature algorithms of the four verifiers, canonical names (Ed25519 only).
var supportedSigAlgs = map[string]bool{"ed25519": true}

// foldAlg: the shape under which a VARIANT of a supported algorithm name is recognised (0.10.0) — ASCII letters lowercased,
// every byte that is not an ASCII letter or digit dropped (spaces, hyphens, underscores, non-ASCII). "eD25519", "ED25519",
// "ed2 5519", "ed-25519" fold to "ed25519" and are refused as non-canonical spellings; until 0.9.1 each was an
// "unsupported algorithm" SKIP and an anchored, signed pack stayed valid on a one-bit change of the field (measured
// 28/09/2026). The same rule, character for character, as omega_evidence/verifier.py _fold_alg, OeVerify.java, oeverify.mjs.
func foldAlg(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			out = append(out, c+32)
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'):
			out = append(out, c)
		}
	}
	return string(out)
}

// unverifiedNote: the same words in the four verifiers — a signature that is present and was not verified is NAMED in the
// tier the pack falls to, never a silent downgrade (0.10.0).
const unverifiedNote = " — a signature is present but its algorithm is unsupported and was not verified"

// Closed schemas (2026-10-10, README «closed sidecars and ledger entries»): the two sidecars and the ledger entry are exactly
// what pack.py / ledger.py write — the same lists as omega_evidence/verifier.py SIG_SIDECAR_KEYS, TSR_SIDECAR_KEYS,
// LEDGER_ENTRY_KEYS, PACK_FORMAT_KEYS. A field nobody defined is a NAMED FAIL of the layer that reads the object, never a
// silent pass (measured 2026-10-11 on this verifier: a .sig.json with an extra key verified valid+authenticated with no
// trace; a ledger entry written with an extra top-level key, hash recomputed over it, verified too). The pack's own top
// level is kind-defined: its keys outside the format's four are REPORTED in the pack-fields layer, not refused.
var sigSidecarKeys = map[string]bool{"signer_id": true, "sig_alg": true, "public_key_b64": true, "fingerprint": true, "signed_pack_sha3": true,
	"signature_b64": true, "signed_utc": true, "pq_sig_alg": true, "pq_public_key_b64": true, "pq_signature_b64": true}
var tsrSidecarKeys = map[string]bool{"digest_sha256": true, "tsa": true, "tsr_b64": true, "stamped_utc": true, "validation_material": true}
var ledgerEntryKeys = map[string]bool{"idx": true, "ts": true, "data": true, "prev_hash": true, "self_hash": true, "anchored_pack_sha3": true, "anchored_utc": true}
var packFormatKeys = map[string]bool{"kind": true, "generated_utc": true, "honest_scope": true, "pack_sha3": true}

// unknownKeys: the object's keys outside `allowed`, sorted by code point (UTF-8 byte order = Python sorted()).
func unknownKeys(o *Object, allowed map[string]bool) []string {
	var out []string
	for _, k := range o.Keys {
		if !allowed[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// cutRunes: at most n code points, as the reference's `[:n]` on a Python str.
func cutRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

const closedSidecarMsg = "malformed sidecar: field(s) outside the closed schema: "

// ledgerUnknown: the closed entry schema over the parsed entries — the count of offending entries and, for the first one,
// its idx (as written) and its foreign keys; the reference's detail text is built from these three.
func ledgerUnknown(entries []*Object) (int, string, []string) {
	n, first, keys := 0, "", []string(nil)
	for _, e := range entries {
		if unk := unknownKeys(e, ledgerEntryKeys); len(unk) != 0 {
			if n == 0 {
				if idx, ok := e.Vals["idx"].(json.Number); ok {
					first = idx.String()
				} else {
					first = "None" // the reference prints e.get("idx") → None when absent (unreachable on a valid chain)
				}
				keys = unk
			}
			n++
		}
	}
	return n, first, keys
}

func readInput(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxInputBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxInputBytes {
		return nil, fmt.Errorf("%s: input exceeds %d bytes", path, MaxInputBytes)
	}
	return b, nil
}

type Layer struct {
	Layer  string `json:"layer"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	// Assessed is nil for an ordinary layer and false when this runtime could not run the check at all.
	Assessed *bool `json:"assessed,omitempty"`
}

type Receipt struct {
	Valid         bool    `json:"valid"`
	Layers        []Layer `json:"layers"`
	Authenticated bool    `json:"authenticated"`
	PQProtected   *bool   `json:"pq_protected"`
	Assessed      bool    `json:"assessed"`
	Verdict       string  `json:"verdict"`
	Verifier      string  `json:"verifier"`
}

var (
	scopeLimit = regexp.MustCompile(`\bNOT\b`)
	// (?i) in RE2 is Unicode simple folding: harmless only while no keyword contains k or s (U+212A KELVIN SIGN, U+017F LONG S
	// fold to them) — the other three fold ASCII only; keep the words free of k/s or spell the folding out (0.8.3 r10)
	scopeOverclaim = regexp.MustCompile(`(?i)\b(accredited|certified|qualified|guaranteed)\b`)
	scopeNegated   = regexp.MustCompile(`(?i)\bNOT\b[^.]{0,40}(accredit|certif|qualif|guarant)`)
	hex64          = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func honestScope(s string) bool {
	if !scopeLimit.MatchString(s) {
		return false
	}
	if scopeOverclaim.MatchString(s) && !scopeNegated.MatchString(s) {
		return false
	}
	return true
}

func b64Strict(s string, n int) []byte {
	if len(s) != ((n+2)/3)*4 {
		return nil
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(raw) != n || base64.StdEncoding.EncodeToString(raw) != s {
		return nil
	}
	return raw
}

// payloadOE: the pack/entry without ONE key (pack_sha3 for packs, self_hash for ledger entries).
func without(o *Object, drop string) *Object {
	cp := &Object{Vals: map[string]any{}}
	for _, k := range o.Keys {
		if k == drop {
			continue
		}
		cp.Keys = append(cp.Keys, k)
		cp.Vals[k] = o.Vals[k]
	}
	return cp
}

func str(o *Object, k string) (string, bool) {
	v, ok := o.Vals[k].(string)
	return v, ok
}

func readObject(path string) (*Object, error) {
	raw, err := readInput(path)
	if err != nil {
		return nil, err
	}
	return objectOf(raw)
}

func objectOf(raw []byte) (*Object, error) {
	v, err := Parse(bytes.Trim(raw, " \t\r\n"))
	if err != nil {
		return nil, err
	}
	o, ok := v.(*Object)
	if !ok {
		return nil, fmt.Errorf("not a JSON object")
	}
	return o, nil
}

// ledgerEntries verifies the strict chain (LF lines, blank = space/tab/CR, strict JSON, sequential idx,
// content → self_hash → prev link) and returns the parsed entries when the chain holds.
func ledgerEntries(path string) ([]*Object, bool) {
	out, ok, _ := ledgerEntriesWhy(path)
	return out, ok
}

// coreProblem: "" when the entry has every core field and ts / data have their JSON types (string, object); else
// "missing_field:<keys>" and/or "bad_type:<keys>" (code-point order, joined by ","; both joined by "; ") — 0.15.0, the rule
// of SPEC_EVIDENCE_FORMAT v0.17 §2.1 and of ledger.core_problem. A null core field is present (and null ts/data is bad_type).
func coreProblem(e *Object) string {
	var missing, wrong []string
	for _, k := range []string{"data", "idx", "prev_hash", "self_hash", "ts"} {
		if _, has := e.Vals[k]; !has {
			missing = append(missing, k)
		}
	}
	if v, has := e.Vals["data"]; has {
		if _, isObj := v.(*Object); !isObj {
			wrong = append(wrong, "data")
		}
	}
	if v, has := e.Vals["ts"]; has {
		if _, isStr := v.(string); !isStr {
			wrong = append(wrong, "ts")
		}
	}
	var parts []string
	if len(missing) > 0 {
		parts = append(parts, "missing_field:"+strings.Join(missing, ","))
	}
	if len(wrong) > 0 {
		parts = append(parts, "bad_type:"+strings.Join(wrong, ","))
	}
	return strings.Join(parts, "; ")
}

// ledgerEntriesWhy: ledgerEntries plus the coreProblem of the FIRST entry that breaks the chain ("" when that entry breaks
// it for another reason), the reference's verify_text_reason.
func ledgerEntriesWhy(path string) ([]*Object, bool, string) {
	why := ""
	data, err := readInput(path) // bounded, non-blocking, regular file only
	if err != nil {
		return nil, false, why
	}
	prev, n, ok := Genesis, 0, true
	var out []*Object
	// LF lines, one at a time (a CR before the LF is JSON whitespace, and blank below). bytes.Split built a slice header
	// per line first: 64 MiB of empty lines → 1.7 GB (measured 26/09/2026).
	for rest, more := data, true; more; {
		var raw []byte
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			raw, rest = rest[:i], rest[i+1:]
		} else {
			raw, more = rest, false
		}
		if !ok {
			// the chain is already broken and no caller reads the entries of a broken chain: stop accumulating
			// (26/09/2026: 22 M lines "{}" crashed the runtime at 2.3 GB, no verdict)
			break
		}
		blank := true
		for _, c := range raw {
			if c != ' ' && c != '\t' && c != '\r' {
				blank = false
				break
			}
		}
		if blank {
			continue
		}
		v, err := Parse(raw)
		e, isObj := v.(*Object)
		if err != nil || !isObj {
			ok = false
			n++
			continue
		}
		idx, _ := e.Vals["idx"].(json.Number)
		sh, _ := str(e, "self_hash")
		ph, _ := str(e, "prev_hash")
		p, perr := Canonical(without(e, "self_hash"))
		sum := sha256Hex(p)
		cp := coreProblem(e)
		if cp != "" || perr != nil || idx.String() != fmt.Sprint(n) || ph != prev || sh != sum {
			ok = false
			why = cp // the first breaking entry: the loop stops at the next line
		}
		if sh != "" { // a missing self_hash keeps prev here (Python/Node/Java set ""); only reachable after ok is already false, so no verdict differs (r12)
			prev = sh
		}
		out = append(out, e)
		n++
	}
	if !ok {
		return nil, false, why
	}
	return out, ok, why
}

func anchors(e *Object, digest string) bool {
	if v, _ := str(e, "anchored_pack_sha3"); v == digest {
		return true
	}
	if d, ok := e.Vals["data"].(*Object); ok {
		if v, _ := str(d, "anchored_pack_sha3"); v == digest {
			return true
		}
	}
	return false
}

// trustState replays the hash-chained trust registry exactly like TrustRegistry._apply.
type trustEntry struct {
	pubkey, pqPubkey string
	revoked          bool
}

func trustState(path string) (map[string]*trustEntry, bool) {
	entries, ok := ledgerEntries(path)
	st := map[string]*trustEntry{}
	if !ok {
		return st, false
	}
	for _, e := range entries {
		d, isObj := e.Vals["data"].(*Object)
		if !isObj { // council r2: a malformed record is a BROKEN store, not a skipped line
			return st, false
		}
		act, _ := str(d, "action")
		if act != "trust" && act != "rotate" && act != "revoke" {
			continue
		}
		sid, sidOK := str(d, "signer_id")
		pk, pkOK := str(d, "pubkey")
		pq, pqOK := str(d, "pq_pubkey")
		_, pqPresent := d.Vals["pq_pubkey"]
		if !sidOK || sid == "" || (act != "revoke" && (!pkOK || pk == "")) || (pqPresent && (!pqOK || pq == "")) {
			return st, false
		}
		switch act {
		case "trust":
			cur := st[sid]
			if cur != nil && cur.revoked {
				continue
			}
			// 20/11/2026: a trust line that changes a trusted key (or its PQ key) is rotate's job — a broken store, as in the four
			if cur != nil && (cur.pubkey != pk || (cur.pqPubkey != "" && pqPresent && cur.pqPubkey != pq)) {
				return st, false
			}
			if !pqPresent && cur != nil {
				pq = cur.pqPubkey
			}
			st[sid] = &trustEntry{pubkey: pk, pqPubkey: pq}
		case "rotate":
			st[sid] = &trustEntry{pubkey: pk, pqPubkey: pq}
		case "revoke":
			if cur := st[sid]; cur != nil {
				cur.revoked = true
			}
		}
	}
	return st, true
}

func sidecarPath(pack, suffix string) string {
	if strings.HasSuffix(pack, ".json") {
		return pack[:len(pack)-5] + suffix
	}
	return pack + suffix
}

// VerifyPack mirrors omega_evidence.verifier.verify_pack. expectedPQ pins the ML-DSA-65 key (and requires the
// layer); requirePQ requires a pinned, valid layer (through the trust registry). The signature is the one of 0.7.0-0.9.1
// (an importer of this module keeps compiling); the 0.10.0 requirement is VerifyPackRequireSigned.
func VerifyPack(packPath, ledgerPath, trustStore, expectedPQ string, requirePQ bool) Receipt {
	return VerifyPackRequireSigned(packPath, ledgerPath, trustStore, expectedPQ, requirePQ, false)
}

// VerifyPackRequireSigned is VerifyPack with requireSigned (0.10.0): fail-closed on the classical layer — no sidecar, or a
// signature whose algorithm cannot be checked here, is FAIL, never "anchored".
func VerifyPackRequireSigned(packPath, ledgerPath, trustStore, expectedPQ string, requirePQ, requireSigned bool) (out Receipt) {
	r := &Receipt{Layers: []Layer{}, Verifier: "oeverify (Go, stdlib)"}
	defer func() {
		if p := recover(); p != nil {
			out = InternalError(r.Layers, fmt.Sprintf("%T", p))
		}
	}()
	return verifyPack(r, packPath, ledgerPath, trustStore, expectedPQ, requirePQ, requireSigned)
}

// InternalError: a fault of the TOOL is not a finding about the pack (25/09/2026). The layer "internal" is FAIL with
// assessed=false, so the run is NOT_ASSESSED (exit 77) unless a layer judged before the fault is adverse; never
// authenticated, never pq-protected. Before, a panic exited 2 — the code of a usage error. A runtime out-of-memory is a
// fatal error in Go, not a panic: the input bound, with the ledger read one line at a time, keeps it away on the shapes
// measured (README; 26/09/2026 22 M lines "{}" crashed the runtime before the line-at-a-time reading).
func InternalError(layers []Layer, what string) Receipt {
	f := false
	r := Receipt{Layers: append(append([]Layer{}, layers...), Layer{"internal", "FAIL", "verifier error, not a finding about the pack: " + what, &f}),
		Verifier: "oeverify (Go, stdlib)"}
	r = finish(r, "", false, false, "", false)
	r.Authenticated = false
	r.PQProtected = &f
	return r
}

func verifyPack(rp *Receipt, packPath, ledgerPath, trustStore, expectedPQ string, requirePQ, requireSigned bool) Receipt {
	r := rp
	add := func(l, s, d string) { r.Layers = append(r.Layers, Layer{l, s, d, nil}) }
	// a trust registry asks for an identity, which only a verified signature gives: it requires one (0.14.0, the four)
	requireSigned = requireSigned || trustStore != ""
	packBytes, err := readInput(packPath) // read ONCE: the timestamp binding hashes these bytes, not a second read
	var pack *Object
	if err == nil {
		pack, err = objectOf(packBytes)
	}
	if err != nil {
		add("pack-json", "FAIL", err.Error())
		return finish(*r, "", false, false, "FAIL", false)
	}
	add("pack-json", "PASS", "")
	scope, _ := str(pack, "honest_scope")
	if honestScope(scope) {
		add("honest-scope", "PASS", "limit declared")
	} else {
		add("honest-scope", "FAIL", "no explicit honest_scope (or overclaim without a real NOT-limit)")
	}
	// pack-fields (2026-10-10): the body keys beside the format's four, reported (kind-defined, not judged) — same text as the reference
	if bk := unknownKeys(pack, packFormatKeys); len(bk) != 0 {
		add("pack-fields", "SKIP", cutRunes("body keys (kind-defined, not judged): "+strings.Join(bk, ", "), 200))
	} else {
		add("pack-fields", "SKIP", "no body keys beside the format's four")
	}
	declared, _ := str(pack, "pack_sha3")
	canon, cerr := Canonical(without(pack, "pack_sha3"))
	computed := ""
	if cerr != nil {
		add("pack-sha3", "FAIL", "not canonicalisable")
	} else {
		s := sha3.Sum256(canon)
		computed = hex.EncodeToString(s[:])
		if declared != "" && declared == computed {
			add("pack-sha3", "PASS", "")
		} else {
			add("pack-sha3", "FAIL", "")
		}
	}
	if os.Getenv(InjectEnv) == "1" {
		panic("internal error injected by " + InjectEnv)
	}
	// ledger anchor
	lp := ledgerPath
	if lp == "" {
		if _, e := os.Stat(sidecarPath(packPath, ".ledger.jsonl")); e == nil {
			lp = sidecarPath(packPath, ".ledger.jsonl")
		}
	}
	ledgerOK := false
	if lp == "" {
		add("ledger-chain", "SKIP", "no ledger beside pack")
	} else if entries, ok, why := ledgerEntriesWhy(lp); !ok {
		if why != "" { // 0.15.0: a missing core field or ts/data of another type, named as in the reference
			why = " (" + why + ")"
		}
		add("ledger-chain", "FAIL", lp+": broken chain"+why)
	} else if len(entries) == 0 {
		add("ledger-chain", "FAIL", lp+": ledger empty — nothing anchored")
	} else if n, first, keys := ledgerUnknown(entries); n != 0 { // closed entry schema (2026-10-10): named, never silent
		add("ledger-chain", "FAIL", fmt.Sprintf("%s: %d entry(ies) with a top-level field outside the closed schema, first at idx %s: %s", lp, n, first, cutRunes(strings.Join(keys, ", "), 120)))   // the keys are cut, never the path
	} else {
		anch := false
		for _, e := range entries {
			if declared != "" && anchors(e, declared) {
				anch = true
				break
			}
		}
		if anch {
			add("ledger-chain", "PASS", lp+": pack_sha3 recorded")
			ledgerOK = true
		} else {
			add("ledger-chain", "FAIL", "valid chain but this pack is not anchored (no anchored_pack_sha3 entry)")
		}
	}
	// timestamp sidecar: declared, not verified here
	// (shape and content-binding ARE checked, like the reference: an object whose digest_sha256 is the pack bytes)
	if tp := sidecarPath(packPath, ".tsr.json"); fileExists(tp) {
		ts, e := readObject(tp)
		if e != nil {
			add("timestamp", "FAIL", "malformed sidecar")
		} else if unk := unknownKeys(ts, tsrSidecarKeys); len(unk) != 0 { // closed sidecar schema (2026-10-10)
			add("timestamp", "FAIL", closedSidecarMsg+cutRunes(strings.Join(unk, ", "), 120))
		} else if dg, _ := str(ts, "digest_sha256"); dg != sha256Hex(packBytes) {
			add("timestamp", "FAIL", "pack changed after stamping")
		} else if !derOneSequence(b64Canon(ts.Vals["tsr_b64"])) {
			// form before capability (0.14.0, the four): a token is canonical base64 of one DER SEQUENCE; until 0.13.0
			// anything, or nothing, here was a SKIP
			add("timestamp", "FAIL", tsrFormMsg)
		} else if vmWhy := vmProblemIfPresent(ts); vmWhy != "" {
			add("timestamp", "FAIL", "malformed sidecar: validation_material: "+vmWhy)
		} else {
			add("timestamp", "SKIP", "RFC 3161 token present and bound to the pack: not verified by any of the four verifiers (no trust anchor); the cryptographic check is timestamp.verify(..., ca_file=) for the operator")
		}
	} else {
		add("timestamp", "SKIP", "no timestamp sidecar")
	}
	// producer signature. why: "" ordinarily; "unverified" = a signature is PRESENT with an algorithm unknown here (SKIP,
	// said in the authenticity layer); "required" = requireSigned not met (FAIL, fail-closed) — 0.10.0
	sigStatus, trusted, trustFailed, why := "SKIP", false, false, ""
	sp := sidecarPath(packPath, ".sig.json")
	var side *Object
	if _, e := os.Stat(sp); e != nil {
		if requireSigned {
			add("producer-signature", "FAIL", "signature required but the pack is not signed")
			sigStatus, why = "FAIL", "required"
		} else {
			add("producer-signature", "SKIP", "pack not signed")
		}
	} else if side, err = readObject(sp); err != nil {
		add("producer-signature", "FAIL", "malformed sidecar: "+err.Error())
		sigStatus = "FAIL"
	} else if unk := unknownKeys(side, sigSidecarKeys); len(unk) != 0 { // closed sidecar schema (2026-10-10): before any field is read
		add("producer-signature", "FAIL", closedSidecarMsg+cutRunes(strings.Join(unk, ", "), 120))
		sigStatus = "FAIL"
	} else {
		alg, hasAlg := str(side, "sig_alg")
		_, algPresent := side.Vals["sig_alg"]
		if !algPresent {
			alg = "ed25519"
		}
		signedDigest, _ := str(side, "signed_pack_sha3")
		pkB64, _ := str(side, "public_key_b64")
		sigB64, _ := str(side, "signature_b64")
		if algPresent && (!hasAlg || alg == "") { // present but not a string, or "": malformed (council 16/09 r1; 25/09/2026 for "")
			add("producer-signature", "FAIL", "malformed sidecar fields: sig_alg is not a non-empty string")
			sigStatus = "FAIL"
		} else if !supportedSigAlgs[alg] {
			// 0.10.0: a non-canonical spelling of a supported name is a judgment (FAIL: no producer writes it); a genuinely
			// unknown name is SKIP with the presence of the signature said, FAIL when a signature is required
			if supportedSigAlgs[foldAlg(alg)] {
				add("producer-signature", "FAIL", "sig_alg is not the canonical name of a supported algorithm (got "+alg+"; supported: ed25519)")
				sigStatus = "FAIL"
			} else if requireSigned {
				add("producer-signature", "FAIL", "signature present, algorithm unsupported, not verified: "+alg+" — a required signature that cannot be checked is not a pass")
				sigStatus, why = "FAIL", "required"
			} else {
				add("producer-signature", "SKIP", "signature present, algorithm unsupported, not verified: "+alg)
				why = "unverified"
			}
		} else if pk, sig := b64Strict(pkB64, 32), b64Strict(sigB64, 64); pk == nil || sig == nil || !hex64.MatchString(declared) {
			// council r3: the reference refuses malformed fields BEFORE any signature check, so a really-signed
			// uppercase digest must not reach the PQ layer here either (it gave pq_protected null vs false)
			add("producer-signature", "FAIL", "malformed sidecar fields (strict base64 32/64, lowercase hex digest)")
			sigStatus = "FAIL"
		} else if fp, present := side.Vals["fingerprint"]; present && fp != fingerprintOf(pk) {
			// 25/09/2026 (NEMESIS): fingerprint / signed_utc were never read ("", 0, null, true, [], {}: PASS, authenticated).
			// Absent = legacy, fine; present = what sign_pack writes (derived from THIS key; the exact instant form)
			add("producer-signature", "FAIL", "malformed sidecar field: fingerprint is not the one derived from public_key_b64")
			sigStatus = "FAIL"
		} else if su, present := side.Vals["signed_utc"]; present && !signedUTCOK(su) {
			add("producer-signature", "FAIL", "malformed sidecar field: signed_utc is not YYYY-MM-DDTHH:MM:SS+00:00")
			sigStatus = "FAIL"
		} else {
			okSig := !weakEd25519(pk) && ed25519.Verify(ed25519.PublicKey(pk), []byte(declared), sig)
			if !okSig || signedDigest != declared {
				add("producer-signature", "FAIL", "signature invalid or pack changed")
				sigStatus = "FAIL"
			} else {
				sid, sidOK := str(side, "signer_id")
				if !sidOK || sid == "" { // council r2: signer_id must be a non-empty string in all four verifiers
					add("producer-signature", "FAIL", "malformed sidecar fields: signer_id must be a non-empty string")
					sigStatus = "FAIL"
					if requirePQ || expectedPQ != "" { // 0.8.3 r8: the receipt carries the same layers as the other three
						add("pq-signature", "FAIL", "post-quantum layer required but the pack carries no valid classical signature (hybrid = both)")
					}
					add("authenticity", "FAIL", "producer signature present but invalid") // r9: the ledger may be fine here
					return finish(*r, declared, false, false, "", requirePQ || expectedPQ != "")
				}
				add("producer-signature", "PASS", "valid ed25519 signature by the key in the sidecar; signer_id "+sid+" is not covered by it")
				sigStatus = "PASS"
				var st map[string]*trustEntry
				stOK := true
				if trustStore != "" {
					st, stOK = trustState(trustStore)
				}
				// the registry's PQ pin is borrowed ONLY when the classical key that signed is the registered
				// one (council 16/09 r1: a foreign Ed25519 key under a trusted signer_id must not be pq-protected)
				pinned := expectedPQ
				if pinned == "" && trustStore != "" && stOK {
					if te := st[sid]; te != nil && !te.revoked && te.pubkey == pkB64 {
						pinned = te.pqPubkey
					}
				}
				checkPQ(r, side, declared, pinned, requirePQ)
				if trustStore != "" {
					te := st[sid]
					if stOK && te != nil && !te.revoked && te.pubkey == pkB64 {
						add("trusted-signer", "PASS", sid+" in trust registry")
						trusted = true
					} else {
						d := sid + ": not in trust registry"
						if !stOK {
							d = "trust store unreadable or broken"
						} else if te != nil && te.revoked {
							d = sid + ": key revoked"
						} else if te != nil {
							d = sid + ": key differs"
						}
						add("trusted-signer", "FAIL", d)
						trustFailed = true
					}
				}
			}
		}
	}
	if (requirePQ || expectedPQ != "") && sigStatus != "PASS" {
		add("pq-signature", "FAIL", "post-quantum layer required but the pack carries no valid classical signature (hybrid = both)")
	}
	// authenticity (the wording is the one of the four; a present, unverified signature is named in the tier — 0.10.0)
	note := ""
	if why == "unverified" {
		note = unverifiedNote
	}
	switch {
	case sigStatus == "FAIL" && why == "required":
		add("authenticity", "FAIL", "producer signature required but absent or not verified")
	case sigStatus == "FAIL":
		add("authenticity", "FAIL", "producer signature present but invalid")
	case trustFailed:
		add("authenticity", "FAIL", "valid signature but signer not trusted/revoked")
	case trusted:
		add("authenticity", "PASS", "trusted-signed")
	case sigStatus == "PASS":
		add("authenticity", "PASS", "signed by a key NOT checked against a registry (integrity, not identity; signer_id is an unsigned label)")
	case ledgerOK: // 0.8.3 r8: "|| tsStatus == PASS" was dead (the token is never verified here)
		add("authenticity", "PASS", "anchored (integrity/time, not identity)"+note)
	default:
		add("authenticity", "FAIL", "no anchor and no verified signature: cannot authenticate"+note)
	}
	// authenticated = a producer identity signed AND was not refused by the registry (council 16/09 r1: Go said
	// true for a revoked signer while the authenticity layer was FAIL; Python says false)
	return finish(*r, declared, trusted, sigStatus == "PASS" && !trustFailed, "", requirePQ || expectedPQ != "")
}

var signedUTC = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\+00:00$`)

// signedUTCOK: the instant sign_pack writes (isoformat, seconds, +00:00), ASCII digits, a real calendar date, year >= 1,
// second <= 59 — the rule of the four.
func signedUTCOK(v any) bool {
	s, ok := v.(string)
	if !ok || !signedUTC.MatchString(s) {
		return false
	}
	n := func(a, b int) int { x, _ := strconv.Atoi(s[a:b]); return x }
	y, mo, d, h, mi, se := n(0, 4), n(5, 7), n(8, 10), n(11, 13), n(14, 16), n(17, 19)
	leap := (y%4 == 0 && y%100 != 0) || y%400 == 0
	dim := []int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	if leap {
		dim[1] = 29
	}
	return y >= 1 && mo >= 1 && mo <= 12 && d >= 1 && d <= dim[mo-1] && h <= 23 && mi <= 59 && se <= 59
}

// fingerprintOf is signing.Identity.fingerprint: "ed25519:" + first 8 + U+2026 + last 8 hex digits of SHA-256(raw key).
func fingerprintOf(pk []byte) string {
	h := sha256.Sum256(pk)
	x := hex.EncodeToString(h[:])
	return "ed25519:" + x[:8] + "\u2026" + x[len(x)-8:]
}

// checkPQ: the pinned tri-state (cryptovalid 0.13.0 / omega-evidence 0.7.0 rules).
func checkPQ(r *Receipt, side *Object, digest, expectedPQ string, requirePQ bool) {
	add := func(s, d string) { r.Layers = append(r.Layers, Layer{"pq-signature", s, d, nil}) }
	// markAbsent flags the layer just added: it FAILED because THIS runtime lacks the capability, not because the
	// pack is bad. Same split as the Python, Node and Java verifiers.
	markAbsent := func() { f := false; r.Layers[len(r.Layers)-1].Assessed = &f }
	knownPQ := map[string]bool{"ml-dsa-65": true, "slh-dsa-sha2-128s": true}
	required := requirePQ || expectedPQ != ""
	palg, has := str(side, "pq_sig_alg")
	if !has || palg == "" {
		if _, present := side.Vals["pq_sig_alg"]; present { // non-string alg, or "": present and malformed, not absent (25/09/2026 for "")
			add("FAIL", "pq_sig_alg is not a non-empty string")
			return
		}
		if required {
			add("FAIL", "post-quantum layer required but absent (stripped or never signed)")
		}
		return
	}
	pkB64, _ := str(side, "pq_public_key_b64")
	sigB64, _ := str(side, "pq_signature_b64")
	if expectedPQ != "" && pkB64 != expectedPQ {
		add("FAIL", palg+" co-signature by a key other than the pinned one")
		return
	}
	if palg != "ml-dsa-65" {
		if required {
			add("FAIL", palg+" is not a registered PQ backend (pq-present-unverified: a required layer that cannot be checked is not a pass)")
		} else {
			add("SKIP", palg+" is not a registered PQ backend (pq-present-unverified)")
		}
		if knownPQ[palg] {
			markAbsent() // also on SKIP: an optional layer this build cannot read still makes the run inconclusive
		}
		return
	}
	// FORM BEFORE CAPABILITY (24/09/2026): well-formedness needs no backend, so it is judged first. Probing the
	// backend first handed a real defect of the artifact to the absence side on a build without ML-DSA.
	pk, sig := b64Strict(pkB64, 1952), b64Strict(sigB64, 3309)
	if pk == nil || sig == nil {
		add("FAIL", "ml-dsa-65 co-signature is not strict base64 of the expected length (checked without a backend)")
		return
	}
	if !PQSupported {
		if required {
			add("FAIL", "ml-dsa-65 present but this verifier was built with Go < 1.27 (pq-present-unverified: not a pass)")
		} else {
			add("SKIP", "ml-dsa-65 present but this verifier was built with Go < 1.27 (pq-present-unverified)")
		}
		markAbsent()
		return
	}
	if !mldsaVerify(pk, []byte(digest), sig) {
		add("FAIL", "ml-dsa-65 co-signature invalid")
		return
	}
	if expectedPQ == "" {
		if required {
			add("FAIL", "ml-dsa-65 co-signature valid against the key INSIDE the sidecar only (pq-present-unpinned)")
		} else {
			add("SKIP", "ml-dsa-65 co-signature valid against the key INSIDE the sidecar only (pq-present-unpinned): pin the signer's post-quantum key")
		}
		return
	}
	add("PASS", "pq-protected (ml-dsa-65, pinned key)")
}

func finish(r Receipt, digest string, trusted, signed bool, force string, pqRequired bool) Receipt {
	valid, checked := true, false
	for _, l := range r.Layers {
		if l.Status == "PASS" || l.Status == "FAIL" {
			checked = true
			if l.Status == "FAIL" {
				valid = false
			}
		}
	}
	r.Valid = checked && valid
	integrity := false // council r2: never authenticated when the body does not match pack_sha3
	for _, l := range r.Layers {
		if l.Layer == "pack-sha3" && l.Status == "PASS" {
			integrity = true
		}
	}
	// 0.14.0: only a registry binds signer_id to the key — authenticated is trusted-signed only (until 0.13.0: || signed)
	r.Authenticated = trusted && signed && integrity
	var pq *bool
	for _, l := range r.Layers {
		if l.Layer == "pq-signature" {
			t, f := true, false
			switch l.Status {
			case "PASS":
				pq = &t
			case "SKIP":
				pq = nil
			default:
				pq = &f
			}
		}
	}
	if pq == nil {
		hasPQ := false
		for _, l := range r.Layers {
			if l.Layer == "pq-signature" {
				hasPQ = true
			}
		}
		if !hasPQ {
			f := false
			pq = &f
		}
	}
	r.PQProtected = pq
	// Total order FAIL > NOT_ASSESSED > PASS: an absence never hides a finding and never becomes a pass.
	anyAbsent, anyJudged := false, false
	for _, l := range r.Layers {
		if l.Assessed != nil && !*l.Assessed {
			anyAbsent = true
		}
		if l.Status == "FAIL" && (l.Assessed == nil || *l.Assessed) {
			anyJudged = true
		}
	}
	r.Assessed = anyJudged || !anyAbsent // FAIL > NOT_ASSESSED > PASS, SKIP included
	r.Verdict = "FAIL"
	if !r.Assessed {
		r.Verdict = "NOT_ASSESSED"
	}
	if r.Valid && r.Assessed && (!pqRequired || (pq != nil && *pq)) {
		r.Verdict = "PASS"
	}
	if force != "" {
		r.Verdict = force
	}
	_ = sort.Strings
	return r
}

func fileExists(p string) bool {
	_, e := os.Stat(p)
	return e == nil
}

func sha256Hex(b []byte) string {
	h, _ := Hash("sha256", b)
	return h
}
