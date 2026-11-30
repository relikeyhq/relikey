// SPDX-License-Identifier: EUPL-1.2

package tuf

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"hash"
	"strings"
	"time"
)

// Role names of the top level.
const (
	RoleRoot      = "root"
	RoleTimestamp = "timestamp"
	RoleSnapshot  = "snapshot"
	RoleTargets   = "targets"
)

// envelope is one metadata file: the signed part as parsed (its canonical form is what was signed) and its signatures.
type envelope struct {
	kind    string
	signed  map[string]any
	payload []byte // canonical JSON of signed
	sigs    []signature
	version int64
	expires time.Time
}

type signature struct{ keyid, sig string }

// open parses a metadata file of the given type and checks the members every role has: _type, spec_version 1.x,
// version (at least 1) and expires (UTC, whole seconds, as the specification writes it).
func open(b []byte, kind string) (*envelope, error) {
	v, err := parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", kind, err)
	}
	top, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s: not a JSON object", kind)
	}
	signed, ok := top["signed"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s: no signed object", kind)
	}
	list, ok := top["signatures"].([]any)
	if !ok {
		return nil, fmt.Errorf("%s: no signatures list", kind)
	}
	e := &envelope{kind: kind, signed: signed}
	for _, s := range list {
		m, ok := s.(map[string]any)
		id, ok1 := m["keyid"].(string)
		sig, ok2 := m["sig"].(string)
		if !ok || !ok1 || !ok2 {
			return nil, fmt.Errorf("%s: a signature is {keyid, sig}", kind)
		}
		e.sigs = append(e.sigs, signature{id, sig})
	}
	if t, _ := signed["_type"].(string); t != kind {
		return nil, fmt.Errorf("%s: _type is %q", kind, t)
	}
	if sv, _ := signed["spec_version"].(string); !strings.HasPrefix(sv, "1.") {
		return nil, fmt.Errorf("%s: spec_version %q: this verifier reads TUF 1.x", kind, sv)
	}
	ver, ok := signed["version"].(int64)
	if !ok || ver < 1 {
		return nil, fmt.Errorf("%s: version is an integer of at least 1", kind)
	}
	e.version = ver
	exp, _ := signed["expires"].(string)
	if e.expires, err = time.Parse("2006-01-02T15:04:05Z", exp); err != nil {
		return nil, fmt.Errorf("%s: expires %q is not YYYY-MM-DDTHH:MM:SSZ", kind, exp)
	}
	if e.payload, err = canonical(signed); err != nil {
		return nil, fmt.Errorf("%s: %w", kind, err)
	}
	return e, nil
}

// key is a public key from root's keys.
type key struct {
	ed    ed25519.PublicKey
	ecdsa *ecdsa.PublicKey
}

// verify checks one signature over payload; a malformed signature is simply not valid.
func (k key) verify(payload []byte, sigHex string) bool {
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return false
	}
	if k.ed != nil {
		return len(sig) == ed25519.SignatureSize && ed25519.Verify(k.ed, payload, sig)
	}
	d := sha256.Sum256(payload)
	return ecdsa.VerifyASN1(k.ecdsa, d[:], sig)
}

// material names the public key itself, whatever keyid a root files it under: the verifier does not require a keyid to
// be the key's hash (signers differ on how it is made), so thresholds and rotations are judged by the key.
func (k key) material() string {
	if k.ed != nil {
		return "ed25519:" + hex.EncodeToString(k.ed)
	}
	b, err := k.ecdsa.Bytes() // the uncompressed point: one encoding per key
	if err != nil {
		return "p256:invalid" // parseKey only admits valid P-256 points, so this is never reached
	}
	return "p256:" + hex.EncodeToString(b)
}

// parseKey reads a key {keytype, scheme, keyval: {public}}: ed25519 (public in hex) or ecdsa-sha2-nistp256 (public as
// a PEM SubjectPublicKeyInfo, signatures in ASN.1 DER over SHA-256), the schemes PIV tokens and securesystemslib use.
// Any other key is unusable: it never counts toward a threshold.
func parseKey(v any) (key, error) {
	m, _ := v.(map[string]any)
	kv, _ := m["keyval"].(map[string]any)
	typ, _ := m["keytype"].(string)
	scheme, _ := m["scheme"].(string)
	pub, _ := kv["public"].(string)
	switch {
	case typ == "ed25519" && scheme == "ed25519":
		b, err := hex.DecodeString(pub)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return key{}, fmt.Errorf("an ed25519 key's public is 32 bytes in hex")
		}
		return key{ed: ed25519.PublicKey(b)}, nil
	case (typ == "ecdsa" || typ == "ecdsa-sha2-nistp256") && scheme == "ecdsa-sha2-nistp256":
		blk, _ := pem.Decode([]byte(pub))
		if blk == nil || blk.Type != "PUBLIC KEY" {
			return key{}, fmt.Errorf("an ecdsa key's public is a PEM public key")
		}
		p, err := x509.ParsePKIXPublicKey(blk.Bytes)
		ek, ok := p.(*ecdsa.PublicKey)
		if err != nil || !ok || ek.Curve.Params().Name != "P-256" {
			return key{}, fmt.Errorf("an ecdsa-sha2-nistp256 key is a P-256 public key")
		}
		return key{ecdsa: ek}, nil
	}
	return key{}, fmt.Errorf("key type %q with scheme %q is not one this verifier takes", typ, scheme)
}

// role is a top-level role's keys and threshold, as a root names them.
type role struct {
	keyids    []string
	threshold int64
}

// root is a parsed root: its keys and its four roles.
type root struct {
	env   *envelope
	keys  map[string]key
	roles map[string]role
	raw   []byte
}

func openRoot(b []byte) (*root, error) {
	e, err := open(b, RoleRoot)
	if err != nil {
		return nil, err
	}
	r := &root{env: e, keys: map[string]key{}, roles: map[string]role{}, raw: b}
	keys, ok := e.signed["keys"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("root: no keys object")
	}
	for id, kv := range keys {
		if k, err := parseKey(kv); err == nil {
			r.keys[id] = k
		}
	}
	roles, ok := e.signed["roles"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("root: no roles object")
	}
	for _, name := range []string{RoleRoot, RoleTimestamp, RoleSnapshot, RoleTargets} {
		m, ok := roles[name].(map[string]any)
		ids, ok1 := m["keyids"].([]any)
		th, ok2 := m["threshold"].(int64)
		if !ok || !ok1 || !ok2 || th < 1 {
			return nil, fmt.Errorf("root: the role %s is {keyids, threshold of at least 1}", name)
		}
		ro := role{threshold: th}
		for _, id := range ids {
			s, ok := id.(string)
			if !ok {
				return nil, fmt.Errorf("root: the role %s's keyids are strings", name)
			}
			if !contains(ro.keyids, s) {
				ro.keyids = append(ro.keyids, s)
			}
		}
		r.roles[name] = ro
	}
	return r, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// signedBy checks that e carries valid signatures from at least the role's threshold of distinct keys (distinct as
// keys, not as keyids) this root names for it; signatures by other keys, unknown keys or unusable keys do not count.
func (r *root) signedBy(e *envelope, name string) error {
	ro := r.roles[name]
	valid := map[string]bool{} // by the key itself: one key filed under two keyids is one signer
	for _, s := range e.sigs {
		if !contains(ro.keyids, s.keyid) {
			continue
		}
		k, ok := r.keys[s.keyid]
		if !ok || valid[k.material()] {
			continue
		}
		if k.verify(e.payload, s.sig) {
			valid[k.material()] = true
		}
	}
	if int64(len(valid)) < ro.threshold {
		return fmt.Errorf("%s: %d valid signature(s) of the %s role, it needs %d", e.kind, len(valid), name, ro.threshold)
	}
	return nil
}

// sameKeys says whether two roots give a role the same keys and threshold.
func sameKeys(a, b *root, name string) bool {
	ra, rb := a.roles[name], b.roles[name]
	if ra.threshold != rb.threshold || len(ra.keyids) != len(rb.keyids) {
		return false
	}
	for _, id := range ra.keyids {
		if !contains(rb.keyids, id) {
			return false
		}
		// the same keyid over another key is another key: a root may file any key under any keyid
		ka, oka := a.keys[id]
		kb, okb := b.keys[id]
		if oka != okb || (oka && ka.material() != kb.material()) {
			return false
		}
	}
	return true
}

// fileMeta is a META entry: the version, and the length and hashes when given.
type fileMeta struct {
	version int64
	length  int64 // -1 when not given
	hashes  map[string]string
}

func metaOf(e *envelope, name string) (fileMeta, error) {
	meta, ok := e.signed["meta"].(map[string]any)
	if !ok {
		return fileMeta{}, fmt.Errorf("%s: no meta object", e.kind)
	}
	m, ok := meta[name].(map[string]any)
	if !ok {
		return fileMeta{}, fmt.Errorf("%s: meta names no %s", e.kind, name)
	}
	return fileMetaOf(m, e.kind+" meta "+name, true)
}

func fileMetaOf(m map[string]any, what string, versioned bool) (fileMeta, error) {
	fm := fileMeta{length: -1, hashes: map[string]string{}}
	if versioned {
		v, ok := m["version"].(int64)
		if !ok || v < 1 {
			return fm, fmt.Errorf("%s: version is an integer of at least 1", what)
		}
		fm.version = v
	}
	if l, present := m["length"]; present {
		n, ok := l.(int64)
		if !ok || n < 0 {
			return fm, fmt.Errorf("%s: length is a non-negative integer", what)
		}
		fm.length = n
	}
	if h, present := m["hashes"]; present {
		hm, ok := h.(map[string]any)
		if !ok || len(hm) == 0 {
			return fm, fmt.Errorf("%s: hashes is a non-empty object", what)
		}
		for alg, v := range hm {
			s, ok := v.(string)
			if !ok {
				return fm, fmt.Errorf("%s: hash %s is a hex string", what, alg)
			}
			fm.hashes[alg] = s
		}
	}
	return fm, nil
}

// check verifies data against the length and every hash given; an algorithm this verifier does not know refuses.
func (fm fileMeta) check(data []byte, what string) error {
	if fm.length >= 0 && int64(len(data)) != fm.length {
		return fmt.Errorf("%s: %d bytes, the metadata says %d", what, len(data), fm.length)
	}
	for alg, want := range fm.hashes {
		var h hash.Hash
		switch alg {
		case "sha256":
			h = sha256.New()
		case "sha512":
			h = sha512.New()
		default:
			return fmt.Errorf("%s: hash algorithm %q is not one this verifier takes (sha256, sha512)", what, alg)
		}
		h.Write(data)
		w, err := hex.DecodeString(want)
		if err != nil || subtle.ConstantTimeCompare(h.Sum(nil), w) != 1 {
			return fmt.Errorf("%s: its %s is not the one the metadata names", what, alg)
		}
	}
	return nil
}
