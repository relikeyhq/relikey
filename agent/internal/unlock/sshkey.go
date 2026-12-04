// SPDX-License-Identifier: EUPL-1.2

// Package unlock is the edge's half of phoned unlock (decision 0030, contract C-08, edge protocol 1.6 section 10):
// a challenge naming person, target, minutes and the person's security key, a presence proof made with that key, one
// code read from KeyClerk over the phone, a rate limit and a lock-out, and the grant: a short local visit lease on
// its own Warpgate account, timed on the boot clock. The code itself is kcedge.UnlockCode.
package unlock

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
)

// The key types an unlock accepts: security keys only (decision 0030 point 2). A plain ssh-ed25519 key is a file,
// not a hardware key.
const (
	TypeSKEd25519 = "sk-ssh-ed25519@openssh.com"
	TypeSKECDSA   = "sk-ecdsa-sha2-nistp256@openssh.com"
)

// KeyTypes lists them, for messages and for the apply layer.
var KeyTypes = []string{TypeSKEd25519, TypeSKECDSA}

// Key is a security key's OpenSSH public key (PROTOCOL.u2f): its type, the key, and the FIDO application it was made
// for, with the wire blob the fingerprint is taken over.
type Key struct {
	Type        string
	Line        string // "type base64", as Warpgate stores it
	Blob        []byte
	Application string
	ed          ed25519.PublicKey
	ec          *ecdsa.PublicKey
}

// ParseKey reads an OpenSSH public key line and accepts only a security key whose blob is whole and names its type.
func ParseKey(line string) (*Key, error) {
	f := strings.Fields(line)
	if len(f) < 2 {
		return nil, fmt.Errorf("not an OpenSSH public key line (type, base64, comment)")
	}
	if !slices.Contains(KeyTypes, f[0]) {
		return nil, fmt.Errorf("key type %s is not a security key: an unlock takes only %s", f[0], strings.Join(KeyTypes, ", "))
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return nil, fmt.Errorf("the key is not valid base64")
	}
	r := &reader{b: blob}
	if string(r.str()) != f[0] {
		return nil, fmt.Errorf("the key's blob does not name its type %s", f[0])
	}
	k := &Key{Type: f[0], Line: f[0] + " " + f[1], Blob: blob}
	switch k.Type {
	case TypeSKEd25519:
		pk := r.str()
		if len(pk) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("the key's ed25519 point is %d bytes, not %d", len(pk), ed25519.PublicKeySize)
		}
		k.ed = ed25519.PublicKey(bytes.Clone(pk))
	case TypeSKECDSA:
		if string(r.str()) != "nistp256" {
			return nil, fmt.Errorf("the key's curve is not nistp256")
		}
		q := r.str()
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), q)
		if err != nil {
			return nil, fmt.Errorf("the key's P-256 point is not valid")
		}
		k.ec = pub
	}
	k.Application = string(r.str())
	if r.err != nil || len(r.b) != 0 {
		return nil, fmt.Errorf("the key's blob is malformed")
	}
	if !strings.HasPrefix(k.Application, "ssh:") {
		return nil, fmt.Errorf("the key's FIDO application %q is not an ssh: application", k.Application)
	}
	return k, nil
}

// Fingerprint is the key's fingerprint as OpenSSH prints it and as KeyClerk checks it: "SHA256:" and the unpadded
// base64 of the blob's SHA-256.
func (k *Key) Fingerprint() string { return fingerprint(k.Blob) }

func fingerprint(blob []byte) string {
	s := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(s[:])
}

// reader reads the SSH wire format (RFC 4251 section 5); the first error sticks.
type reader struct {
	b   []byte
	err error
}

func (r *reader) fail() { r.err, r.b = fmt.Errorf("truncated"), nil }

func (r *reader) raw(n int) []byte {
	if r.err != nil || n < 0 || len(r.b) < n {
		r.fail()
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) u32() uint32 {
	v := r.raw(4)
	if v == nil {
		return 0
	}
	return binary.BigEndian.Uint32(v)
}

func (r *reader) str() []byte {
	n := r.u32()
	if r.err != nil || uint64(n) > uint64(len(r.b)) {
		r.fail()
		return nil
	}
	return r.raw(int(n))
}

// wire builds the SSH wire format: []byte items as strings, raw items as they are.
type raw []byte

func wire(items ...any) []byte {
	var out []byte
	for _, it := range items {
		switch v := it.(type) {
		case raw:
			out = append(out, v...)
		case []byte:
			out = binary.BigEndian.AppendUint32(out, uint32(len(v)))
			out = append(out, v...)
		case string:
			out = binary.BigEndian.AppendUint32(out, uint32(len(v)))
			out = append(out, v...)
		}
	}
	return out
}
