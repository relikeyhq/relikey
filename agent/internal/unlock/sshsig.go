// SPDX-License-Identifier: EUPL-1.2

package unlock

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
)

// Namespace is the presence proof's SSHSIG namespace (ssh-keygen -Y sign -n relikey-unlock).
const Namespace = "relikey-unlock"

// The FIDO flags a security key's signature carries (PROTOCOL.u2f): the person touched the key, and the key checked
// their PIN.
const (
	FlagUserPresent  = 0x01
	FlagUserVerified = 0x04
)

// ProofText is what the person signs for a challenge: edge, node and nonce, so a proof serves no other challenge.
func ProofText(edge, node, nonce string) []byte {
	return []byte("relikey-unlock-v1|" + edge + "|" + node + "|" + nonce)
}

// VerifyPresence checks an armored SSH signature (PROTOCOL.sshsig) over message: made by k in the unlock namespace,
// by the security key itself (PROTOCOL.u2f), with the person present, and with their PIN when requirePIN. Warpgate
// does not check the FIDO flags at sign-in (russh #760), so this is where touch and PIN are enforced (decision 0030
// point 2).
func VerifyPresence(armored string, k *Key, message []byte, requirePIN bool) error {
	env, err := dearmor(armored)
	if err != nil {
		return err
	}
	r := &reader{b: env}
	if string(r.raw(6)) != "SSHSIG" || r.u32() != 1 {
		return fmt.Errorf("the proof is not an SSH signature (version 1)")
	}
	pub, ns, reserved, halg, sig := r.str(), r.str(), r.str(), r.str(), r.str()
	if r.err != nil || len(r.b) != 0 {
		return fmt.Errorf("the proof is malformed")
	}
	if !bytes.Equal(pub, k.Blob) {
		return fmt.Errorf("the proof is signed by another key than the challenge's (%s)", k.Fingerprint())
	}
	if string(ns) != Namespace {
		return fmt.Errorf("the proof is for namespace %q, not %q: sign with ssh-keygen -Y sign -n %s", ns, Namespace, Namespace)
	}
	var h []byte
	switch string(halg) {
	case "sha512":
		s := sha512.Sum512(message)
		h = s[:]
	case "sha256":
		s := sha256.Sum256(message)
		h = s[:]
	default:
		return fmt.Errorf("the proof's hash %q is not sha512 or sha256", halg)
	}
	signed := wire(raw("SSHSIG"), ns, reserved, halg, h)
	flags, err := verifySK(k, signed, sig)
	if err != nil {
		return err
	}
	if flags&FlagUserPresent == 0 {
		return fmt.Errorf("the proof was made without touching the security key")
	}
	if requirePIN && flags&FlagUserVerified == 0 {
		return fmt.Errorf("the proof was made without the security key's PIN, which this edge requires")
	}
	return nil
}

// verifySK checks a security key's signature over data and returns its flags. The authenticator signs
// SHA256(application) || flags || counter || SHA256(data), with no extensions (PROTOCOL.u2f).
func verifySK(k *Key, data, sig []byte) (byte, error) {
	r := &reader{b: sig}
	typ, s := string(r.str()), r.str()
	flags := r.raw(1)
	counter := r.raw(4)
	if r.err != nil || len(r.b) != 0 {
		return 0, fmt.Errorf("the proof's signature is malformed")
	}
	if typ != k.Type {
		return 0, fmt.Errorf("the proof's signature is %s, not the key's %s", typ, k.Type)
	}
	app, msg := sha256.Sum256([]byte(k.Application)), sha256.Sum256(data)
	d := make([]byte, 0, 32+1+4+32)
	d = append(append(append(append(d, app[:]...), flags...), counter...), msg[:]...)
	switch k.Type {
	case TypeSKEd25519:
		if len(s) != ed25519.SignatureSize || !ed25519.Verify(k.ed, d, s) {
			return 0, fmt.Errorf("the proof's signature does not verify against the key")
		}
	case TypeSKECDSA:
		rs := &reader{b: s}
		rb, sb := rs.str(), rs.str()
		if rs.err != nil || len(rs.b) != 0 {
			return 0, fmt.Errorf("the proof's ECDSA signature is malformed")
		}
		digest := sha256.Sum256(d)
		if !ecdsa.Verify(k.ec, digest[:], new(big.Int).SetBytes(rb), new(big.Int).SetBytes(sb)) {
			return 0, fmt.Errorf("the proof's signature does not verify against the key")
		}
	default:
		return 0, fmt.Errorf("key type %s is not a security key", k.Type)
	}
	return flags[0], nil
}

func dearmor(s string) ([]byte, error) {
	const begin, end = "-----BEGIN SSH SIGNATURE-----", "-----END SSH SIGNATURE-----"
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r", ""))
	if !strings.HasPrefix(s, begin) || !strings.HasSuffix(s, end) {
		return nil, fmt.Errorf("the proof is not an armored SSH signature (%s ... %s)", begin, end)
	}
	body := strings.Join(strings.Fields(strings.TrimSuffix(strings.TrimPrefix(s, begin), end)), "")
	b, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, fmt.Errorf("the proof is not valid base64")
	}
	return b, nil
}
