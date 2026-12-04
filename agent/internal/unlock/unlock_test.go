// SPDX-License-Identifier: EUPL-1.2

package unlock

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"relikey/agent/internal/clock"
	"relikey/agent/internal/kcedge"
)

// A real signature from OpenSSH 9 (ssh-keygen -Y sign -n relikey-unlock) with a plain ed25519 key: the envelope and
// the fingerprint are OpenSSH's, so the security-key path below is checked against the format, not only itself.
const (
	fixturePub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMpp5HZHexzxx/UvcN+DMZSewogtoZQpRGacy6LIrkMS fixture"
	fixtureFP  = "SHA256:yr/dsp9UzaOHodIa0vX9eJh997o7rtjaKaCPNUcWULY"
	fixtureMsg = "relikey-unlock-v1|plant-a|node1|ABCDEFGHIJKLMNOP"
	fixtureSig = `-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgymnkdkd7HPHH9S9w34MxlJ7CiC
2hlClEZpzLosiuQxIAAAAOcmVsaWtleS11bmxvY2sAAAAAAAAABnNoYTUxMgAAAFMAAAAL
c3NoLWVkMjU1MTkAAABAcoVk1MgV943BhRsFm3S5ATngArQDl234PizTFY6IoaZ4VI/JqI
pf9FGlC/vv5l7e4zveje+fu2H3kw7uljpqBg==
-----END SSH SIGNATURE-----`
)

func TestTheFingerprintIsOpenSSHs(t *testing.T) {
	blob, _ := base64.StdEncoding.DecodeString(strings.Fields(fixturePub)[1])
	if got := fingerprint(blob); got != fixtureFP {
		t.Fatalf("fingerprint %s, ssh-keygen -lf says %s", got, fixtureFP)
	}
}

// The signed data VerifyPresence builds must be what OpenSSH signs: checked by verifying OpenSSH's own signature.
func TestTheSignedDataIsOpenSSHs(t *testing.T) {
	env, err := dearmor(fixtureSig)
	if err != nil {
		t.Fatal(err)
	}
	r := &reader{b: env}
	if string(r.raw(6)) != "SSHSIG" || r.u32() != 1 {
		t.Fatal("not SSHSIG v1")
	}
	pub, ns, reserved, halg, sig := r.str(), r.str(), r.str(), r.str(), r.str()
	if r.err != nil || string(ns) != Namespace || string(halg) != "sha512" {
		t.Fatalf("envelope: %v %q %q", r.err, ns, halg)
	}
	h := sha512.Sum512([]byte(fixtureMsg))
	signed := wire(raw("SSHSIG"), ns, reserved, halg, h[:])
	pr, sr := &reader{b: pub}, &reader{b: sig}
	pr.str()
	key := pr.str()
	sr.str()
	s := sr.str()
	if !ed25519.Verify(ed25519.PublicKey(key), signed, s) {
		t.Fatal("OpenSSH's signature does not verify over the signed data built here")
	}
	if ProofText("plant-a", "node1", "ABCDEFGHIJKLMNOP") == nil || string(ProofText("plant-a", "node1", "ABCDEFGHIJKLMNOP")) != fixtureMsg {
		t.Fatal("ProofText changed: the guide's ssh-keygen command signs this text")
	}
}

// skKey is a simulated security key: it signs as an authenticator does (PROTOCOL.u2f).
type skKey struct {
	typ  string
	line string
	blob []byte
	ed   ed25519.PrivateKey
	ec   *ecdsa.PrivateKey
}

const app = "ssh:"

func newSKEd25519(t *testing.T) *skKey {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	blob := wire(TypeSKEd25519, []byte(pub), app)
	return &skKey{typ: TypeSKEd25519, blob: blob, ed: priv, line: TypeSKEd25519 + " " + base64.StdEncoding.EncodeToString(blob) + " sk"}
}

func newSKECDSA(t *testing.T) *skKey {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	q, _ := priv.PublicKey.Bytes()
	blob := wire(TypeSKECDSA, "nistp256", q, app)
	return &skKey{typ: TypeSKECDSA, blob: blob, ec: priv, line: TypeSKECDSA + " " + base64.StdEncoding.EncodeToString(blob) + " sk"}
}

func mpint(b []byte) []byte {
	if len(b) > 0 && b[0]&0x80 != 0 {
		return append([]byte{0}, b...)
	}
	return b
}

// sign makes an armored SSHSIG over msg in namespace ns with the given FIDO flags.
func (k *skKey) sign(t *testing.T, msg []byte, ns string, flags byte) string {
	h := sha512.Sum512(msg)
	signed := wire(raw("SSHSIG"), ns, "", "sha512", h[:])
	appH, msgH := sha256.Sum256([]byte(app)), sha256.Sum256(signed)
	counter := binary.BigEndian.AppendUint32(nil, 7)
	d := append(append(append(append([]byte{}, appH[:]...), flags), counter...), msgH[:]...)
	var s []byte
	if k.ed != nil {
		s = ed25519.Sign(k.ed, d)
	} else {
		dg := sha256.Sum256(d)
		r, ss, err := ecdsa.Sign(rand.Reader, k.ec, dg[:])
		if err != nil {
			t.Fatal(err)
		}
		s = wire(mpint(r.Bytes()), mpint(ss.Bytes()))
	}
	skSig := append(append(wire(k.typ, s), flags), counter...)
	env := wire(raw("SSHSIG"), raw(binary.BigEndian.AppendUint32(nil, 1)), k.blob, ns, "", "sha512", skSig)
	b64 := base64.StdEncoding.EncodeToString(env)
	var out strings.Builder
	out.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for len(b64) > 70 {
		out.WriteString(b64[:70] + "\n")
		b64 = b64[70:]
	}
	out.WriteString(b64 + "\n-----END SSH SIGNATURE-----\n")
	return out.String()
}

func TestOnlySecurityKeysAreTaken(t *testing.T) {
	for _, k := range []*skKey{newSKEd25519(t), newSKECDSA(t)} {
		got, err := ParseKey(k.line)
		if err != nil || got.Type != k.typ || got.Application != app || got.Fingerprint() != fingerprint(k.blob) {
			t.Fatalf("%s: %v", k.typ, err)
		}
	}
	if _, err := ParseKey(fixturePub); err == nil || !strings.Contains(err.Error(), "not a security key") {
		t.Fatalf("a plain ed25519 key was taken: %v", err)
	}
	k := newSKEd25519(t)
	wrong := TypeSKECDSA + " " + base64.StdEncoding.EncodeToString(k.blob)
	if _, err := ParseKey(wrong); err == nil {
		t.Fatal("a blob naming another type was taken")
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	web := TypeSKEd25519 + " " + base64.StdEncoding.EncodeToString(wire(TypeSKEd25519, []byte(pub), "https://example"))
	if _, err := ParseKey(web); err == nil {
		t.Fatal("a key made for a web application was taken")
	}
	trail := TypeSKEd25519 + " " + base64.StdEncoding.EncodeToString(append(wire(TypeSKEd25519, []byte(pub), app), 0))
	if _, err := ParseKey(trail); err == nil {
		t.Fatal("a blob with trailing bytes was taken")
	}
}

func TestThePresenceProof(t *testing.T) {
	msg := ProofText("plant-a", "n1", "NONCE")
	for _, k := range []*skKey{newSKEd25519(t), newSKECDSA(t)} {
		key, _ := ParseKey(k.line)
		ok := k.sign(t, msg, Namespace, FlagUserPresent|FlagUserVerified)
		if err := VerifyPresence(ok, key, msg, true); err != nil {
			t.Fatalf("%s: a good proof was refused: %v", k.typ, err)
		}
		for name, c := range map[string]struct {
			sig  string
			msg  []byte
			pin  bool
			want string
		}{
			"no touch":          {k.sign(t, msg, Namespace, FlagUserVerified), msg, false, "without touching"},
			"no PIN, required":  {k.sign(t, msg, Namespace, FlagUserPresent), msg, true, "without the security key's PIN"},
			"another namespace": {k.sign(t, msg, "file", FlagUserPresent|FlagUserVerified), msg, false, "namespace"},
			"another text":      {ok, ProofText("plant-a", "n1", "OTHER"), false, "does not verify"},
			"not armored":       {"AAAA", msg, false, "not an armored"},
		} {
			if err := VerifyPresence(c.sig, key, c.msg, c.pin); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%s, %s: got %v, want %q", k.typ, name, err, c.want)
			}
		}
		if err := VerifyPresence(k.sign(t, msg, Namespace, FlagUserPresent), key, msg, false); err != nil {
			t.Fatalf("%s: a site without the PIN refused a touched proof: %v", k.typ, err)
		}
	}
	a, b := newSKEd25519(t), newSKEd25519(t)
	kb, _ := ParseKey(b.line)
	if err := VerifyPresence(a.sign(t, msg, Namespace, FlagUserPresent|FlagUserVerified), kb, msg, false); err == nil ||
		!strings.Contains(err.Error(), "another key") {
		t.Fatalf("a proof by another key was taken: %v", err)
	}
}

var secret = bytes.Repeat([]byte{0x42}, 32)

func params() Params {
	return Params{Edge: "plant-a", Node: "n1", Targets: map[string]string{"plc-ssh": "plc-operators"}, RequirePIN: true,
		Secret: func() ([]byte, error) { return secret, nil },
		Judge:  func(person, target, role string, minutes int) error { return nil }}
}

func fakeClock() *clock.Fake {
	return &clock.Fake{Wall: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC), Up: time.Hour, ID: "boot-1"}
}

// proven makes a challenge and proves it, returning the challenge and the right code.
func proven(t *testing.T, st *State, c clock.Clock, p Params, entry, person string, minutes int) (*Challenge, string) {
	t.Helper()
	k := newSKEd25519(t)
	ch, err := NewChallenge(st, c, p, rand.Reader, entry, person, "plc-ssh", minutes, k.line)
	if err != nil {
		t.Fatal(err)
	}
	if err := Prove(st, c, p, ch.Nonce, k.sign(t, ProofText(p.Edge, p.Node, ch.Nonce), Namespace, FlagUserPresent|FlagUserVerified)); err != nil {
		t.Fatal(err)
	}
	code, _ := kcedge.UnlockCode(secret, p.Edge, p.Node, person, ch.Fingerprint, "plc-ssh", ch.Nonce, minutes)
	return ch, code
}

func TestAnUnlockGrantsOnceForItsMinutes(t *testing.T) {
	st, c, p := &State{}, fakeClock(), params()
	ch, code := proven(t, st, c, p, EntryAdmin, "op:ann", 20)
	read := strings.ToLower(code[:5] + " " + code[5:]) // as read over the phone
	g, err := Unlock(st, c, p, EntryAdmin, ch.Nonce, read, 0)
	if err != nil {
		t.Fatal(err)
	}
	if g.Account != "unlock-"+strings.ToLower(ch.Nonce[:8]) || g.Role != "plc-operators" || g.Minutes != 20 || len(g.Receipt) != 6 {
		t.Fatalf("grant %+v", g)
	}
	if r, _ := Receipt(secret, "plant-a", "n1", "op:ann", ch.Fingerprint, "plc-ssh", ch.Nonce, 20, code); g.Receipt != r {
		t.Fatal("the receipt is not the documented construction")
	}
	v := VisitLeases(Live(st, c), c)
	if len(v) != 1 || v[0].Username != g.Account || len(v[0].Targets) != 1 || v[0].Targets[0] != "plc-ssh" ||
		v[0].SSHKey != ch.Key || !v[0].Ends.Equal(c.Now().Add(20*time.Minute)) {
		t.Fatalf("visit lease %+v", v)
	}
	if _, err := Unlock(st, c, p, EntryAdmin, ch.Nonce, code, 0); err == nil || !strings.Contains(err.Error(), "no pending challenge") {
		t.Fatalf("a code was taken twice: %v", err)
	}
	if st.countWrong(c, EntryAdmin) != 0 {
		t.Fatal("a used nonce counted as a wrong code")
	}
	c.Advance(20*time.Minute - time.Second)
	if len(Live(st, c)) != 1 {
		t.Fatal("the grant ended early")
	}
	c.Advance(time.Second)
	Prune(st, c, p)
	if len(Live(st, c)) != 0 || len(st.Grants) != 0 || st.Events[len(st.Events)-1].Kind != "ended" {
		t.Fatalf("the grant outlived its minutes: %+v", st.Grants)
	}
	for _, e := range st.Events {
		if strings.Contains(e.Reason+e.Receipt+e.Nonce, code) {
			t.Fatal("an event holds the code")
		}
	}
}

func TestNoUnlockWithoutAProof(t *testing.T) {
	st, c, p := &State{}, fakeClock(), params()
	k := newSKEd25519(t)
	ch, err := NewChallenge(st, c, p, rand.Reader, EntryAdmin, "op:ann", "plc-ssh", 10, k.line)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := kcedge.UnlockCode(secret, "plant-a", "n1", "op:ann", ch.Fingerprint, "plc-ssh", ch.Nonce, 10)
	if _, err := Unlock(st, c, p, EntryAdmin, ch.Nonce, code, 0); err == nil || !strings.Contains(err.Error(), "presence proof") {
		t.Fatalf("an unproven challenge unlocked: %v", err)
	}
}

func TestWrongCodesDropTheChallengeAndLockOutTheEntry(t *testing.T) {
	st, c, p := &State{}, fakeClock(), params()
	ch, _ := proven(t, st, c, p, EntryAdmin, "op:ann", 10)
	for i := range 3 {
		if _, err := Unlock(st, c, p, EntryAdmin, ch.Nonce, "AAAAAAAAAA", 0); err == nil {
			t.Fatalf("wrong code %d taken", i)
		}
	}
	if st.find(ch.Nonce) >= 0 {
		t.Fatal("a challenge survived three wrong codes")
	}
	ch2, code2 := proven(t, st, c, p, EntryAdmin, "op:bob", 10)
	Unlock(st, c, p, EntryAdmin, ch2.Nonce, "AAAAAAAAAA", 0)
	Unlock(st, c, p, EntryAdmin, ch2.Nonce, "AAAAAAAAAA", 0) // the fifth wrong code within the hour
	if _, ok := st.locked(c, p, EntryAdmin); !ok {
		t.Fatal("five wrong codes did not lock out the entry")
	}
	ch3, code3 := proven(t, st, c, p, EntryAdmin, "op:cat", 10)
	if _, err := Unlock(st, c, p, EntryAdmin, ch3.Nonce, code3, 0); err == nil || !strings.Contains(err.Error(), "locked out") {
		t.Fatalf("a locked-out entry unlocked: %v", err)
	}
	_ = code2
	chS, codeS := proven(t, st, c, p, EntrySelf, "op:dan", 10)
	if _, err := Unlock(st, c, p, EntrySelf, chS.Nonce, codeS, 0); err != nil {
		t.Fatalf("the admin's lock-out locked out self-service too: %v", err)
	}
	c.Advance(30 * time.Minute) // the lock-out ends; ch3 expired meanwhile (15 minutes), so a fresh challenge
	ch4, code4 := proven(t, st, c, p, EntryAdmin, "op:cat", 10)
	if _, err := Unlock(st, c, p, EntryAdmin, ch4.Nonce, code4, 0); err != nil {
		t.Fatalf("the lock-out did not end after 30 minutes: %v", err)
	}
}

func TestAnUnknownNonceIsNotAGuess(t *testing.T) {
	st, c, p := &State{}, fakeClock(), params()
	for range 10 {
		Unlock(st, c, p, EntryAdmin, "NOSUCHNONCE00000", "AAAAAAAAAA", 0)
	}
	if st.countWrong(c, EntryAdmin) != 0 || len(st.Lockout) != 0 {
		t.Fatal("unknown nonces counted toward the lock-out")
	}
}

func TestARebootEndsGrantsAndChallengesButNotTheLockOut(t *testing.T) {
	st, c, p := &State{}, fakeClock(), params()
	ch, code := proven(t, st, c, p, EntryAdmin, "op:ann", 30)
	if _, err := Unlock(st, c, p, EntryAdmin, ch.Nonce, code, 0); err != nil {
		t.Fatal(err)
	}
	pend, _ := proven(t, st, c, p, EntryAdmin, "op:bob", 10)
	for range 5 {
		other, _ := proven(t, st, c, p, EntryAdmin, "op:x", 10)
		Unlock(st, c, p, EntryAdmin, other.Nonce, "AAAAAAAAAA", 0)
	}
	c.ID, c.Up, c.Wall = "boot-2", time.Minute, c.Wall.Add(-48*time.Hour) // rebooted, wall clock set back
	Prune(st, c, p)
	if len(Live(st, c)) != 0 || st.find(pend.Nonce) >= 0 {
		t.Fatal("a grant or a challenge survived a reboot")
	}
	if _, ok := st.locked(c, p, EntryAdmin); !ok {
		t.Fatal("a reboot ended the lock-out")
	}
	c.Advance(30 * time.Minute)
	Prune(st, c, p)
	if _, ok := st.locked(c, p, EntryAdmin); ok {
		t.Fatal("the lock-out outlived 30 minutes of the new boot")
	}
}

func TestTheApproverMayApproveLessNeverMore(t *testing.T) {
	st, c, p := &State{}, fakeClock(), params()
	ch, _ := proven(t, st, c, p, EntryAdmin, "op:ann", 30)
	less, _ := kcedge.UnlockCode(secret, "plant-a", "n1", "op:ann", ch.Fingerprint, "plc-ssh", ch.Nonce, 10)
	if g, err := Unlock(st, c, p, EntryAdmin, ch.Nonce, less, 10); err != nil || g.Minutes != 10 {
		t.Fatalf("a shorter approval was refused: %v", err)
	}
	ch2, _ := proven(t, st, c, p, EntryAdmin, "op:bob", 10)
	more, _ := kcedge.UnlockCode(secret, "plant-a", "n1", "op:bob", ch2.Fingerprint, "plc-ssh", ch2.Nonce, 60)
	if _, err := Unlock(st, c, p, EntryAdmin, ch2.Nonce, more, 60); err == nil {
		t.Fatal("more minutes than asked were granted")
	}
}

func TestTheChallengeChecksItsInputs(t *testing.T) {
	st, c, p := &State{}, fakeClock(), params()
	k := newSKEd25519(t)
	for name, f := range map[string]func() error{
		"a username, not an anchor": func() error {
			_, err := NewChallenge(st, c, p, rand.Reader, EntryAdmin, "ann", "plc-ssh", 10, k.line)
			return err
		},
		"an anchor with a bar": func() error {
			_, err := NewChallenge(st, c, p, rand.Reader, EntryAdmin, "op:a|b", "plc-ssh", 10, k.line)
			return err
		},
		"a target the edge does not have": func() error {
			_, err := NewChallenge(st, c, p, rand.Reader, EntryAdmin, "op:ann", "scada-admin", 10, k.line)
			return err
		},
		"more than the edge's maximum": func() error {
			_, err := NewChallenge(st, c, p, rand.Reader, EntryAdmin, "op:ann", "plc-ssh", 61, k.line)
			return err
		},
		"a plain key": func() error {
			_, err := NewChallenge(st, c, p, rand.Reader, EntryAdmin, "op:ann", "plc-ssh", 10, fixturePub)
			return err
		},
		"an unknown entry": func() error {
			_, err := NewChallenge(st, c, p, rand.Reader, "web", "op:ann", "plc-ssh", 10, k.line)
			return err
		},
	} {
		if f() == nil {
			t.Fatalf("%s was taken", name)
		}
	}
	a, _ := NewChallenge(st, c, p, rand.Reader, EntryAdmin, "op:ann", "plc-ssh", 10, k.line)
	b, _ := NewChallenge(st, c, p, rand.Reader, EntryAdmin, "op:ann", "plc-ssh", 10, k.line)
	if st.find(a.Nonce) >= 0 || st.find(b.Nonce) < 0 || len(a.Nonce) != 16 {
		t.Fatal("a new challenge for the same person and target did not replace the old one")
	}
	for range p.withDefaults().ChallengesPerHour { // proved challenges count toward the cap (E-M5)
		ch, _ := NewChallenge(st, c, p, rand.Reader, EntryAdmin, "op:ann", "plc-ssh", 10, k.line)
		if err := Prove(st, c, p, ch.Nonce, k.sign(t, ProofText(p.Edge, p.Node, ch.Nonce), Namespace, FlagUserPresent|FlagUserVerified)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := NewChallenge(st, c, p, rand.Reader, EntryAdmin, "op:ann", "plc-ssh", 10, k.line); err == nil ||
		!strings.Contains(err.Error(), "challenges in the last hour") {
		t.Fatalf("the hourly cap did not hold: %v", err)
	}
	c.Advance(15 * time.Minute)
	Prune(st, c, p)
	if len(st.Pending) != 0 {
		t.Fatal("a challenge outlived its 15 minutes")
	}
}

func TestSettingsMayTightenNeverLoosen(t *testing.T) {
	for name, f := range map[string]func(*Params){
		"20 wrong codes an hour": func(p *Params) { p.WrongPerHour = 20 },
		"a 5-minute lock-out":    func(p *Params) { p.Lockout = 5 * time.Minute },
		"a 2-hour challenge":     func(p *Params) { p.ChallengeLife = 2 * time.Hour },
		"5 tries per challenge":  func(p *Params) { p.WrongPerChallenge = 5 },
		"50 challenges an hour":  func(p *Params) { p.ChallengesPerHour = 50 },
		"no unlock key":          func(p *Params) { p.Secret = nil },
	} {
		p := params()
		f(&p)
		if p.Check() == nil {
			t.Fatalf("%s was allowed", name)
		}
	}
	p := params()
	p.WrongPerHour, p.Lockout = 2, time.Hour
	if err := p.Check(); err != nil {
		t.Fatalf("tighter settings were refused: %v", err)
	}
}

func TestTheStateFileRoundTrips(t *testing.T) {
	dir := t.TempDir()
	c, p := fakeClock(), params()
	k := newSKEd25519(t)
	var nonce string
	if err := Update(dir, func(st *State) error {
		ch, err := NewChallenge(st, c, p, rand.Reader, EntryAdmin, "op:ann", "plc-ssh", 10, k.line)
		if ch != nil {
			nonce = ch.Nonce
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	st, err := Read(dir)
	if err != nil || st.find(nonce) < 0 || len(st.Events) != 1 {
		t.Fatalf("read back: %v", err)
	}
}

func TestTheCeilingJudgesTheChallengeAndTheCode(t *testing.T) {
	st, c, p := &State{}, fakeClock(), params()
	k := newSKEd25519(t)
	p.Judge = nil
	if _, err := NewChallenge(st, c, p, rand.Reader, EntryAdmin, "op:ann", "plc-ssh", 10, k.line); err == nil ||
		!strings.Contains(err.Error(), "no ceiling") {
		t.Fatalf("a challenge without a ceiling to judge it was taken: %v", err)
	}
	p = params()
	ch, code := proven(t, st, c, p, EntryAdmin, "op:ann", 10)
	p.Judge = func(person, target, role string, minutes int) error { return fmt.Errorf("no unlock rules") }
	if _, err := Unlock(st, c, p, EntryAdmin, ch.Nonce, code, 0); err == nil || !strings.Contains(err.Error(), "ceiling refuses") {
		t.Fatalf("a code was taken after the ceiling changed to refuse: %v", err)
	}
}

// A ceiling without unlock rules (edge protocol 1.7) refuses every grant and says why; one with them allows the
// person it names, for at most its minutes (decision 0030 point 1, KeyClerk 0.30.0).
func TestTheRealCeilingJudgesUnlocksByItsUnlockRules(t *testing.T) {
	ceiling := `{"edge":"plant-a","persons":["op:ann"],"roles":["plc-operators"],"targets":["plc-ssh"],"classes":["low"],"max_lease_hours":24,"max_offline_hours":24,"profile":"basic","serial":1}`
	err := CeilingJudge(ceiling, nil)("op:ann", "plc-ssh", "plc-operators", 30)
	if err == nil || !strings.Contains(err.Error(), "allows no phoned unlock") {
		t.Fatalf("the ceiling allowed an unlock or did not say why: %v", err)
	}
	withRules := strings.Replace(ceiling, `"edge":"plant-a",`, `"edge":"plant-a","unlock":{"basic":true,"max_minutes":30,"persons":["op:ann"],"roles":[],"targets":["plc-ssh"]},`, 1)
	if err := CeilingJudge(withRules, nil)("op:ann", "plc-ssh", "plc-operators", 30); err != nil {
		t.Fatalf("the unlock rules name ann for 30 minutes: %v", err)
	}
	if err := CeilingJudge(withRules, nil)("op:ann", "plc-ssh", "plc-operators", 31); err == nil || !strings.Contains(err.Error(), "longest phoned unlock") {
		t.Fatalf("31 minutes past a 30-minute rule: %v", err)
	}
	if err := CeilingJudge(withRules, nil)("op:bob", "plc-ssh", "plc-operators", 10); err == nil {
		t.Fatal("a person the unlock rules do not name was allowed")
	}
	byRole := strings.Replace(ceiling, `"edge":"plant-a",`, `"edge":"plant-a","unlock":{"basic":true,"max_minutes":30,"persons":[],"roles":["plc-operators"],"targets":["plc-ssh"]},`, 1)
	roles := map[string]map[string][]string{"op:cat": {"plc-ssh": {"plc-operators"}}}
	if err := CeilingJudge(byRole, roles)("op:cat", "plc-ssh", "plc-operators", 10); err != nil {
		t.Fatalf("cat holds a low-class lease with the rule's role: %v", err)
	}
	if err := CeilingJudge(byRole, roles)("op:dan", "plc-ssh", "plc-operators", 10); err == nil {
		t.Fatal("dan holds no low-class lease with the role, yet the target's role let him in")
	}
	if err := CeilingJudge("not json", nil)("op:ann", "plc-ssh", "plc-operators", 30); err == nil {
		t.Fatal("a broken stored ceiling allowed an unlock")
	}
}

func TestThePolicysLimitsOnlyTighten(t *testing.T) {
	p := params()
	if q := p.Tighten(nil); q.MaxMinutes != p.MaxMinutes || q.GrantsPerHour != 0 || q.ChallengesPerHour != p.ChallengesPerHour {
		t.Fatalf("no limits changed the settings: %+v", q)
	}
	q := p.Tighten(&Limits{MaxMinutes: 30, PerHour: 2}) // own: the defaults, 60 minutes and 10 challenges
	if q.MaxMinutes != 30 || q.GrantsPerHour != 2 || q.ChallengesPerHour != p.ChallengesPerHour || q.Check() != nil {
		t.Fatalf("the policy's tighter limits were not taken: %+v", q)
	}
	p.MaxMinutes, p.ChallengesPerHour = 20, 3
	q = p.Tighten(&Limits{MaxMinutes: 1440, PerHour: 60})
	if q.MaxMinutes != 20 || q.ChallengesPerHour != 3 || q.GrantsPerHour != 60 || q.Check() != nil {
		t.Fatalf("the policy loosened the node's own limits: %+v", q)
	}
	st, c := &State{}, fakeClock()
	k := newSKEd25519(t)
	if _, err := NewChallenge(st, c, p.Tighten(&Limits{MaxMinutes: 10, PerHour: 5}), rand.Reader, EntryAdmin, "op:ann", "plc-ssh", 15, k.line); err == nil ||
		!strings.Contains(err.Error(), "1 to 10") {
		t.Fatalf("a challenge past the policy's longest unlock was taken: %v", err)
	}
}

func TestThePolicyCapsUnlocksAnHour(t *testing.T) {
	st, c := &State{}, fakeClock()
	p := params().Tighten(&Limits{MaxMinutes: 60, PerHour: 2})
	for _, who := range []string{"op:ann", "op:bob"} {
		ch, code := proven(t, st, c, p, EntryAdmin, who, 5)
		if _, err := Unlock(st, c, p, EntryAdmin, ch.Nonce, code, 0); err != nil {
			t.Fatal(err)
		}
	}
	c.Advance(10 * time.Minute) // both grants ended; the hour has not
	Prune(st, c, p)
	k := newSKEd25519(t)
	if _, err := NewChallenge(st, c, p, rand.Reader, EntryAdmin, "op:cat", "plc-ssh", 5, k.line); err == nil ||
		!strings.Contains(err.Error(), "unlock_limits") {
		t.Fatalf("a third unlock within the hour was started: %v", err)
	}
	// The code is checked against the cap too, before it is compared: a capped code never counts as a wrong one.
	q := p
	q.GrantsPerHour = 0
	ch, code := proven(t, st, c, q, EntryAdmin, "op:cat", 5)
	if _, err := Unlock(st, c, p, EntryAdmin, ch.Nonce, code, 0); err == nil || !strings.Contains(err.Error(), "unlock_limits") {
		t.Fatalf("a code past the hour's cap granted: %v", err)
	}
	if st.countWrong(c, EntryAdmin) != 0 {
		t.Fatal("a capped code counted as a wrong one")
	}
	c.Advance(50 * time.Minute) // the hour since the first grant has passed
	Prune(st, c, p)
	ch, code = proven(t, st, c, p, EntryAdmin, "op:cat", 5)
	if _, err := Unlock(st, c, p, EntryAdmin, ch.Nonce, code, 0); err != nil {
		t.Fatalf("after the hour an unlock is still refused: %v", err)
	}
}

func TestAGrantIsReportedUntilItsEndIsDelivered(t *testing.T) {
	st, c, p := &State{}, fakeClock(), params()
	ch, code := proven(t, st, c, p, EntryAdmin, "op:ann", 20)
	g, err := Unlock(st, c, p, EntryAdmin, ch.Nonce, code, 0)
	if err != nil {
		t.Fatal(err)
	}
	sent := ForReport(st)
	want := kcedge.UnlockGrant{Node: "n1", Nonce: ch.Nonce, Person: "op:ann", Target: "plc-ssh", Fingerprint: ch.Fingerprint,
		Minutes: 20, Receipt: g.Receipt, GrantedAt: "2026-11-29T12:00:00Z"}
	if len(sent) != 1 || sent[0].EndedAt != nil || sent[0] != want {
		t.Fatalf("report %+v, want %+v", sent, want)
	}
	Delivered(st, sent)
	if len(st.Reported) != 1 {
		t.Fatal("a running grant was dropped once reported")
	}
	c.Advance(25 * time.Minute) // the tick comes late: the end is still when the minutes ran out
	Prune(st, c, p)
	sent = ForReport(st)
	if len(sent) != 1 || sent[0].EndedAt == nil || *sent[0].EndedAt != "2026-11-29T12:20:00Z" {
		t.Fatalf("the ended grant reports %+v", sent)
	}
	Delivered(st, nil) // a report not delivered drops nothing
	if len(st.Reported) != 1 {
		t.Fatal("an undelivered end was dropped")
	}
	Delivered(st, sent)
	if len(st.Reported) != 0 {
		t.Fatalf("a delivered end stayed: %+v", st.Reported)
	}
}

func TestARebootEndsAReportedGrantAtOnce(t *testing.T) {
	st, c, p := &State{}, fakeClock(), params()
	ch, code := proven(t, st, c, p, EntryAdmin, "op:ann", 60)
	if _, err := Unlock(st, c, p, EntryAdmin, ch.Nonce, code, 0); err != nil {
		t.Fatal(err)
	}
	c.Advance(10 * time.Minute)
	c.ID, c.Up = "boot-2", time.Minute
	Prune(st, c, p)
	if r := ForReport(st); len(r) != 1 || r[0].EndedAt == nil || *r[0].EndedAt != c.Now().UTC().Format(time.RFC3339) {
		t.Fatalf("a reboot's end reports %+v", r)
	}
}

// The wire shape is KeyClerk 0.30.0's UNLOCK_GRANT_FIELDS exactly, ended_at null while the grant runs.
func TestTheUnlockGrantIsKeyClerksShape(t *testing.T) {
	b, err := json.Marshal(kcedge.UnlockGrant{Node: "n", Nonce: "x", Person: "op:a", Target: "t", Fingerprint: "f", Minutes: 1,
		Receipt: "ABCDEF", GrantedAt: "2026-11-29T12:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	keys := slices.Sorted(maps.Keys(m))
	want := []string{"ended_at", "fingerprint", "granted_at", "minutes", "node", "nonce", "person", "receipt", "target"}
	if !slices.Equal(keys, want) || m["ended_at"] != nil {
		t.Fatalf("fields %v (ended_at %v), want %v", keys, m["ended_at"], want)
	}
}

// adversarial review 2026-11-30: limits no bundle may carry never loosen (0 is "the default" and "no cap" to the settings), and
// a challenge made before the limits tightened is not granted past them.
func TestLimitsNoBundleCarriesRefuseEveryUnlock(t *testing.T) {
	p := params()
	p.MaxMinutes = 15
	for _, l := range []Limits{{}, {MaxMinutes: 0, PerHour: 3}, {MaxMinutes: 30, PerHour: 0}, {MaxMinutes: -5, PerHour: 3}, {MaxMinutes: 30, PerHour: 61}} {
		q := p.Tighten(&l)
		if q.Check() == nil {
			t.Fatalf("limits %+v were taken: %+v", l, q)
		}
		if w := q.withDefaults(); w.MaxMinutes > 15 {
			t.Fatalf("limits %+v loosened the node's own 15 minutes to %d", l, w.MaxMinutes)
		}
	}
}

func TestAChallengeFromBeforeTighterLimitsIsNotGrantedPastThem(t *testing.T) {
	st, c := &State{}, fakeClock()
	p := params()
	ch, code := proven(t, st, c, p, EntryAdmin, "op:ann", 30)
	if _, err := Unlock(st, c, p.Tighten(&Limits{MaxMinutes: 10, PerHour: 5}), EntryAdmin, ch.Nonce, code, 0); err == nil ||
		!strings.Contains(err.Error(), "tightened") {
		t.Fatalf("a 30 minute challenge was granted under a 10 minute limit: %v", err)
	}
	if len(st.Grants) != 0 || len(st.Reported) != 0 {
		t.Fatalf("a refused unlock left a grant: %+v", st.Grants)
	}
}

// E-M5 (security review 2026-12): self-service challenges use up only their own hourly cap and never replace the admin's.
func TestSelfServiceNeverStarvesOrReplacesTheAdminsChallenge(t *testing.T) {
	st, c, p := &State{}, fakeClock(), params()
	k := newSKEd25519(t)
	admin, err := NewChallenge(st, c, p, rand.Reader, EntryAdmin, "op:ann", "plc-ssh", 10, k.line)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		ch, err := NewChallenge(st, c, p, rand.Reader, EntrySelf, "op:ann", "plc-ssh", 10, k.line)
		if err != nil {
			if !strings.Contains(err.Error(), "self") || i == 0 {
				t.Fatalf("after %d self-service challenges: %v", i, err)
			}
			break
		}
		if err := Prove(st, c, p, ch.Nonce, k.sign(t, ProofText(p.Edge, p.Node, ch.Nonce), Namespace, FlagUserPresent|FlagUserVerified)); err != nil {
			t.Fatal(err)
		}
		if i > 100 {
			t.Fatal("no cap on self-service")
		}
	}
	if st.find(admin.Nonce) < 0 {
		t.Fatal("a self-service challenge for the same person and target replaced the admin's")
	}
	if _, err := NewChallenge(st, c, p, rand.Reader, EntryAdmin, "op:bob", "plc-ssh", 10, k.line); err != nil {
		t.Fatalf("self-service used up the admin's cap: %v", err)
	}
}

// E-M5 (security review 2026-12): challenges nobody proved never count toward the hourly cap; at most MaxUnproven wait per
// entry, and they lapse after UnprovenLife.
func TestUnprovedChallengesNeitherCountNorLinger(t *testing.T) {
	st, c, p := &State{}, fakeClock(), params()
	k := newSKEd25519(t)
	for _, who := range []string{"op:ann", "op:bob"} {
		if _, err := NewChallenge(st, c, p, rand.Reader, EntrySelf, who, "plc-ssh", 10, k.line); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := NewChallenge(st, c, p, rand.Reader, EntrySelf, "op:cid", "plc-ssh", 10, k.line); err == nil ||
		!strings.Contains(err.Error(), "wait for their presence proof") {
		t.Fatalf("a third unproved challenge: %v", err)
	}
	if _, err := NewChallenge(st, c, p, rand.Reader, EntrySelf, "op:ann", "plc-ssh", 10, k.line); err != nil {
		t.Fatalf("replacing a waiting challenge was refused: %v", err)
	}
	if _, err := NewChallenge(st, c, p, rand.Reader, EntryAdmin, "op:cid", "plc-ssh", 10, k.line); err != nil {
		t.Fatalf("self-service's waiting challenges blocked the admin: %v", err)
	}
	if len(st.MadeSelf) != 0 || len(st.Made) != 0 {
		t.Fatalf("unproved challenges counted toward the cap: %d self, %d admin", len(st.MadeSelf), len(st.Made))
	}
	c.Advance(UnprovenLife + time.Second)
	Prune(st, c, p)
	if len(st.Pending) != 0 {
		t.Fatalf("unproved challenges outlived %s: %d", UnprovenLife, len(st.Pending))
	}
	ch, _ := proven(t, st, c, p, EntrySelf, "op:ann", 10)
	c.Advance(UnprovenLife + time.Second)
	Prune(st, c, p)
	if st.find(ch.Nonce) < 0 || len(st.MadeSelf) != 1 {
		t.Fatal("a proved challenge lapsed as an unproved one, or was not counted")
	}
}
