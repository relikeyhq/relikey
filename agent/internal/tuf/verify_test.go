// SPDX-License-Identifier: EUPL-1.2

package tuf

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

// signer is a test key: its TUF key object and a way to sign.
type signer struct {
	id   string
	obj  map[string]any
	sign func([]byte) string
}

func edSigner(t *testing.T) signer {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	obj := map[string]any{"keytype": "ed25519", "scheme": "ed25519", "keyval": map[string]any{"public": hex.EncodeToString(pub)}}
	return signer{id: keyID(t, obj), obj: obj, sign: func(b []byte) string { return hex.EncodeToString(ed25519.Sign(priv, b)) }}
}

func ecSigner(t *testing.T) signer {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	p := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	obj := map[string]any{"keytype": "ecdsa", "scheme": "ecdsa-sha2-nistp256", "keyval": map[string]any{"public": p}}
	return signer{id: keyID(t, obj), obj: obj, sign: func(b []byte) string {
		d := sha256.Sum256(b)
		s, _ := ecdsa.SignASN1(rand.Reader, priv, d[:])
		return hex.EncodeToString(s)
	}}
}

func keyID(t *testing.T, obj map[string]any) string {
	c, err := canonical(obj)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(c)
	return hex.EncodeToString(h[:])
}

// file signs a signed object with the given keys into a metadata file.
func file(t *testing.T, signed map[string]any, by ...signer) []byte {
	t.Helper()
	payload, err := canonical(signed)
	if err != nil {
		t.Fatal(err)
	}
	sigs := []any{}
	for _, s := range by {
		sigs = append(sigs, map[string]any{"keyid": s.id, "sig": s.sign(payload)})
	}
	// The file is ordinary JSON, as python-tuf writes it: canonical JSON leaves control characters (a PEM key's line
	// breaks) raw, so it is only the form that is signed, never the bytes on the wire.
	b, err := json.MarshalIndent(map[string]any{"signed": signed, "signatures": sigs}, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func expires(d time.Duration) string { return now.Add(d).Format("2006-01-02T15:04:05Z") }

// repo is a test repository: the keys of each role and the versions it signs next.
type repo struct {
	t                    *testing.T
	root, ts, snap, tgts []signer
	rootThreshold        int64
	rootVersion          int64
	tsV, snV, tgV        int64
	tsExp, snExp, tgExp  time.Duration
	artefact             []byte
}

func newRepo(t *testing.T) *repo {
	return &repo{t: t, root: []signer{edSigner(t)}, ts: []signer{edSigner(t)}, snap: []signer{edSigner(t)},
		tgts: []signer{ecSigner(t)}, rootThreshold: 1, rootVersion: 1, tsV: 1, snV: 1, tgV: 1,
		tsExp: 24 * time.Hour, snExp: 24 * time.Hour, tgExp: 90 * 24 * time.Hour, artefact: []byte("relikey 0.5.0 compose")}
}

func roleOf(ss []signer, th int64) map[string]any {
	ids := []any{}
	for _, s := range ss {
		ids = append(ids, s.id)
	}
	return map[string]any{"keyids": ids, "threshold": th}
}

func (r *repo) rootSigned() map[string]any {
	keys := map[string]any{}
	for _, ss := range [][]signer{r.root, r.ts, r.snap, r.tgts} {
		for _, s := range ss {
			keys[s.id] = s.obj
		}
	}
	return map[string]any{"_type": "root", "spec_version": "1.0.31", "version": r.rootVersion, "expires": expires(365 * 24 * time.Hour),
		"consistent_snapshot": true, "keys": keys, "roles": map[string]any{
			"root": roleOf(r.root, r.rootThreshold), "timestamp": roleOf(r.ts, 1), "snapshot": roleOf(r.snap, 1),
			"targets": roleOf(r.tgts, 1)}}
}

func (r *repo) rootFile(by ...signer) []byte {
	if len(by) == 0 {
		by = r.root
	}
	return file(r.t, r.rootSigned(), by...)
}

func (r *repo) targetsFile() []byte {
	h := sha256.Sum256(r.artefact)
	return file(r.t, map[string]any{"_type": "targets", "spec_version": "1.0.31", "version": r.tgV, "expires": expires(r.tgExp),
		"targets": map[string]any{"relikey-0.5.0-compose.json": map[string]any{"length": int64(len(r.artefact)),
			"hashes": map[string]any{"sha256": hex.EncodeToString(h[:])}, "custom": map[string]any{"profile": "compose", "serial": int64(5)}}}},
		r.tgts...)
}

func (r *repo) snapshotFile(targets []byte) []byte {
	h := sha256.Sum256(targets)
	return file(r.t, map[string]any{"_type": "snapshot", "spec_version": "1.0.31", "version": r.snV, "expires": expires(r.snExp),
		"meta": map[string]any{"targets.json": map[string]any{"version": r.tgV, "length": int64(len(targets)),
			"hashes": map[string]any{"sha256": hex.EncodeToString(h[:])}}}}, r.snap...)
}

func (r *repo) timestampFile(snapshot []byte) []byte {
	h := sha256.Sum256(snapshot)
	return file(r.t, map[string]any{"_type": "timestamp", "spec_version": "1.0.31", "version": r.tsV, "expires": expires(r.tsExp),
		"meta": map[string]any{"snapshot.json": map[string]any{"version": r.snV, "length": int64(len(snapshot)),
			"hashes": map[string]any{"sha256": hex.EncodeToString(h[:])}}}}, r.ts...)
}

// set is one refresh of the repository as it stands.
func (r *repo) set(roots ...[]byte) Set {
	tg := r.targetsFile()
	sn := r.snapshotFile(tg)
	return Set{Roots: roots, Timestamp: r.timestampFile(sn), Snapshot: sn, Targets: tg}
}

func mustFail(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("error %v, want one saying %q", err, want)
	}
}

func TestARefreshVerifiesAndNamesItsTargets(t *testing.T) {
	r := newRepo(t)
	root := r.rootFile()
	v, err := Verify(root, State{}, r.set(), now)
	if err != nil {
		t.Fatal(err)
	}
	tg, ok := v.Targets["relikey-0.5.0-compose.json"]
	if !ok || tg.Custom["profile"] != "compose" || tg.Custom["serial"] != int64(5) {
		t.Fatalf("targets %+v", v.Targets)
	}
	if err := tg.Check(r.artefact); err != nil {
		t.Fatal(err)
	}
	mustFail(t, tg.Check([]byte("relikey 0.5.0 composf")), "sha256")
	mustFail(t, tg.Check(append(r.artefact, '!')), "bytes")
	if st := v.State; st.Timestamp != 1 || st.Snapshot != 1 || st.Targets != 1 || len(st.SnapshotMeta) != 1 || st.SnapshotMeta["targets.json"] != 1 {
		t.Fatalf("state %+v", v.State)
	}
	if v.RootVersion != 1 || string(v.Root) != string(root) || len(v.RootRotatedKeys) != 0 {
		t.Fatal("the root changed without a new root")
	}
}

func TestEachRoleNeedsItsOwnKeys(t *testing.T) {
	r := newRepo(t)
	root := r.rootFile()
	s := r.set()
	s.Targets = file(t, mustParse(t, s.Targets)["signed"].(map[string]any), r.ts...) // signed by the timestamp key
	s.Snapshot = r.snapshotFile(s.Targets)
	s.Timestamp = r.timestampFile(s.Snapshot)
	mustFail(t, verifyErr(root, State{}, s), "valid signature(s) of the targets role")
	s = r.set()
	s.Timestamp = file(t, mustParse(t, s.Timestamp)["signed"].(map[string]any)) // unsigned
	mustFail(t, verifyErr(root, State{}, s), "timestamp: 0 valid signature(s)")
}

func TestAFileOfAnotherTypeIsRefused(t *testing.T) {
	r := newRepo(t)
	r.snap = r.ts // the same key signs both, so only _type tells them apart
	root := r.rootFile()
	s := r.set()
	s.Snapshot = s.Timestamp
	mustFail(t, verifyErr(root, State{}, s), "snapshot") // its length and hashes, then its _type
	snap := mustParse(t, r.set().Snapshot)["signed"].(map[string]any)
	snap["_type"] = "timestamp"
	if _, err := open(file(t, snap, r.snap...), RoleSnapshot); err == nil || !strings.Contains(err.Error(), "_type") {
		t.Fatalf("a snapshot typed as timestamp was opened: %v", err)
	}
}

func TestANewRootNeedsTheOldThresholdAndItsOwn(t *testing.T) {
	r := newRepo(t)
	root := r.rootFile()
	old := r.root
	r.root, r.rootVersion = []signer{edSigner(t), edSigner(t)}, 2
	r.rootThreshold = 2
	both := append(append([]signer{}, old...), r.root...)
	v, err := Verify(root, State{}, r.set(r.rootFile(both...)), now)
	if err != nil {
		t.Fatal(err)
	}
	if v.RootVersion != 2 || len(v.RootRotatedKeys) != 1 || v.RootRotatedKeys[0] != RoleRoot {
		t.Fatalf("root %d, rotated %v", v.RootVersion, v.RootRotatedKeys)
	}
	mustFail(t, verifyErr(root, State{}, r.set(r.rootFile(r.root...))), "by the root before it")
	mustFail(t, verifyErr(root, State{}, r.set(r.rootFile(append(append([]signer{}, old...), r.root[0])...))), "by its own keys")
	// a signature twice by one key counts once
	mustFail(t, verifyErr(root, State{}, r.set(r.rootFile(append(append([]signer{}, old...), r.root[0], r.root[0])...))), "by its own keys")
	r.rootVersion = 3
	mustFail(t, verifyErr(root, State{}, r.set(r.rootFile(both...))), "one version at a time")
}

func TestANewTimestampKeyResetsTheTrustedVersionsButNotTargets(t *testing.T) {
	r := newRepo(t)
	root := r.rootFile()
	prior := State{Timestamp: 40, Snapshot: 40, Targets: 3, SnapshotMeta: map[string]int64{"targets.json": 3}}
	r.ts, r.rootVersion = []signer{edSigner(t)}, 2
	r.tgV = 3
	v, err := Verify(root, prior, r.set(r.rootFile()), now)
	if err != nil {
		t.Fatalf("a rotated timestamp key could not recover: %v", err)
	}
	if v.State.Timestamp != 1 || v.RootRotatedKeys[0] != RoleTimestamp {
		t.Fatalf("state %+v, rotated %v", v.State, v.RootRotatedKeys)
	}
	r.tgV = 2
	mustFail(t, verifyErr(root, prior, r.set(r.rootFile())), "older than the 3 already trusted")
}

func TestNothingOlderThanWhatWasTrustedIsTaken(t *testing.T) {
	r := newRepo(t)
	root := r.rootFile()
	r.tsV, r.snV, r.tgV = 5, 5, 5
	v, err := Verify(root, State{}, r.set(), now)
	if err != nil {
		t.Fatal(err)
	}
	prior := v.State
	r.tsV = 4
	mustFail(t, verifyErr(root, prior, r.set()), "timestamp: version 4 is older")
	r.tsV, r.snV = 6, 4
	mustFail(t, verifyErr(root, prior, r.set()), "names snapshot 4")
	r.snV, r.tgV = 6, 4
	mustFail(t, verifyErr(root, prior, r.set()), "targets.json at version 4")
	r.tgV = 5
	if _, err := Verify(root, prior, r.set(), now); err != nil {
		t.Fatalf("the same versions again are refused: %v", err)
	}
	prior.SnapshotMeta["delegated.json"] = 1
	mustFail(t, verifyErr(root, prior, r.set()), "listed before, is gone")
}

func TestTheRolesMustAgreeOnVersionsAndBytes(t *testing.T) {
	r := newRepo(t)
	root := r.rootFile()
	s := r.set()
	r.snV = 2
	s.Snapshot = r.snapshotFile(s.Targets) // a snapshot the timestamp does not name
	mustFail(t, verifyErr(root, State{}, s), "snapshot: ")
	r.snV = 1
	s = r.set()
	s.Targets = r.targetsFile() // re-signed (ECDSA signatures differ): other bytes than the snapshot names
	if err := verifyErr(root, State{}, s); err == nil || !(strings.Contains(err.Error(), "targets: its sha256") || strings.Contains(err.Error(), "bytes, the metadata says")) {
		t.Fatalf("targets of other bytes than the snapshot names: %v", err)
	}
	s = r.set()
	s.Targets = []byte(strings.Replace(string(s.Targets), `"version": 1`, `"version":  1`, 1)) // same length? no: one byte more
	mustFail(t, verifyErr(root, State{}, s), "bytes, the metadata says")
	s = r.set()
	s.Targets = []byte(strings.Replace(string(s.Targets), `"version": 1`, `"version":01`, 1)) // same length, other bytes
	mustFail(t, verifyErr(root, State{}, s), "targets: its sha256")
	r2 := newRepo(t)
	root2 := r2.rootFile()
	tg := r2.targetsFile()
	r2.tgV = 2
	s = Set{Targets: tg}
	s.Snapshot = r2.snapshotFile(tg) // names targets 2 for a targets 1 file of the same bytes
	s.Timestamp = r2.timestampFile(s.Snapshot)
	mustFail(t, verifyErr(root2, State{}, s), "targets: version 1, the snapshot names 2")
}

func TestExpiredMetadataIsRefusedAsExpired(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(r *repo)
	}{
		{"timestamp", func(r *repo) { r.tsExp = -time.Second }},
		{"snapshot", func(r *repo) { r.snExp = -time.Second }},
		{"targets", func(r *repo) { r.tgExp = -time.Second }},
	} {
		r := newRepo(t)
		root := r.rootFile()
		c.set(r)
		err := verifyErr(root, State{}, r.set())
		if !errors.Is(err, ErrExpired) || !strings.Contains(err.Error(), c.name) {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	r := newRepo(t)
	root := r.rootFile()
	if err := verifyErr(root, State{}, r.set()); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(root, State{}, r.set(), now.Add(366*24*time.Hour)); !errors.Is(err, ErrExpired) || !strings.Contains(err.Error(), "root 1 expired") {
		t.Fatalf("an expired root: %v", err)
	}
}

func TestOnlyOneReadingOfTheBytes(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`{"a":1,"a":2}`, "appears twice"},
		{`{"a":{"b":1,"b":1}}`, "appears twice"},
		{`{"a":1.5}`, "not an integer"},
		{`{"a":1e3}`, "not an integer"},
		{`{"a":1} {}`, "follows"},
	} {
		if _, err := parse([]byte(c.in)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v", c.in, err)
		}
	}
}

func TestCanonicalJSONIsSecureSystemsLibs(t *testing.T) {
	v, err := parse([]byte(`{"b": [true, null, -3], "a": "q\"uote \\ back\nline é", "A": {}}`))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := canonical(v)
	want := "{\"A\":{},\"a\":\"q\\\"uote \\\\ back\nline é\",\"b\":[true,null,-3]}"
	if string(got) != want {
		t.Fatalf("canonical %s, want %s", got, want)
	}
}

func TestATargetNamesItsLengthAndHashes(t *testing.T) {
	r := newRepo(t)
	root := r.rootFile()
	tg := file(t, map[string]any{"_type": "targets", "spec_version": "1.0.31", "version": int64(1), "expires": expires(time.Hour),
		"targets": map[string]any{"x": map[string]any{"length": int64(3)}}}, r.tgts...)
	sn := r.snapshotFile(tg)
	mustFail(t, verifyErr(root, State{}, Set{Timestamp: r.timestampFile(sn), Snapshot: sn, Targets: tg}), "names its length and its hashes")
	fm := fileMeta{length: -1, hashes: map[string]string{"md5": "00"}}
	mustFail(t, fm.check([]byte("x"), "x"), "not one this verifier takes")
}

func TestUnusableKeysNeverCount(t *testing.T) {
	r := newRepo(t)
	r.ts[0].obj = map[string]any{"keytype": "rsa", "scheme": "rsassa-pss-sha256", "keyval": map[string]any{"public": "x"}}
	root := r.rootFile()
	mustFail(t, verifyErr(root, State{}, r.set()), "timestamp: 0 valid signature(s)")
}

func verifyErr(root []byte, prior State, s Set) error {
	_, err := Verify(root, prior, s, now)
	return err
}

func mustParse(t *testing.T, b []byte) map[string]any {
	t.Helper()
	v, err := parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return v.(map[string]any)
}

// adversarial review 2026-11-30: a threshold counts keys, not keyids, and a rotation is judged by the key, not by its keyid.
func TestOneKeyUnderTwoKeyidsIsOneSigner(t *testing.T) {
	r := newRepo(t)
	root := r.rootFile()
	old := r.root
	k := edSigner(t)
	alias := signer{id: strings.Repeat("ab", 32), obj: k.obj, sign: k.sign}
	r.root, r.rootVersion, r.rootThreshold = []signer{k, alias}, 2, 2
	by := append(append([]signer{}, old...), k, alias)
	mustFail(t, verifyErr(root, State{}, r.set(r.rootFile(by...))), "by its own keys")
}

func TestAnotherKeyUnderTheSameKeyidIsARotation(t *testing.T) {
	r := newRepo(t)
	root := r.rootFile()
	prior := State{Timestamp: 40, Snapshot: 40, Targets: 1, SnapshotMeta: map[string]int64{"targets.json": 1}}
	n := edSigner(t)
	r.ts, r.rootVersion = []signer{{id: r.ts[0].id, obj: n.obj, sign: n.sign}}, 2
	v, err := Verify(root, prior, r.set(r.rootFile()), now)
	if err != nil {
		t.Fatalf("a timestamp key replaced under its old keyid could not recover: %v", err)
	}
	if v.State.Timestamp != 1 || len(v.RootRotatedKeys) != 1 || v.RootRotatedKeys[0] != RoleTimestamp {
		t.Fatalf("state %+v, rotated %v", v.State, v.RootRotatedKeys)
	}
}

// security review 2026-12: a targets version fast-forwarded with the old targets key is recoverable once root
// rotates that key.
func TestANewTargetsKeyResetsTheTrustedTargetsVersion(t *testing.T) {
	r := newRepo(t)
	root := r.rootFile()
	prior := State{Timestamp: 4, Snapshot: 4, Targets: 1 << 40, SnapshotMeta: map[string]int64{"targets.json": 1 << 40}}
	r.tgts, r.rootVersion = []signer{ecSigner(t)}, 2
	r.tsV, r.snV, r.tgV = 5, 5, 2
	v, err := Verify(root, prior, r.set(r.rootFile()), now)
	if err != nil {
		t.Fatalf("a rotated targets key could not recover from a fast-forward: %v", err)
	}
	if v.State.Targets != 2 {
		t.Fatalf("targets version %d", v.State.Targets)
	}
}
