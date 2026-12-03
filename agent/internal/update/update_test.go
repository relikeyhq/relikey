// SPDX-License-Identifier: EUPL-1.2

package update

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"relikey/agent/internal/tuf"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// canonical is canonical JSON for the test's own data (ASCII strings, integers): sorted keys, no whitespace.
func canonical(t *testing.T, v any) []byte {
	t.Helper()
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		t.Fatal(err)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

type key struct {
	id   string
	obj  map[string]any
	priv ed25519.PrivateKey
}

func newKey(t *testing.T) key {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	obj := map[string]any{"keytype": "ed25519", "scheme": "ed25519", "keyval": map[string]any{"public": hex.EncodeToString(pub)}}
	h := sha256.Sum256(canonical(t, obj))
	return key{hex.EncodeToString(h[:]), obj, priv}
}

func sign(t *testing.T, signed map[string]any, by ...key) []byte {
	sigs := []any{}
	for _, k := range by {
		sigs = append(sigs, map[string]any{"keyid": k.id, "sig": hex.EncodeToString(ed25519.Sign(k.priv, canonical(t, signed)))})
	}
	b, _ := json.MarshalIndent(map[string]any{"signed": signed, "signatures": sigs}, "", " ")
	return b
}

func exp(d time.Duration) string { return now.Add(d).Format("2006-01-02T15:04:05Z") }

// release is one target the test repository publishes.
type release struct {
	name, profile, version, requires string
	serial                           int64
	rollback                         string
	manifest                         []byte // nil: a valid manifest for the release
	tamper                           bool   // the spooled manifest differs from what targets signed
}

type repo struct {
	t                    *testing.T
	root, ts, sn, tg     key
	rootV, tsV, snV, tgV int64
	releases             []release
	vendor               map[string]any // the targets role's relikey member, nil for none
}

func newRepo(t *testing.T) *repo {
	return &repo{t: t, root: newKey(t), ts: newKey(t), sn: newKey(t), tg: newKey(t), rootV: 1, tsV: 1, snV: 1, tgV: 1}
}

func (r *repo) rootFile(by ...key) []byte {
	keys := map[string]any{}
	for _, k := range []key{r.root, r.ts, r.sn, r.tg} {
		keys[k.id] = k.obj
	}
	role := func(k key) map[string]any { return map[string]any{"keyids": []any{k.id}, "threshold": int64(1)} }
	return sign(r.t, map[string]any{"_type": "root", "spec_version": "1.0.31", "version": r.rootV, "expires": exp(365 * 24 * time.Hour),
		"consistent_snapshot": true, "keys": keys, "roles": map[string]any{"root": role(r.root), "timestamp": role(r.ts),
			"snapshot": role(r.sn), "targets": role(r.tg)}}, by...)
}

func manifestOf(rl release) []byte {
	if rl.manifest != nil {
		return rl.manifest
	}
	return []byte(fmt.Sprintf(`{"schema":"relikey-release-v1","profile":%q,"version":%q,"serial":%d,"artefacts":[`+
		`{"name":"agent","kind":"image","ref":"ghcr.io/relikeyhq/relikey-agent","digest":"sha256:%064x"},`+
		`{"name":"warpgate","kind":"image","ref":"ghcr.io/warp-tech/warpgate","digest":"sha256:%064x"}]}`,
		rl.profile, rl.version, rl.serial, rl.serial, rl.serial+1000))
}

// spool writes one refresh as the fetcher does: new roots, the three roles, the manifests under targets/.
func (r *repo) spool(dir string, roots ...[]byte) {
	t := r.t
	os.RemoveAll(dir)
	if err := os.MkdirAll(filepath.Join(dir, "targets"), 0o755); err != nil {
		t.Fatal(err)
	}
	targets := map[string]any{}
	for _, rl := range r.releases {
		m := manifestOf(rl)
		h := sha256.Sum256(m)
		custom := map[string]any{"profile": rl.profile, "version": rl.version, "serial": rl.serial, "requires_core": rl.requires}
		if rl.rollback != "" {
			custom["rollback"] = rl.rollback
		}
		targets[rl.name] = map[string]any{"length": int64(len(m)), "hashes": map[string]any{"sha256": hex.EncodeToString(h[:])}, "custom": custom}
		if rl.tamper {
			m = bytes.Replace(m, []byte(`"agent"`), []byte(`"agenx"`), 1)
		}
		must(t, os.WriteFile(filepath.Join(dir, "targets", url.PathEscape(rl.name)), m, 0o644))
	}
	tsigned := map[string]any{"_type": "targets", "spec_version": "1.0.31", "version": r.tgV, "expires": exp(90 * 24 * time.Hour), "targets": targets}
	if r.vendor != nil {
		tsigned["relikey"] = r.vendor
	}
	tg := sign(t, tsigned, r.tg)
	th := sha256.Sum256(tg)
	sn := sign(t, map[string]any{"_type": "snapshot", "spec_version": "1.0.31", "version": r.snV, "expires": exp(7 * 24 * time.Hour),
		"meta": map[string]any{"targets.json": map[string]any{"version": r.tgV, "length": int64(len(tg)), "hashes": map[string]any{"sha256": hex.EncodeToString(th[:])}}}}, r.sn)
	sh := sha256.Sum256(sn)
	ts := sign(t, map[string]any{"_type": "timestamp", "spec_version": "1.0.31", "version": r.tsV, "expires": exp(24 * time.Hour),
		"meta": map[string]any{"snapshot.json": map[string]any{"version": r.snV, "length": int64(len(sn)), "hashes": map[string]any{"sha256": hex.EncodeToString(sh[:])}}}}, r.ts)
	must(t, os.WriteFile(filepath.Join(dir, "targets.json"), tg, 0o644))
	must(t, os.WriteFile(filepath.Join(dir, "snapshot.json"), sn, 0o644))
	must(t, os.WriteFile(filepath.Join(dir, "timestamp.json"), ts, 0o644))
	for i, b := range roots {
		must(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d.root.json", r.rootV-int64(len(roots))+int64(i)+1)), b, 0o644))
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func rel(serial int64, profile string) release {
	return release{name: fmt.Sprintf("relikey-%s-%d.json", profile, serial), profile: profile,
		version: fmt.Sprintf("0.%d.0", serial), requires: "0.4.0", serial: serial}
}

// setup is an edge on serial 4 (version 0.4.0) of the compose profile, its updater initialised with root 1.
func setup(t *testing.T) (*repo, Store, string) {
	r := newRepo(t)
	dir := t.TempDir()
	store := Store{Dir: filepath.Join(dir, "state")}
	in := Installed{Serial: 4, Version: "0.4.0", Manifest: manifestOf(rel(4, "compose"))}
	must(t, store.Init(r.rootFile(r.root), 1, in))
	return r, store, filepath.Join(dir, "spool")
}

var edge = Edge{Profile: ProfileCompose, CoreVersion: "0.5.0"}

func TestChoosesNewestOfItsProfile(t *testing.T) {
	r, store, sp := setup(t)
	r.releases = []release{rel(3, "compose"), rel(5, "compose"), rel(6, "compose"), rel(7, "hosted")}
	r.spool(sp)
	s, plan, err := Check(store, sp, edge, now)
	must(t, err)
	if plan.Release == nil || plan.Release.Serial != 6 || plan.Manifest.Artefacts[0].Name != "agent" {
		t.Fatalf("plan = %+v, want serial 6", plan.Release)
	}
	if len(plan.Refused) != 0 {
		t.Fatalf("refused %v: an older serial or another profile is not a refusal", plan.Refused)
	}
	if s.TUF.Targets != 1 || s.TargetsHash == "" || s.LastGoodRefresh != now {
		t.Fatalf("the refresh was not recorded: %+v", s)
	}
	saved, _, _ := store.Load()
	if saved.TargetsHash != s.TargetsHash {
		t.Fatal("the state was not saved")
	}
}

func TestRefusals(t *testing.T) {
	r, store, sp := setup(t)
	newCore := rel(8, "compose")
	newCore.requires = "0.6.0"
	tampered := rel(7, "compose")
	tampered.tamper = true
	mismatch := rel(6, "compose")
	mismatch.manifest = manifestOf(rel(9, "compose")) // signed, but the manifest names another release
	r.releases = []release{rel(5, "compose"), mismatch, tampered, newCore, rel(9, "compose")}
	r.vendor = map[string]any{"revocations": []any{map[string]any{"serial": int64(9), "replacement": int64(10), "reason": "a broken migration"}}}
	r.spool(sp)
	_, plan, err := Check(store, sp, edge, now)
	must(t, err)
	// U-C2: the newest eligible release (7) has a bad target, so nothing is planned: no fallback to 6 or 5, which a
	// fetcher withholding the newest manifest would otherwise choose
	if plan.Release != nil || !plan.Withheld {
		t.Fatalf("plan = %+v, withheld %v: want nothing planned", plan.Release, plan.Withheld)
	}
	why := map[int64]string{}
	for _, f := range plan.Refused {
		why[f.Serial] = f.Reason
	}
	for serial, want := range map[int64]string{9: "revoked", 8: "requires core 0.6.0", 7: "update_manifest_withheld"} {
		if !strings.Contains(why[serial], want) {
			t.Errorf("serial %d refused with %q, want %q", serial, why[serial], want)
		}
	}
	// a manifest that names another release is refused the same way
	r.releases = []release{rel(5, "compose"), mismatch}
	r.tsV, r.snV, r.tgV = 2, 2, 2
	r.spool(sp)
	_, plan, err = Check(store, sp, edge, now)
	must(t, err)
	if plan.Release != nil || len(plan.Refused) == 0 || !strings.Contains(plan.Refused[len(plan.Refused)-1].Reason, "says compose") {
		t.Fatalf("mismatched manifest: plan %+v refused %+v", plan.Release, plan.Refused)
	}
	// with a good newest release it is chosen
	r.releases = []release{rel(5, "compose")}
	r.tsV, r.snV, r.tgV = 3, 3, 3
	r.spool(sp)
	_, plan, err = Check(store, sp, edge, now)
	must(t, err)
	if plan.Release == nil || plan.Release.Serial != 5 {
		t.Fatalf("plan = %+v, want serial 5", plan.Release)
	}
}

func TestUnknownCoreRefusesEverything(t *testing.T) {
	r, store, sp := setup(t)
	r.releases = []release{rel(5, "compose")}
	r.spool(sp)
	_, plan, err := Check(store, sp, Edge{Profile: ProfileCompose}, now)
	must(t, err)
	if plan.Release != nil || len(plan.Refused) != 1 {
		t.Fatalf("with no core version a release was chosen: %+v", plan)
	}
}

func TestFloorNeverDownByTargetsAndResetsOnRotation(t *testing.T) {
	r, store, sp := setup(t)
	r.releases = []release{rel(5, "compose"), rel(9, "compose")}
	r.vendor = map[string]any{"floor": int64(9)}
	r.spool(sp)
	s, _, err := Check(store, sp, edge, now)
	must(t, err)
	if s.Floor != 9 {
		t.Fatalf("floor %d, want 9", s.Floor)
	}
	r.tsV, r.snV, r.tgV = 2, 2, 2
	r.vendor = map[string]any{"floor": int64(2)}
	r.spool(sp)
	if s, _, err = Check(store, sp, edge, now); err != nil || s.Floor != 9 {
		t.Fatalf("floor %d (%v): the targets key lowered it", s.Floor, err)
	}
	// root 2 rotates the targets key: the floor resets to the installed serial, then takes the new targets' floor
	old := r.root
	r.tg, r.rootV, r.tgV, r.tsV, r.snV = newKey(t), 2, 3, 3, 3
	r.vendor = nil
	r.spool(sp, r.rootFile(old, r.root))
	if s, _, err = Check(store, sp, edge, now); err != nil {
		t.Fatal(err)
	}
	if s.Floor != 4 || s.RootVersion != 2 {
		t.Fatalf("floor %d root %d after the targets key rotated, want 4 and 2", s.Floor, s.RootVersion)
	}
	if _, root, _ := store.Load(); !bytes.Contains(root, []byte(`"version": 2`)) {
		t.Fatal("the rotated root was not kept")
	}
	// RT-8: the root lives in state.json, so the rotation and the floor reset are one atomic write; no second file
	// can be saved without the other
	entries, err := os.ReadDir(store.Dir)
	must(t, err)
	for _, e := range entries {
		if e.Name() != "state.json" {
			t.Fatalf("the state directory holds %s besides state.json", e.Name())
		}
	}
}

func TestMalformedVendorMemberRefusesTheRefresh(t *testing.T) {
	for _, v := range []map[string]any{
		{"floor": "9"}, {"later": int64(1)},
		{"revocations": []any{map[string]any{"serial": int64(9), "replacement": int64(8), "reason": "x"}}},
	} {
		r, store, sp := setup(t)
		r.releases = []release{rel(5, "compose")}
		r.vendor = v
		r.spool(sp)
		if _, _, err := Check(store, sp, edge, now); err == nil || !strings.Contains(err.Error(), "relikey") {
			t.Errorf("%v: err = %v", v, err)
		}
	}
}

func TestExpiredKeepsRunning(t *testing.T) {
	r, store, sp := setup(t)
	r.releases = []release{rel(5, "compose")}
	r.spool(sp)
	s, plan, err := Check(store, sp, edge, now.Add(48*time.Hour))
	if !errors.Is(err, tuf.ErrExpired) || plan != nil {
		t.Fatalf("err = %v plan = %v", err, plan)
	}
	st := StatusOf(s, nil, err, now.Add(48*time.Hour))
	if !st.Stale || st.InstalledSerial != 4 {
		t.Fatalf("status %+v", st)
	}
}

// fake is a profile that records its calls and fails where told.
type fake struct {
	calls []string
	fail  map[string]int    // method -> how many more calls fail
	errs  map[string]error  // method -> the error a failing call wraps (default: a plain failure)
	after func(call string) // runs after each call
}

func (f *fake) do(name string) error {
	f.calls = append(f.calls, name)
	if f.after != nil {
		defer f.after(name)
	}
	if f.fail[name] > 0 {
		f.fail[name]--
		if e := f.errs[name]; e != nil {
			return fmt.Errorf("%s failed: %w", name, e)
		}
		return fmt.Errorf("%s failed", name)
	}
	return nil
}
func (f *fake) Pull(m Manifest) error    { return f.do(fmt.Sprintf("pull %d", m.Serial)) }
func (f *fake) Snapshot(id string) error { return f.do("snapshot " + id) }
func (f *fake) Switch(m Manifest) error  { return f.do(fmt.Sprintf("switch %d", m.Serial)) }
func (f *fake) Gate(m Manifest) error    { return f.do(fmt.Sprintf("gate %d", m.Serial)) }
func (f *fake) Restore(id string, p Manifest) error {
	return f.do(fmt.Sprintf("restore %s %d", id, p.Serial))
}

func fixedNow() time.Time { return now }

func begin(t *testing.T, mod func(*release), floor int64) (Store, *State) {
	r, store, sp := setup(t)
	rl := rel(5, "compose")
	if mod != nil {
		mod(&rl)
	}
	r.releases = []release{rl}
	if floor > 0 {
		r.vendor = map[string]any{"floor": floor}
	}
	r.spool(sp)
	s, plan, err := Check(store, sp, edge, now)
	must(t, err)
	must(t, Begin(store, s, plan, now))
	return store, s
}

func TestInstallCommits(t *testing.T) {
	store, s := begin(t, nil, 0)
	f := &fake{}
	must(t, Run(store, s, f, fixedNow))
	want := "pull 5|snapshot serial-5-from-4|switch 5|gate 5"
	if got := strings.Join(f.calls, "|"); got != want {
		t.Fatalf("calls %s, want %s", got, want)
	}
	saved, _, _ := store.Load()
	if saved.Pending != nil || saved.Installed.Serial != 5 || saved.LastPassed.Serial != 5 || saved.Last.Step != StepCommitted {
		t.Fatalf("state after commit: %+v", saved)
	}
	if err := Begin(store, saved, &Plan{Release: &Release{Serial: 5}}, now); err == nil {
		t.Fatal("the installed serial was begun again")
	}
}

func TestPullFailureChangesNothing(t *testing.T) {
	store, s := begin(t, nil, 0)
	f := &fake{fail: map[string]int{"pull 5": 1}}
	if err := Run(store, s, f, fixedNow); err == nil || !strings.Contains(err.Error(), "nothing changed") {
		t.Fatalf("err = %v", err)
	}
	saved, _, _ := store.Load()
	if saved.Installed.Serial != 4 || saved.Pending != nil || saved.Last.Step != StepAborted || len(f.calls) != 1 {
		t.Fatalf("state %+v calls %v", saved, f.calls)
	}
}

func TestFailedGateRollsBack(t *testing.T) {
	store, s := begin(t, nil, 0)
	f := &fake{fail: map[string]int{"gate 5": 1}}
	err := Run(store, s, f, fixedNow)
	if err == nil || !strings.Contains(err.Error(), "rolled back to serial 4") {
		t.Fatalf("err = %v", err)
	}
	if got := f.calls[len(f.calls)-1]; got != "restore serial-5-from-4 4" {
		t.Fatalf("last call %s", got)
	}
	saved, _, _ := store.Load()
	if saved.Installed.Serial != 4 || saved.Last.Event != "update_rolled_back" || len(saved.Rejected) != 1 || saved.Rejected[0].Serial != 5 {
		t.Fatalf("state %+v", saved)
	}
}

func TestFailedGateAtTheFloorHolds(t *testing.T) {
	store, s := begin(t, nil, 5) // the vendor's floor is 5: serial 4 is below it
	f := &fake{fail: map[string]int{"gate 5": 1}}
	err := Run(store, s, f, fixedNow)
	if err == nil || !strings.Contains(err.Error(), "below the floor") {
		t.Fatalf("err = %v", err)
	}
	saved, _, _ := store.Load()
	if saved.Installed.Serial != 5 || saved.LastPassed.Serial != 4 || saved.Last.Event != "update_gate_failed_at_floor" {
		t.Fatalf("state %+v", saved)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "restore") {
			t.Fatal("restored below the floor")
		}
	}
}

func TestRollbackNoneHoldsAndTakesNoSnapshot(t *testing.T) {
	store, s := begin(t, func(r *release) { r.rollback = RollbackNone }, 0)
	f := &fake{fail: map[string]int{"switch 5": 1}}
	err := Run(store, s, f, fixedNow)
	if err == nil || !strings.Contains(err.Error(), "rollback: none") {
		t.Fatalf("err = %v", err)
	}
	if got := strings.Join(f.calls, "|"); got != "pull 5|switch 5" {
		t.Fatalf("calls %s", got)
	}
	saved, _, _ := store.Load()
	if saved.Last.Event != "update_gate_failed_no_rollback" {
		t.Fatalf("state %+v", saved.Last)
	}
}

func TestResumeAfterACrash(t *testing.T) {
	store, s := begin(t, nil, 0)
	// a crash after the snapshot step was recorded: the next run starts at the switch
	s.Pending.Step, s.Pending.Snapshot = StepSnapshotted, "serial-5-from-4"
	must(t, store.Save(s))
	loaded, _, err := store.Load()
	must(t, err)
	f := &fake{}
	must(t, Run(store, loaded, f, fixedNow))
	if got := strings.Join(f.calls, "|"); got != "switch 5|gate 5" {
		t.Fatalf("calls %s", got)
	}
	// a crash while restoring: the next run restores again
	store, s = begin(t, nil, 0)
	f = &fake{fail: map[string]int{"gate 5": 1, "restore serial-5-from-4 4": 1}}
	if err := Run(store, s, f, fixedNow); err == nil || !strings.Contains(err.Error(), "resume") {
		t.Fatalf("err = %v", err)
	}
	loaded, _, _ = store.Load()
	if loaded.Pending == nil || loaded.Pending.Step != StepRestoring {
		t.Fatalf("a failed restore left %+v", loaded.Pending)
	}
	if err := Run(store, loaded, f, fixedNow); err == nil || !strings.Contains(err.Error(), "rolled back to serial 4") {
		t.Fatalf("resume: %v", err)
	}
}

func TestRootVersion(t *testing.T) {
	r := newRepo(t)
	if v, err := tuf.RootVersion(r.rootFile(r.root)); err != nil || v != 1 {
		t.Fatalf("RootVersion = %d, %v", v, err)
	}
	if _, err := tuf.RootVersion(r.rootFile(newKey(t))); err == nil {
		t.Fatal("a root not signed by its own keys was read")
	}
}

func TestInitRefusesTwice(t *testing.T) {
	_, store, _ := setup(t)
	if err := store.Init([]byte("{}"), 1, Installed{}); err == nil {
		t.Fatal("a second init overwrote the state")
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"0.5.0", "0.4.9", 1}, {"0.10.0", "0.9.0", 1}, {"1.0.0-rc.1", "1.0.0", -1}, {"1.0.0", "1.0.0", 0}} {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compare(%s, %s) = %d", c.a, c.b, got)
		}
	}
}

// U-C4: a pending install is checked again before anything changes on the edge.
func TestAPendingInstallIsCheckedAgainBeforeItChangesAnything(t *testing.T) {
	for name, mod := range map[string]func(*State){
		"update_aborted_revoked":     func(s *State) { s.Revoked = append(s.Revoked, Revocation{Serial: 5, Replacement: 6}) },
		"update_aborted_below_floor": func(s *State) { s.Floor = 6 },
		"update_aborted_stale":       func(s *State) { s.TimestampExpires = now.Add(-time.Minute) },
	} {
		store, s := begin(t, nil, 0)
		mod(s)
		f := &fake{}
		if err := Run(store, s, f, fixedNow); err == nil || !strings.Contains(err.Error(), "nothing changed") {
			t.Fatalf("%s: err = %v", name, err)
		}
		saved, _, _ := store.Load()
		if len(f.calls) != 0 || saved.Last.Event != name || saved.Installed.Serial != 4 {
			t.Fatalf("%s: calls %v, event %s", name, f.calls, saved.Last.Event)
		}
	}
}

// U-C7: a failed gate never rolls back to a revoked release.
func TestAFailedGateDoesNotRollBackToARevokedRelease(t *testing.T) {
	store, s := begin(t, nil, 0)
	f := &fake{fail: map[string]int{"gate 5": 1}}
	f.after = func(call string) { // the vendor revokes 4 while 5 is switched in
		if call == "switch 5" {
			s.Revoked = append(s.Revoked, Revocation{Serial: 4, Replacement: 5})
		}
	}
	err := Run(store, s, f, fixedNow)
	if err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("err = %v", err)
	}
	saved, _, _ := store.Load()
	if saved.Installed.Serial != 5 || saved.Last.Event != "update_gate_failed_previous_revoked" {
		t.Fatalf("state %+v", saved.Last)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "restore") {
			t.Fatal("restored a revoked release")
		}
	}
}

// U-C2: a release above what runs but under the floor is never chosen.
func TestAReleaseBelowTheFloorIsNotChosen(t *testing.T) {
	r, store, sp := setup(t)
	r.releases = []release{rel(5, "compose"), rel(6, "compose")}
	r.vendor = map[string]any{"floor": int64(6)}
	r.spool(sp)
	_, plan, err := Check(store, sp, edge, now)
	must(t, err)
	if plan.Release == nil || plan.Release.Serial != 6 || len(plan.Refused) != 1 ||
		!strings.Contains(plan.Refused[0].Reason, "below the floor") || plan.Refused[0].Serial != 5 {
		t.Fatalf("plan %+v refused %+v", plan.Release, plan.Refused)
	}
}
