// SPDX-License-Identifier: EUPL-1.2

package fetch

import (
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	"relikey/agent/internal/flock"
	"relikey/agent/internal/tuf"
)

// vendor is a test vendor repository built with go-tuf's own metadata API, so the fetcher and ReliKey's verifier
// are checked against metadata neither of them wrote.
type vendor struct {
	t     *testing.T
	keys  map[string]ed25519.PrivateKey
	root  *metadata.Metadata[metadata.RootType]
	files map[string][]byte // served path under /updates/v1/
	mu    sync.Mutex
}

func newVendor(t *testing.T) *vendor {
	v := &vendor{t: t, keys: map[string]ed25519.PrivateKey{}, files: map[string][]byte{}}
	v.root = metadata.Root(expiresIn(365 * 24 * time.Hour))
	for _, role := range []string{metadata.ROOT, metadata.TIMESTAMP, metadata.SNAPSHOT, metadata.TARGETS} {
		_, priv, _ := ed25519.GenerateKey(nil)
		v.keys[role] = priv
		k, err := metadata.KeyFromPublicKey(priv.Public())
		if err != nil {
			t.Fatal(err)
		}
		if err := v.root.Signed.AddKey(k, role); err != nil {
			t.Fatal(err)
		}
	}
	v.publishRoot(v.keys[metadata.ROOT])
	return v
}

func sign[T metadata.Roles](t *testing.T, m *metadata.Metadata[T], keys ...ed25519.PrivateKey) []byte {
	t.Helper()
	m.ClearSignatures()
	for _, k := range keys {
		s, err := signature.LoadSigner(k, crypto.Hash(0))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Sign(s); err != nil {
			t.Fatal(err)
		}
	}
	b, err := m.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (v *vendor) publishRoot(keys ...ed25519.PrivateKey) []byte {
	b := sign(v.t, v.root, keys...)
	v.mu.Lock()
	v.files[itoa(v.root.Signed.Version)+".root.json"] = b
	v.mu.Unlock()
	return b
}

// rotateRoot makes a new root key: the new root is signed by the old key and the new one.
func (v *vendor) rotateRoot() []byte {
	old := v.keys[metadata.ROOT]
	oldKey, _ := metadata.KeyFromPublicKey(old.Public())
	_, priv, _ := ed25519.GenerateKey(nil)
	k, _ := metadata.KeyFromPublicKey(priv.Public())
	oldID, err := oldKey.ID()
	if err != nil {
		v.t.Fatal(err)
	}
	if err := v.root.Signed.RevokeKey(oldID, metadata.ROOT); err != nil {
		v.t.Fatal(err)
	}
	if err := v.root.Signed.AddKey(k, metadata.ROOT); err != nil {
		v.t.Fatal(err)
	}
	v.root.Signed.Version++
	v.keys[metadata.ROOT] = priv
	return v.publishRoot(old, priv)
}

// release publishes targets, snapshot and timestamp naming these manifests (name -> profile, bytes).
func (v *vendor) release(version int64, manifests map[string][2]string) {
	tg := metadata.Targets(expiresIn(90 * 24 * time.Hour))
	tg.Signed.Version = version
	v.mu.Lock()
	defer v.mu.Unlock()
	for name, pm := range manifests {
		tf, err := metadata.TargetFile().FromBytes(name, []byte(pm[1]), "sha256")
		if err != nil {
			v.t.Fatal(err)
		}
		c := json.RawMessage(`{"profile":"` + pm[0] + `","serial":5}`)
		tf.Custom = &c
		tg.Signed.Targets[name] = tf
		h := sha256.Sum256([]byte(pm[1]))
		v.files["targets/"+hex.EncodeToString(h[:])+"."+name] = []byte(pm[1])
	}
	tgb := sign(v.t, tg, v.keys[metadata.TARGETS])
	v.files[itoa(version)+".targets.json"] = tgb
	sn := metadata.Snapshot(expiresIn(7 * 24 * time.Hour))
	sn.Signed.Version = version
	sn.Signed.Meta["targets.json"] = metadata.MetaFile(version)
	snb := sign(v.t, sn, v.keys[metadata.SNAPSHOT])
	v.files[itoa(version)+".snapshot.json"] = snb
	ts := metadata.Timestamp(expiresIn(24 * time.Hour))
	ts.Signed.Version = version
	ts.Signed.Meta["snapshot.json"] = metadata.MetaFile(version)
	v.files["timestamp.json"] = sign(v.t, ts, v.keys[metadata.TIMESTAMP])
}

func (v *vendor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := strings.CutPrefix(r.URL.Path, "/updates/v1/")
	v.mu.Lock()
	b, found := v.files[p]
	v.mu.Unlock()
	if !ok || !found {
		http.NotFound(w, r)
		return
	}
	w.Write(b)
}

// expiresIn is a TUF expiry: UTC, whole seconds (the specification's format)
func expiresIn(d time.Duration) time.Time { return time.Now().UTC().Truncate(time.Second).Add(d) }

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func setup(t *testing.T) (*vendor, *httptest.Server, Config, []byte) {
	v := newVendor(t)
	trusted := v.files["1.root.json"]
	srv := httptest.NewTLSServer(v)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	rootFile := filepath.Join(dir, "root.json")
	if err := os.WriteFile(rootFile, trusted, 0o600); err != nil {
		t.Fatal(err)
	}
	return v, srv, Config{MetadataURL: srv.URL + "/updates/v1/", RootFile: rootFile, CacheDir: filepath.Join(dir, "cache"),
		SpoolDir: filepath.Join(dir, "spool"), Profile: "compose", Client: srv.Client()}, trusted
}

func TestARefreshIsSpooledAndReliKeysVerifierAgrees(t *testing.T) {
	v, _, c, trusted := setup(t)
	v.rotateRoot()
	v.release(1, map[string][2]string{
		"relikey-0.5.0-compose.json": {"compose", `{"version":"0.5.0"}`},
		"relikey-0.5.0-hosted.json":  {"hosted", `{"version":"0.5.0","hosted":true}`},
	})
	res, err := Refresh(c)
	if err != nil {
		t.Fatal(err)
	}
	if res.RootVersion != 2 || len(res.Targets) != 1 || res.Targets[0] != "relikey-0.5.0-compose.json" {
		t.Fatalf("result %+v", res)
	}
	if _, err := os.Stat(filepath.Join(c.SpoolDir, "targets", "relikey-0.5.0-hosted.json")); !os.IsNotExist(err) {
		t.Fatal("another profile's manifest was spooled")
	}

	// the privileged side: read the spool within its limits and verify it with ReliKey's own verifier
	set, err := tuf.ReadSpool(c.SpoolDir, 1, tuf.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	got, err := tuf.Verify(trusted, tuf.State{}, set, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got.RootVersion != 2 || len(got.RootRotatedKeys) != 1 || got.RootRotatedKeys[0] != "root" {
		t.Fatalf("root %d, rotated %v", got.RootVersion, got.RootRotatedKeys)
	}
	manifest, err := os.ReadFile(filepath.Join(c.SpoolDir, "targets", "relikey-0.5.0-compose.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Targets["relikey-0.5.0-compose.json"].Check(manifest); err != nil {
		t.Fatal(err)
	}
}

func TestAFailedRefreshLeavesTheLastSpool(t *testing.T) {
	v, _, c, _ := setup(t)
	v.release(1, map[string][2]string{"relikey-0.5.0-compose.json": {"compose", `{"version":"0.5.0"}`}})
	if _, err := Refresh(c); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(c.SpoolDir, "timestamp.json"))

	// the mirror serves a manifest that is not the one the targets role signed
	v.release(2, map[string][2]string{"relikey-0.5.1-compose.json": {"compose", `{"version":"0.5.1"}`}})
	v.mu.Lock()
	for p := range v.files {
		if strings.HasSuffix(p, ".relikey-0.5.1-compose.json") {
			v.files[p] = []byte(`{"version":"0.4.0"}`)
		}
	}
	v.mu.Unlock()
	if _, err := Refresh(c); err == nil || !strings.Contains(err.Error(), "relikey-0.5.1-compose.json") {
		t.Fatalf("error %v, want the target named", err)
	}
	after, _ := os.ReadFile(filepath.Join(c.SpoolDir, "timestamp.json"))
	if string(before) != string(after) {
		t.Fatal("a failed refresh changed the spool")
	}
}

func TestOnlyHTTPS(t *testing.T) {
	_, srv, c, _ := setup(t)
	c.MetadataURL = strings.Replace(srv.URL, "https://", "http://", 1) + "/updates/v1/"
	if _, err := Refresh(c); err == nil || !strings.Contains(err.Error(), "https URL is required") {
		t.Fatalf("error %v", err)
	}
}

func TestTheFetcherTrustsTheRootItLastAccepted(t *testing.T) {
	v, _, c, _ := setup(t)
	v.release(1, map[string][2]string{"relikey-0.5.0-compose.json": {"compose", `{}`}})
	v.rotateRoot()
	if _, err := Refresh(c); err != nil {
		t.Fatal(err)
	}
	// the installed root file is gone or stale: the cache's root (version 2) is what the next refresh starts from
	if err := os.WriteFile(c.RootFile, []byte("not a root"), 0o600); err != nil {
		t.Fatal(err)
	}
	v.rotateRoot()
	res, err := Refresh(c)
	if err != nil {
		t.Fatal(err)
	}
	if res.RootVersion != 3 {
		t.Fatalf("root %d, want 3", res.RootVersion)
	}
	set, err := tuf.ReadSpool(c.SpoolDir, 1, tuf.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Roots) != 2 {
		t.Fatalf("%d roots spooled above 1, want 2 (the chain a unit still on root 1 walks)", len(set.Roots))
	}
}

func TestABrokenCacheNeverBlocksTheFetcher(t *testing.T) {
	v, _, c, _ := setup(t)
	v.release(1, map[string][2]string{"relikey-0.5.0-compose.json": {"compose", `{}`}})
	if _, err := Refresh(c); err != nil {
		t.Fatal(err)
	}
	// a truncated cache: the installed root is the start again
	if err := os.WriteFile(filepath.Join(c.CacheDir, "metadata", "root.json"), []byte(`{"signed":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Refresh(c); err != nil {
		t.Fatalf("a truncated cache blocked the fetcher: %v", err)
	}
}

func TestANewerInstalledRootWinsOverTheCache(t *testing.T) {
	v, _, c, _ := setup(t)
	v.release(1, map[string][2]string{"relikey-0.5.0-compose.json": {"compose", `{}`}})
	if _, err := Refresh(c); err != nil {
		t.Fatal(err)
	}
	root2 := v.rotateRoot()
	if err := os.WriteFile(c.RootFile, root2, 0o600); err != nil { // a reinstall ships root 2
		t.Fatal(err)
	}
	got, err := startRoot(filepath.Join(c.CacheDir, "metadata", "root.json"), c.RootFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(root2) {
		t.Fatal("the cached root 1 was taken over the installed root 2")
	}
}

func TestASecondFetcherLeaves(t *testing.T) {
	v, _, c, _ := setup(t)
	v.release(1, map[string][2]string{"relikey-0.5.0-compose.json": {"compose", `{"version":"0.5.0"}`}})
	if err := os.MkdirAll(c.CacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	held, err := flock.Lock(filepath.Join(c.CacheDir, "fetch.lock"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Refresh(c); err == nil || !strings.Contains(err.Error(), "another relikey-fetch run") {
		t.Fatalf("a second fetcher ran: %v", err)
	}
	held()
	if _, err := Refresh(c); err != nil {
		t.Fatalf("after the first fetcher ended: %v", err)
	}
}

func TestTheSwapWaitsForTheSpoolsLock(t *testing.T) {
	v, _, c, _ := setup(t)
	v.release(1, map[string][2]string{"relikey-0.5.0-compose.json": {"compose", `{"version":"0.5.0"}`}})
	if err := os.MkdirAll(filepath.Dir(c.SpoolDir), 0o700); err != nil {
		t.Fatal(err)
	}
	held, err := flock.Lock(c.SpoolDir + ".lock") // the privileged unit reading
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := Refresh(c); done <- err }()
	select {
	case err := <-done:
		t.Fatalf("the fetcher swapped the spool while the unit held its lock (%v)", err)
	case <-time.After(300 * time.Millisecond):
	}
	held()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(c.SpoolDir, "targets.json")); err != nil {
		t.Fatal(err)
	}
}

func TestAManifestOverTheCapIsNotDownloaded(t *testing.T) {
	v, _, c, _ := setup(t)
	v.release(1, map[string][2]string{
		"relikey-0.5.0-compose.json": {"compose", `{"version":"0.5.0","pad":"` + strings.Repeat("x", MaxManifest) + `"}`},
	})
	if _, err := Refresh(c); err == nil || !strings.Contains(err.Error(), "over the") {
		t.Fatalf("got %v, want the cap's refusal", err)
	}
	if _, err := os.Stat(filepath.Join(c.SpoolDir, "targets", "relikey-0.5.0-compose.json")); !os.IsNotExist(err) {
		t.Fatal("an oversized manifest was spooled")
	}
}
