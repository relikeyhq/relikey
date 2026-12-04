// SPDX-License-Identifier: EUPL-1.2

// Package fetch is the updater's unprivileged half (decision 0029 point 7): it refreshes the core's mirror of the
// vendor's TUF repository with go-tuf, downloads the release manifests of its profile, and writes one refresh into the
// spool, where the privileged unit verifies it again with ReliKey's own verifier (agent/internal/tuf) and acts. The
// fetcher holds no power: it can withhold, never choose an older signed release, because the privileged unit decides
// from the verified metadata alone.
package fetch

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/fetcher"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"

	"relikey/agent/internal/flock"
	"relikey/agent/internal/tuf"
)

// Config is one fetcher.
type Config struct {
	MetadataURL string       // the core's mirror, https://<edge-host>/updates/v1/ (decision 0029 point 1)
	RootFile    string       // the root installed with the edge; used until the fetcher has trusted a newer one
	CacheDir    string       // the fetcher's own state: go-tuf's trusted metadata, the roots it has seen, targets
	SpoolDir    string       // where one refresh is written for the privileged unit
	Profile     string       // the edge profile whose release manifests are downloaded (compose, hosted)
	Client      *http.Client // nil: a client with Timeout
	Timeout     time.Duration
}

// Result says what one refresh spooled.
type Result struct {
	RootVersion int64
	Targets     []string // the release manifests spooled, by target name
}

var rootFile = regexp.MustCompile(`^([1-9][0-9]{0,18})\.root\.json$`)

// Refresh runs one refresh and replaces the spool with it. Nothing is spooled unless go-tuf accepted the whole refresh.
// MaxManifest caps a release manifest whatever its signed length says, as the privileged unit does
// (update.MaxManifest; security review 2026-12, U-C10): a misused targets key cannot make the fetcher download much.
const MaxManifest = 64 << 10

func Refresh(c Config) (*Result, error) {
	u, err := url.Parse(c.MetadataURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("the metadata URL %q: an https URL is required (the mirror is the core's edge-facing name)", c.MetadataURL)
	}
	if c.Profile == "" {
		return nil, errors.New("the profile is required (compose or hosted)")
	}
	meta, roots, targets := filepath.Join(c.CacheDir, "metadata"), filepath.Join(c.CacheDir, "roots"), filepath.Join(c.CacheDir, "targets")
	for _, d := range []string{meta, roots, targets} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	// one fetcher at a time: a second one started while one runs (a timer and a hand-run refresh) leaves at once
	unlock, err := flock.TryLock(filepath.Join(c.CacheDir, "fetch.lock"))
	if errors.Is(err, flock.ErrHeld) {
		return nil, errors.New("another relikey-fetch run holds this cache; it spools its refresh when it ends")
	}
	if err != nil {
		return nil, fmt.Errorf("the fetcher's lock: %w", err)
	}
	defer unlock()
	trusted, err := startRoot(filepath.Join(meta, "root.json"), c.RootFile)
	if err != nil {
		return nil, err
	}

	cfg, err := config.New(c.MetadataURL, trusted)
	if err != nil {
		return nil, err
	}
	l := tuf.DefaultLimits // the same bounds as the privileged unit's, so the fetcher never spools what it refuses
	cfg.MaxRootRotations, cfg.RootMaxLength = int64(l.Roots), l.RootBytes
	cfg.TimestampMaxLength, cfg.SnapshotMaxLength, cfg.TargetsMaxLength = l.TimestampBytes, l.SnapshotBytes, l.TargetsBytes
	cfg.MaxDelegations = 0 // top-level targets only: the vendor repository delegates nothing (decision 0029 point 1)
	cfg.LocalMetadataDir, cfg.LocalTargetsDir = meta, targets
	client := c.Client
	if client == nil {
		t := c.Timeout
		if t <= 0 {
			t = 2 * time.Minute
		}
		client = &http.Client{Timeout: t}
	}
	df := fetcher.NewDefaultFetcher()
	df.SetHTTPClient(client)
	df.SetHTTPUserAgent("relikey-fetch")
	rec := &recorder{inner: df, base: u.String(), roots: map[int64][]byte{}}
	cfg.Fetcher = rec

	up, err := updater.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("the updater: %w", err)
	}
	if err := up.Refresh(); err != nil {
		return nil, fmt.Errorf("refresh: %w", err)
	}
	// every root go-tuf downloaded and accepted on the way, kept so the privileged unit can walk the same chain
	for v, b := range rec.taken() {
		if err := writeAtomic(filepath.Join(roots, strconv.FormatInt(v, 10)+".root.json"), b); err != nil {
			return nil, err
		}
	}

	res := &Result{RootVersion: up.GetTrustedMetadataSet().Root.Signed.Version}
	manifests := map[string][]byte{}
	for name, tf := range up.GetTopLevelTargets() {
		if profileOf(tf.Custom) != c.Profile {
			continue
		}
		if tf.Length > MaxManifest {
			return nil, fmt.Errorf("target %s: its signed length %d is over the %d a manifest may be: not downloaded "+
				"(the targets key may be misused; the privileged unit refuses it too)", name, tf.Length, MaxManifest)
		}
		_, data, err := up.DownloadTarget(tf, "", "")
		if err != nil {
			return nil, fmt.Errorf("target %s: %w", name, err)
		}
		manifests[name] = data
		res.Targets = append(res.Targets, name)
	}
	sort.Strings(res.Targets)
	if err := spool(c.SpoolDir, meta, roots, manifests, l.Roots); err != nil {
		return nil, err
	}
	return res, nil
}

// startRoot is the root a refresh starts from: of the cached root and the installed one, the higher version that
// parses. A truncated or tampered cache never blocks the fetcher for good, and a reinstall that ships a newer root
// takes effect. Either one is only where go-tuf starts its chain; the privileged unit verifies from its own root.
func startRoot(cached, installed string) ([]byte, error) {
	var best []byte
	bestV := int64(-1)
	var errs []error
	for _, p := range []string{cached, installed} {
		b, err := os.ReadFile(p)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) || p == installed {
				errs = append(errs, err)
			}
			continue
		}
		var m struct {
			Signed struct {
				Type    string `json:"_type"`
				Version int64  `json:"version"`
			} `json:"signed"`
		}
		if json.Unmarshal(b, &m) != nil || m.Signed.Type != "root" || m.Signed.Version < 1 {
			errs = append(errs, fmt.Errorf("%s is not a root", p))
			continue
		}
		if m.Signed.Version > bestV {
			best, bestV = b, m.Signed.Version
		}
	}
	if best == nil {
		return nil, fmt.Errorf("the trusted root: none usable: %w", errors.Join(errs...))
	}
	return best, nil
}

func profileOf(custom *json.RawMessage) string {
	if custom == nil {
		return ""
	}
	var c struct {
		Profile string `json:"profile"`
	}
	if json.Unmarshal(*custom, &c) != nil {
		return ""
	}
	return c.Profile
}

// recorder keeps each versioned root as downloaded; go-tuf itself keeps only the newest.
type recorder struct {
	inner fetcher.Fetcher
	base  string
	mu    sync.Mutex
	roots map[int64][]byte
}

func (r *recorder) DownloadFile(urlPath string, maxLength int64, timeout time.Duration) ([]byte, error) {
	b, err := r.inner.DownloadFile(urlPath, maxLength, timeout)
	if err != nil {
		return b, err
	}
	if m := rootFile.FindStringSubmatch(filepath.Base(urlPath)); m != nil {
		if v, perr := strconv.ParseInt(m[1], 10, 64); perr == nil {
			r.mu.Lock()
			r.roots[v] = b
			r.mu.Unlock()
		}
	}
	return b, nil
}

func (r *recorder) taken() map[int64][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.roots
}

// spool writes the refresh into a new directory beside the spool and swaps it in, so the privileged unit reads either
// the last refresh or this one, never a mix: tuf.ReadSpool reads through one handle on the directory it opened.
// The swap holds the spool's lock (shared with the privileged unit), so the unit never finds the spool gone between
// the two renames; Refresh's run lock keeps a second fetcher out.
func spool(dir, meta, roots string, manifests map[string][]byte, maxRoots int) error {
	next, old := dir+".new", dir+".old"
	if err := os.RemoveAll(next); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(next, "targets"), 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(roots)
	if err != nil {
		return err
	}
	var versions []int64
	for _, e := range entries {
		if m := rootFile.FindStringSubmatch(e.Name()); m != nil {
			v, _ := strconv.ParseInt(m[1], 10, 64)
			versions = append(versions, v)
		}
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i] > versions[j] })
	if len(versions) > maxRoots {
		versions = versions[:maxRoots] // the newest; a unit further behind recovers from a reinstalled root
	}
	for _, v := range versions {
		name := strconv.FormatInt(v, 10) + ".root.json"
		if err := copyFile(filepath.Join(roots, name), filepath.Join(next, name)); err != nil {
			return err
		}
	}
	for _, role := range []string{"timestamp", "snapshot", "targets"} {
		if err := copyFile(filepath.Join(meta, role+".json"), filepath.Join(next, role+".json")); err != nil {
			return err
		}
	}
	for name, b := range manifests {
		if err := writeSynced(filepath.Join(next, "targets", url.PathEscape(name)), b); err != nil {
			return err
		}
	}
	// everything in the new spool is on disk before it is swapped in (temp, fsync, rename: a crash never leaves a spool
	// whose names point at unwritten bytes)
	syncDir(filepath.Join(next, "targets"))
	syncDir(next)
	release, err := flock.Lock(dir + ".lock")
	if err != nil {
		return fmt.Errorf("the spool's lock: %w", err)
	}
	defer release()
	if err := os.RemoveAll(old); err != nil {
		return err
	}
	if err := os.Rename(dir, old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(next, dir); err != nil {
		return err
	}
	syncDir(filepath.Dir(dir))
	return os.RemoveAll(old)
}

func copyFile(from, to string) error {
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return writeSynced(to, b)
}

// writeSynced writes a new file and flushes it to disk.
func writeSynced(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	serr := f.Sync()
	return errors.Join(werr, serr, f.Close())
}

// syncDir flushes a directory's entries (the renames in it). Best effort: Windows cannot sync a directory, and the
// fetcher runs on Linux.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

func writeAtomic(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		os.Remove(f.Name())
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}
