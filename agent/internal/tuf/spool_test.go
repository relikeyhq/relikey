// SPDX-License-Identifier: EUPL-1.2

package tuf

import (
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func writeSpool(t *testing.T, s Set, firstRoot int64) string {
	t.Helper()
	dir := t.TempDir()
	for i, b := range s.Roots {
		name := filepath.Join(dir, strconv.FormatInt(firstRoot+int64(i), 10)+".root.json")
		if err := os.WriteFile(name, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, b := range map[string][]byte{"timestamp.json": s.Timestamp, "snapshot.json": s.Snapshot, "targets.json": s.Targets} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestASpooledRefreshVerifies(t *testing.T) {
	r := newRepo(t)
	trusted := r.rootFile()
	r.rootVersion = 2
	root2 := r.rootFile()
	dir := writeSpool(t, r.set(root2), 2)
	// a root the unit already trusts and a stray file are not part of the refresh
	if err := os.WriteFile(filepath.Join(dir, "1.root.json"), trusted, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := ReadSpool(dir, 1, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Roots) != 1 {
		t.Fatalf("%d roots, want 1", len(s.Roots))
	}
	v, err := Verify(trusted, State{}, s, now)
	if err != nil {
		t.Fatal(err)
	}
	if v.RootVersion != 2 {
		t.Fatalf("root %d, want 2", v.RootVersion)
	}
}

func TestTheSpoolRefusesAGapInTheRoots(t *testing.T) {
	r := newRepo(t)
	r.rootVersion = 3
	dir := writeSpool(t, r.set(r.rootFile()), 3)
	_, err := ReadSpool(dir, 1, DefaultLimits)
	mustFail(t, err, "root 2 is missing")
}

func TestTheSpoolCapsEachFileAndTheRootCount(t *testing.T) {
	r := newRepo(t)
	dir := writeSpool(t, r.set(), 2)
	small := DefaultLimits
	small.SnapshotBytes = 10
	_, err := ReadSpool(dir, 1, small)
	mustFail(t, err, "snapshot.json")
	mustFail(t, err, "more than the 10 allowed")

	r.rootVersion = 2
	a := r.rootFile()
	r.rootVersion = 3
	b := r.rootFile()
	dir = writeSpool(t, r.set(a, b), 2)
	one := DefaultLimits
	one.Roots = 1
	_, err = ReadSpool(dir, 1, one)
	mustFail(t, err, "2 new roots, more than the 1 allowed")
}

func TestVerifyRefusesARefreshBeyondTheLimitsBeforeParsing(t *testing.T) {
	r := newRepo(t)
	root := r.rootFile()
	s := r.set()
	s.Timestamp = append([]byte(strings.Repeat(" ", int(DefaultLimits.TimestampBytes))), s.Timestamp...)
	_, err := Verify(root, State{}, s, now)
	mustFail(t, err, "timestamp:")
	mustFail(t, err, "more than the 16384 allowed")

	s = r.set()
	for range DefaultLimits.Roots + 1 {
		s.Roots = append(s.Roots, []byte("{}"))
	}
	_, err = Verify(root, State{}, s, now)
	mustFail(t, err, "257 new roots")
}

func TestTheSpoolRefusesASymbolicLink(t *testing.T) {
	r := newRepo(t)
	dir := writeSpool(t, r.set(), 2)
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("not for the fetcher"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "targets.json")
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, target); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("symbolic links need a privilege on Windows:", err)
		}
		t.Fatal(err)
	}
	_, err := ReadSpool(dir, 1, DefaultLimits)
	mustFail(t, err, "not a regular file")

	link := filepath.Join(t.TempDir(), "spool")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	_, err = ReadSpool(link, 1, DefaultLimits)
	mustFail(t, err, "not a directory")
}

func TestTheSpoolNeedsEveryRole(t *testing.T) {
	r := newRepo(t)
	dir := writeSpool(t, r.set(), 2)
	if err := os.Remove(filepath.Join(dir, "snapshot.json")); err != nil {
		t.Fatal(err)
	}
	_, err := ReadSpool(dir, 1, DefaultLimits)
	mustFail(t, err, "snapshot.json")
}

func TestTheSpoolListingIsCapped(t *testing.T) {
	r := newRepo(t)
	dir := writeSpool(t, r.set(), 2)
	for i := range maxEntries + 1 {
		if err := os.WriteFile(filepath.Join(dir, "junk-"+strconv.Itoa(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, err := ReadSpool(dir, 1, DefaultLimits)
	mustFail(t, err, "more than 4096 entries")
}

func TestTheSpoolIsReadFromTheDirectoryOpened(t *testing.T) {
	// the files are read through one handle on the directory: a refresh read whole is accepted as before
	r := newRepo(t)
	dir := writeSpool(t, r.set(), 2)
	s, err := ReadSpool(dir, 1, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(r.rootFile(), State{}, s, now); err != nil {
		t.Fatal(err)
	}
}

func TestReadTarget(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "targets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "targets", url.PathEscape("compose/0.5.0.json")), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := ReadTarget(dir, "compose/0.5.0.json", 10)
	if err != nil || string(b) != "{}" {
		t.Fatalf("ReadTarget = %q, %v", b, err)
	}
	if _, err := ReadTarget(dir, "compose/0.5.0.json", 1); err == nil {
		t.Fatal("a manifest longer than its target's length was read")
	}
	// a slash in a name is escaped, so the only way up is the parent itself, which os.Root refuses
	const parent = ".."
	if _, err := ReadTarget(dir, parent, 1000); err == nil {
		t.Fatal("the spool's own directory was read as a manifest")
	}
	if b, err := ReadTarget(dir, parent+"/targets.json", 1000); err == nil {
		t.Fatalf("a name with a slash reached outside the spool's targets: %q", b)
	}
	if _, err := ReadTarget(dir, "compose/0.6.0.json", 10); err == nil {
		t.Fatal("a missing manifest was read")
	}
}
