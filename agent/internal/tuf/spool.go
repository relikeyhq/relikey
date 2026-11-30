// SPDX-License-Identifier: EUPL-1.2

package tuf

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
)

// The spool is the directory the unprivileged fetcher writes one refresh into and the privileged unit reads
// (decision 0029 point 7):
//
//	<dir>/<N>.root.json    each root newer than the trusted one, N its version
//	<dir>/timestamp.json
//	<dir>/snapshot.json
//	<dir>/targets.json
//
// The fetcher is not trusted with more than the bytes: the reader takes regular files only (a symbolic link could
// point the privileged unit at a file the fetcher may not read), reads no more than the limits allow, and passes the
// bytes to Verify, which judges them.

var rootName = regexp.MustCompile(`^([1-9][0-9]{0,18})\.root\.json$`)

// ReadSpool reads one refresh from dir: the roots above trustedVersion, in order and without gaps, and the other
// three roles' files, each within l.
func ReadSpool(dir string, trustedVersion int64, l Limits) (Set, error) {
	var s Set
	if err := regularDir(dir); err != nil {
		return s, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return s, fmt.Errorf("the spool: %w", err)
	}
	var versions []int64
	for _, e := range entries {
		m := rootName.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		v, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil {
			return s, fmt.Errorf("the spool: %s: %w", e.Name(), err)
		}
		if v > trustedVersion {
			versions = append(versions, v)
		}
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i] < versions[j] })
	if len(versions) > l.Roots {
		return s, fmt.Errorf("the spool holds %d new roots, more than the %d allowed", len(versions), l.Roots)
	}
	for i, v := range versions {
		if v != trustedVersion+int64(i)+1 {
			return s, fmt.Errorf("the spool: root %d is missing before root %d", trustedVersion+int64(i)+1, v)
		}
		b, err := readCapped(filepath.Join(dir, strconv.FormatInt(v, 10)+".root.json"), l.RootBytes)
		if err != nil {
			return s, err
		}
		s.Roots = append(s.Roots, b)
	}
	if s.Timestamp, err = readCapped(filepath.Join(dir, "timestamp.json"), l.TimestampBytes); err != nil {
		return s, err
	}
	if s.Snapshot, err = readCapped(filepath.Join(dir, "snapshot.json"), l.SnapshotBytes); err != nil {
		return s, err
	}
	if s.Targets, err = readCapped(filepath.Join(dir, "targets.json"), l.TargetsBytes); err != nil {
		return s, err
	}
	return s, nil
}

func regularDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("the spool: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("the spool %s is not a directory (a symbolic link is refused)", dir)
	}
	return nil
}

var errNotRegular = errors.New("not a regular file (a symbolic link or device is refused)")

// readCapped reads a regular file of at most max bytes. The file opened must be the one examined, so a link swapped
// in between is caught.
func readCapped(path string, max int64) ([]byte, error) {
	name := filepath.Base(path)
	before, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("the spool: %w", err)
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("the spool: %s: %w", name, errNotRegular)
	}
	if before.Size() > max {
		return nil, fmt.Errorf("the spool: %s: %d bytes, more than the %d allowed", name, before.Size(), max)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("the spool: %w", err)
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("the spool: %w", err)
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, fmt.Errorf("the spool: %s changed while it was read", name)
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, fmt.Errorf("the spool: %s: %w", name, err)
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("the spool: %s: more than the %d allowed", name, max)
	}
	return b, nil
}
