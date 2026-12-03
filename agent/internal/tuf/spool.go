// SPDX-License-Identifier: EUPL-1.2

package tuf

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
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
//	<dir>/targets/<name>   each release manifest of the edge's profile, its target name path-escaped
//
// The fetcher is not trusted with more than the bytes: the reader takes regular files only (a symbolic link could
// point the privileged unit at a file the fetcher may not read), reads no more than the limits allow, and passes the
// bytes to Verify, which judges them.

var rootName = regexp.MustCompile(`^([1-9][0-9]{0,18})\.root\.json$`)

// maxEntries bounds the spool's directory listing: a fetcher that fills it with names cannot exhaust memory here.
const maxEntries = 4096

// ReadSpool reads one refresh from dir: the roots above trustedVersion, in order and without gaps, and the other
// three roles' files, each within l. The directory is opened once and every file is read through that handle
// (os.Root): a spool the fetcher renames or replaces meanwhile is read whole from the directory that was opened, never
// mixed with another refresh, and nothing outside it is reached.
func ReadSpool(dir string, trustedVersion int64, l Limits) (Set, error) {
	var s Set
	root, err := openSpool(dir)
	if err != nil {
		return s, err
	}
	defer root.Close()
	names, err := listNames(root)
	if err != nil {
		return s, err
	}
	var versions []int64
	for _, name := range names {
		m := rootName.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		v, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil {
			return s, fmt.Errorf("the spool: %s: %w", name, err)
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
		b, err := readCapped(root, strconv.FormatInt(v, 10)+".root.json", l.RootBytes)
		if err != nil {
			return s, err
		}
		s.Roots = append(s.Roots, b)
	}
	if s.Timestamp, err = readCapped(root, "timestamp.json", l.TimestampBytes); err != nil {
		return s, err
	}
	if s.Snapshot, err = readCapped(root, "snapshot.json", l.SnapshotBytes); err != nil {
		return s, err
	}
	if s.Targets, err = readCapped(root, "targets.json", l.TargetsBytes); err != nil {
		return s, err
	}
	return s, nil
}

// ReadTarget reads one release manifest the spool holds, by its target name, under the same rules as ReadSpool, at
// most max bytes (the length the verified targets metadata names). The caller checks it against that target's hashes;
// it reads under the spool's lock, so the manifest comes from the refresh ReadSpool read.
func ReadTarget(dir, name string, max int64) ([]byte, error) {
	root, err := openSpool(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	fi, err := root.Lstat("targets")
	if err != nil {
		return nil, fmt.Errorf("the spool: %w", err)
	}
	if !fi.IsDir() {
		return nil, errors.New("the spool's targets is not a directory (a symbolic link is refused)")
	}
	sub, err := root.OpenRoot("targets")
	if err != nil {
		return nil, fmt.Errorf("the spool: %w", err)
	}
	defer sub.Close()
	return readCapped(sub, url.PathEscape(name), max)
}

func listNames(root *os.Root) ([]string, error) {
	d, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("the spool: %w", err)
	}
	defer d.Close()
	var names []string
	for {
		batch, err := d.ReadDir(256)
		for _, e := range batch {
			names = append(names, e.Name())
		}
		if len(names) > maxEntries {
			return nil, fmt.Errorf("the spool holds more than %d entries", maxEntries)
		}
		if errors.Is(err, io.EOF) || (err == nil && len(batch) == 0) {
			return names, nil
		}
		if err != nil {
			return nil, fmt.Errorf("the spool: %w", err)
		}
	}
}

// openSpool opens the spool directory as a root and checks that what was opened is the directory examined, so a
// directory swapped for a symbolic link between the two is refused (security review 2026-12).
func openSpool(dir string) (*os.Root, error) {
	before, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("the spool: %w", err)
	}
	if !before.IsDir() {
		return nil, fmt.Errorf("the spool %s is not a directory (a symbolic link is refused)", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("the spool: %w", err)
	}
	after, err := root.Stat(".")
	if err != nil || !os.SameFile(before, after) {
		root.Close()
		return nil, fmt.Errorf("the spool %s changed while it was opened (a symbolic link is refused)", dir)
	}
	return root, nil
}

var errNotRegular = errors.New("not a regular file (a symbolic link or device is refused)")

// readCapped reads a regular file of at most max bytes from the spool. It is opened without blocking (a pipe swapped
// in cannot hang the privileged unit), and the file opened must be the one examined, so anything swapped in between
// is caught.
func readCapped(root *os.Root, name string, max int64) ([]byte, error) {
	before, err := root.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("the spool: %w", err)
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("the spool: %s: %w", name, errNotRegular)
	}
	if before.Size() > max {
		return nil, fmt.Errorf("the spool: %s: %d bytes, more than the %d allowed", name, before.Size(), max)
	}
	f, err := root.OpenFile(name, os.O_RDONLY|openNonblock, 0)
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
