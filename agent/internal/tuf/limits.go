// SPDX-License-Identifier: EUPL-1.2

package tuf

import "fmt"

// Limits bound what one refresh may hold before anything is parsed. TUF leaves the lengths of timestamp and snapshot
// optional, and the number of roots a refresh carries is the repository's to choose, so without caps an endless
// download, or one root after another, would be read in full by the privileged unit (TUF specification 5.2 and 5.3.3,
// "an upper bound"; the same bounds as python-tuf's client).
type Limits struct {
	RootBytes      int64
	TimestampBytes int64
	SnapshotBytes  int64
	TargetsBytes   int64
	Roots          int // the most roots one refresh may carry after the trusted one
}

// DefaultLimits are python-tuf's client defaults (6.0.0): ample for one vendor repository with a handful of targets.
var DefaultLimits = Limits{RootBytes: 512_000, TimestampBytes: 16_384, SnapshotBytes: 2_000_000,
	TargetsBytes: 5_000_000, Roots: 256}

func (l Limits) check(s Set) error {
	if len(s.Roots) > l.Roots {
		return fmt.Errorf("the refresh carries %d new roots, more than the %d allowed", len(s.Roots), l.Roots)
	}
	for i, r := range s.Roots {
		if int64(len(r)) > l.RootBytes {
			return fmt.Errorf("new root %d: %d bytes, more than the %d allowed", i+1, len(r), l.RootBytes)
		}
	}
	for _, f := range []struct {
		name string
		b    []byte
		max  int64
	}{{RoleTimestamp, s.Timestamp, l.TimestampBytes}, {RoleSnapshot, s.Snapshot, l.SnapshotBytes},
		{RoleTargets, s.Targets, l.TargetsBytes}} {
		if int64(len(f.b)) > f.max {
			return fmt.Errorf("%s: %d bytes, more than the %d allowed", f.name, len(f.b), f.max)
		}
	}
	return nil
}
