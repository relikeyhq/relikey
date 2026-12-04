// SPDX-License-Identifier: EUPL-1.2

package tuf

import (
	"errors"
	"fmt"
	"maps"
	"time"
)

// ErrExpired marks a verification that failed only because metadata had expired: the installed release keeps running,
// and inside a declared offline window it is shown, not alarmed (decision 0029 point 6).
var ErrExpired = errors.New("expired")

// State is what the privileged unit keeps between verifications, so nothing older than what it has trusted is taken
// again (rollback and freeze protection): the versions of timestamp, snapshot and targets, and the versions snapshot
// listed. The trusted root itself is kept as a file beside it.
type State struct {
	Timestamp    int64            `json:"timestamp"`
	Snapshot     int64            `json:"snapshot"`
	Targets      int64            `json:"targets"`
	SnapshotMeta map[string]int64 `json:"snapshot_meta,omitempty"`
}

// Set is one refresh as the fetcher spooled it: the roots newer than the trusted one, in order, and the other three
// roles' files.
type Set struct {
	Roots     [][]byte
	Timestamp []byte
	Snapshot  []byte
	Targets   []byte
}

// Target is one target file the verified targets metadata names.
type Target struct {
	Name   string
	Length int64
	Hashes map[string]string
	Custom map[string]any // the target's custom member as parsed, nil when it has none
	meta   fileMeta
}

// Check verifies a downloaded artefact against this target's length and hashes.
func (t Target) Check(data []byte) error { return t.meta.check(data, "target "+t.Name) }

// Verified is a refresh that passed: the root now trusted (to be kept in place of the old one), the state to keep, the
// targets, and facts the updater reports (decision 0029 point 7, the state and report).
type Verified struct {
	Root             []byte
	RootVersion      int64
	State            State
	Targets          map[string]Target
	TargetsSigned    map[string]any // the targets role's signed object, for fields above the files (the floor, revocations)
	TimestampExpires time.Time
	RootRotatedKeys  []string // the roles whose keys a new root changed (the floor resets when targets is among them)
}

// Verify runs the TUF client workflow over one refresh: the root chain from the trusted root, then timestamp, snapshot
// and targets, each signed by its role's threshold, consistent with each other, no older than prior, and unexpired at
// now. now is the caller's trusted time: never earlier than the agent's signed time floor (decision 0029 point 6).
func Verify(trustedRoot []byte, prior State, set Set, now time.Time) (*Verified, error) {
	return VerifyWithin(DefaultLimits, trustedRoot, prior, set, now)
}

// VerifyWithin is Verify under other limits; a refresh beyond them is refused before any of it is parsed.
func VerifyWithin(l Limits, trustedRoot []byte, prior State, set Set, now time.Time) (*Verified, error) {
	if err := l.check(set); err != nil {
		return nil, err
	}
	r, err := openRoot(trustedRoot)
	if err != nil {
		return nil, fmt.Errorf("the trusted root: %w", err)
	}
	first := r
	// 5.3: each newer root is signed by the threshold of the root before it and of itself, one version at a time.
	for _, b := range set.Roots {
		n, err := openRoot(b)
		if err != nil {
			return nil, err
		}
		if n.env.version != r.env.version+1 {
			return nil, fmt.Errorf("root: version %d follows %d: roots come one version at a time", n.env.version, r.env.version)
		}
		if err := r.signedBy(n.env, RoleRoot); err != nil {
			return nil, fmt.Errorf("root %d by the root before it: %w", n.env.version, err)
		}
		if err := n.signedBy(n.env, RoleRoot); err != nil {
			return nil, fmt.Errorf("root %d by its own keys: %w", n.env.version, err)
		}
		r = n
	}
	out := &Verified{Root: r.raw, RootVersion: r.env.version, State: prior}
	out.State.SnapshotMeta = maps.Clone(prior.SnapshotMeta)
	for _, name := range []string{RoleRoot, RoleTimestamp, RoleSnapshot, RoleTargets} {
		if !sameKeys(first, r, name) {
			out.RootRotatedKeys = append(out.RootRotatedKeys, name)
		}
	}
	// 5.3.11: a new timestamp or snapshot key resets what was trusted of them (recovery from a fast-forward attack).
	if !sameKeys(first, r, RoleTimestamp) || !sameKeys(first, r, RoleSnapshot) {
		out.State.Timestamp, out.State.Snapshot, out.State.SnapshotMeta = 0, 0, nil
	}
	// A new targets key resets the trusted targets version too, and the snapshot's entry for it: a targets version
	// fast-forwarded with the old key could otherwise never be reached again (security review 2026-12). Kept when
	// only the online keys rotate.
	minTargets := prior.Targets
	if !sameKeys(first, r, RoleTargets) {
		minTargets, out.State.Targets = 0, 0
		if out.State.SnapshotMeta != nil {
			delete(out.State.SnapshotMeta, "targets.json")
		}
	}
	if now.After(r.env.expires) {
		return nil, fmt.Errorf("root %d expired at %s: %w", r.env.version, r.env.expires.Format(time.RFC3339), ErrExpired)
	}

	// 5.4: timestamp.
	ts, err := open(set.Timestamp, RoleTimestamp)
	if err != nil {
		return nil, err
	}
	if err := r.signedBy(ts, RoleTimestamp); err != nil {
		return nil, err
	}
	if ts.version < out.State.Timestamp {
		return nil, fmt.Errorf("timestamp: version %d is older than the %d already trusted", ts.version, out.State.Timestamp)
	}
	snapMeta, err := metaOf(ts, "snapshot.json")
	if err != nil {
		return nil, err
	}
	if snapMeta.version < out.State.Snapshot {
		return nil, fmt.Errorf("timestamp: it names snapshot %d, older than the %d already trusted", snapMeta.version, out.State.Snapshot)
	}
	if now.After(ts.expires) {
		return nil, fmt.Errorf("timestamp %d expired at %s: %w", ts.version, ts.expires.Format(time.RFC3339), ErrExpired)
	}
	out.TimestampExpires = ts.expires

	// 5.5: snapshot.
	if err := snapMeta.check(set.Snapshot, "snapshot"); err != nil {
		return nil, err
	}
	sn, err := open(set.Snapshot, RoleSnapshot)
	if err != nil {
		return nil, err
	}
	if err := r.signedBy(sn, RoleSnapshot); err != nil {
		return nil, err
	}
	if sn.version != snapMeta.version {
		return nil, fmt.Errorf("snapshot: version %d, the timestamp names %d", sn.version, snapMeta.version)
	}
	listed, ok := sn.signed["meta"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("snapshot: no meta object")
	}
	newMeta := map[string]int64{}
	for name, v := range listed {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("snapshot: meta %s is an object", name)
		}
		fm, err := fileMetaOf(m, "snapshot meta "+name, true)
		if err != nil {
			return nil, err
		}
		newMeta[name] = fm.version
	}
	for name, old := range out.State.SnapshotMeta {
		v, ok := newMeta[name]
		if !ok {
			return nil, fmt.Errorf("snapshot: %s, listed before, is gone", name)
		}
		if v < old {
			return nil, fmt.Errorf("snapshot: %s at version %d, older than the %d already trusted", name, v, old)
		}
	}
	if now.After(sn.expires) {
		return nil, fmt.Errorf("snapshot %d expired at %s: %w", sn.version, sn.expires.Format(time.RFC3339), ErrExpired)
	}

	// 5.6: targets (top level only).
	tgMeta, err := metaOf(sn, "targets.json")
	if err != nil {
		return nil, err
	}
	if err := tgMeta.check(set.Targets, "targets"); err != nil {
		return nil, err
	}
	tg, err := open(set.Targets, RoleTargets)
	if err != nil {
		return nil, err
	}
	if err := r.signedBy(tg, RoleTargets); err != nil {
		return nil, err
	}
	if tg.version != tgMeta.version {
		return nil, fmt.Errorf("targets: version %d, the snapshot names %d", tg.version, tgMeta.version)
	}
	if tg.version < minTargets { // kept when a new timestamp or snapshot key reset the rest, reset by a new targets key
		return nil, fmt.Errorf("targets: version %d is older than the %d already trusted", tg.version, minTargets)
	}
	if now.After(tg.expires) {
		return nil, fmt.Errorf("targets %d expired at %s: %w", tg.version, tg.expires.Format(time.RFC3339), ErrExpired)
	}
	files, ok := tg.signed["targets"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("targets: no targets object")
	}
	out.Targets = map[string]Target{}
	for name, v := range files {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("targets: %s is an object", name)
		}
		fm, err := fileMetaOf(m, "target "+name, false)
		if err != nil {
			return nil, err
		}
		if fm.length < 0 || len(fm.hashes) == 0 {
			return nil, fmt.Errorf("target %s: a target names its length and its hashes", name)
		}
		t := Target{Name: name, Length: fm.length, Hashes: fm.hashes, meta: fm}
		if c, present := m["custom"]; present {
			if t.Custom, ok = c.(map[string]any); !ok {
				return nil, fmt.Errorf("target %s: custom is an object", name)
			}
		}
		out.Targets[name] = t
	}
	out.TargetsSigned = tg.signed
	out.State = State{Timestamp: ts.version, Snapshot: sn.version, Targets: tg.version, SnapshotMeta: newMeta}
	return out, nil
}

// RootVersion reads a root the edge was installed with (decision 0029 point 11): it must parse and carry its own
// root threshold's signatures. Its hash was pinned by the installer; this only reads the version to start from.
func RootVersion(b []byte) (int64, error) {
	r, err := openRoot(b)
	if err != nil {
		return 0, err
	}
	if err := r.signedBy(r.env, RoleRoot); err != nil {
		return 0, fmt.Errorf("root %d by its own keys: %w", r.env.version, err)
	}
	return r.env.version, nil
}
