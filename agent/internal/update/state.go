// SPDX-License-Identifier: EUPL-1.2

package update

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"relikey/agent/internal/clock"
	"relikey/agent/internal/tuf"
)

// SchemaVersion is the version of the updater's state file. A release reads the state of the release before it
// (decision 0029 point 7).
const SchemaVersion = 1

// Installed names a release on the edge: what runs, or the last one whose gate passed. Its manifest is kept, so a
// failed gate can switch back to exactly what ran.
type Installed struct {
	Serial   int64           `json:"serial"`
	Version  string          `json:"version"`
	Manifest json.RawMessage `json:"manifest,omitempty"`
}

// Revocation is a serial the vendor withdrew, with the release that replaces it (decision 0029 point 5).
type Revocation struct {
	Serial      int64  `json:"serial"`
	Replacement int64  `json:"replacement"`
	Reason      string `json:"reason"`
}

// Rejection is a release this edge refused or rolled back, and why.
type Rejection struct {
	Serial int64     `json:"serial"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

// State is the updater's one versioned state per edge.
type State struct {
	SchemaVersion int   `json:"schema_version"`
	RootVersion   int64 `json:"root_version"`
	// Root is the trusted root itself, in this file: a rotation and what it resets are one atomic write (security review 2026-12:
	// a root kept in its own file could be saved without the state, or the state without it).
	Root             json.RawMessage `json:"root"`
	TUF              tuf.State       `json:"tuf"`
	TargetsHash      string          `json:"targets_hash,omitempty"` // sha256 of the trusted targets metadata (point 9)
	TimestampExpires time.Time       `json:"timestamp_expires,omitzero"`
	LastGoodRefresh  time.Time       `json:"last_good_refresh,omitzero"`
	// Anchor is the trusted moment of the last good refresh with the boot clock then: the time a later check acts on
	// cannot be earlier than it (security review 2026-12).
	Anchor    TimeAnchor `json:"anchor,omitzero"`
	Installed Installed  `json:"installed"`
	// Running is the release known to run: the installed one, except after a switch that failed part way (zero:
	// unknown) (decision 0032 point 2, security review 2026-12 D4: a held switch reported a release that did not run).
	Running    Installed    `json:"running"`
	LastPassed Installed    `json:"last_passed"`
	Floor      int64        `json:"floor"`
	Revoked    []Revocation `json:"revoked,omitempty"`
	Rejected   []Rejection  `json:"rejected,omitempty"`
	Pending    *Journal     `json:"pending,omitempty"`
	Last       *Journal     `json:"last,omitempty"` // the last install that ended: committed, rolled back or held
	// ClockNote says how this check's time differs from the wall clock, if it does (update-status.json, clock_note).
	ClockNote string `json:"-"`
	// FloorNote says why a floor in the targets metadata was not taken, if one was not (the plan's refusals).
	FloorNote string `json:"-"`
}

// TimeAnchor is a trusted moment and the boot clock at it (boot id and time since boot, counting suspend).
type TimeAnchor struct {
	Wall   time.Time     `json:"wall"`
	BootID string        `json:"boot_id,omitempty"`
	Boot   time.Duration `json:"boot_ns,omitempty"`
}

// clockSkew: a difference between the wall clock and the time counted on the boot clock that is not drift.
const clockSkew = 5 * time.Minute

// trustedNow is the moment a check acts on (security review 2026-12: the updater took the wall clock as it found it,
// so a clock set back made expired metadata pass again). In the boot of the last good refresh it is the time counted
// on the boot clock from that refresh whenever the wall clock differs from it by more than clockSkew, either way: set
// back, expired metadata stays expired; set forward, the anchor does not move ahead with it. In a later boot it is the
// wall clock, never earlier than the last good refresh. note says why it is not the wall clock; empty when it is.
func trustedNow(a TimeAnchor, c clock.Clock) (now time.Time, note string) {
	wall := c.Now()
	if a.Wall.IsZero() {
		return wall, ""
	}
	if a.BootID != "" && a.BootID == c.BootID() && c.Boot() >= a.Boot {
		byBoot := a.Wall.Add(c.Boot() - a.Boot)
		switch d := wall.Sub(byBoot); {
		case d > clockSkew:
			return byBoot, fmt.Sprintf("the wall clock is %s ahead of the time counted since the last good refresh; "+
				"the updater uses the counted time", d.Truncate(time.Second))
		case d < -clockSkew:
			return byBoot, fmt.Sprintf("the wall clock is %s behind the time counted since the last good refresh; "+
				"the updater uses the counted time", (-d).Truncate(time.Second))
		}
		return wall, ""
	}
	if wall.Before(a.Wall) {
		return a.Wall, fmt.Sprintf("the wall clock is before the last good refresh (%s); the updater uses that moment",
			a.Wall.Format(time.RFC3339))
	}
	return wall, ""
}

// revoked reports whether serial was withdrawn.
func (s *State) revoked(serial int64) bool {
	for _, r := range s.Revoked {
		if r.Serial == serial {
			return true
		}
	}
	return false
}

func (s *State) reject(serial int64, reason string, at time.Time) {
	for i, r := range s.Rejected {
		if r.Serial == serial {
			s.Rejected[i] = Rejection{serial, reason, at}
			return
		}
	}
	s.Rejected = append(s.Rejected, Rejection{serial, reason, at})
	if len(s.Rejected) > 32 { // a bounded history: the oldest goes first
		s.Rejected = s.Rejected[len(s.Rejected)-32:]
	}
}

// Store is the updater's state directory: state.json, which holds the trusted root too. Only the privileged unit
// writes it.
type Store struct{ Dir string }

func (st Store) statePath() string { return filepath.Join(st.Dir, "state.json") }

// CheckRootPin refuses a first root whose SHA-256 is not the one the edge's installer was given (decision 0029 point 11;
// security review 2026-12: init trusted whatever root file it was given).
func CheckRootPin(root []byte, pin string) error {
	if strings.TrimSpace(pin) == "" {
		return errors.New("no SHA-256 pin given for the root: the root is trusted because its hash came with the installer")
	}
	if got := rootPinOf(root); !strings.EqualFold(got, strings.TrimSpace(pin)) {
		return fmt.Errorf("the root has SHA-256 %s, not the pinned %s: it is not the root this edge was installed to "+
			"trust. Nothing was initialised. Take the root from the release the installer names and check its hash "+
			"against the release notes", got, pin)
	}
	return nil
}

func rootPinOf(root []byte) string {
	h := sha256.Sum256(root)
	return hex.EncodeToString(h[:])
}

// ErrNoState says the updater was never initialised on this edge.
var ErrNoState = errors.New("no updater state")

// Init writes the first state: the root the edge was installed with (decision 0029 point 11) and the release it runs.
// The floor starts at the installed serial. It refuses when a state exists.
func (st Store) Init(root []byte, rootVersion int64, installed Installed) error {
	if _, err := os.Stat(st.statePath()); err == nil {
		return fmt.Errorf("%s exists: this edge's updater is initialised", st.statePath())
	}
	if err := os.MkdirAll(st.Dir, 0o700); err != nil {
		return err
	}
	if !json.Valid(root) {
		return errors.New("the root the edge was installed with is not JSON")
	}
	return st.Save(&State{SchemaVersion: SchemaVersion, RootVersion: rootVersion, Root: bytes.Clone(root),
		Installed: installed, LastPassed: installed, Running: installed, Floor: installed.Serial})
}

// Load reads the state and the trusted root.
func (st Store) Load() (*State, []byte, error) {
	b, err := os.ReadFile(st.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("%w in %s: run relikey-update init with the root the edge was installed with", ErrNoState, st.Dir)
	}
	if err != nil {
		return nil, nil, err
	}
	var s State
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", st.statePath(), err)
	}
	if s.SchemaVersion != SchemaVersion {
		return nil, nil, fmt.Errorf("%s: schema_version %d, this updater reads %d", st.statePath(), s.SchemaVersion, SchemaVersion)
	}
	if len(s.Root) == 0 {
		return nil, nil, fmt.Errorf("%s holds no trusted root: restore it from a backup, or re-initialise the edge's "+
			"updater with the root it was installed with", st.statePath())
	}
	return &s, []byte(s.Root), nil
}

// Save writes the state atomically: a crash leaves the old state or the new one, never a mix.
func (st Store) Save(s *State) error {
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	return writeAtomic(st.statePath(), append(b, '\n'), 0o600)
}

// writeAtomic writes path through a temporary file in the same directory: write, fsync, rename, then the directory.
func writeAtomic(path string, b []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // gone after the rename; removes the temporary file on any failure before it
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil { // best effort: Windows cannot sync a directory
		_ = d.Sync()
		d.Close()
	}
	return nil
}
