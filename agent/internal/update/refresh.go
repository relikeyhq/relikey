// SPDX-License-Identifier: EUPL-1.2

package update

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"relikey/agent/internal/clock"
	"relikey/agent/internal/flock"
	"relikey/agent/internal/tuf"
)

// Edge is what the privileged unit knows of its own edge when it chooses a release.
type Edge struct {
	Profile     string // compose or hosted
	CoreVersion string // the ReliKey core this edge reaches; a target that requires a newer one is refused
	// UpdaterVersion is this unit's own version: a target whose min_updater is newer is refused
	UpdaterVersion string
}

// Refusal is a target of this edge's profile that was not chosen, and why.
type Refusal struct {
	Name   string `json:"name"`
	Serial int64  `json:"serial,omitempty"`
	Reason string `json:"reason"`
}

// Plan is the result of one check: the release this edge may install, if any, and the targets of its profile it
// refused. The release's manifest has been read from the spool and checked against the verified hashes.
type Plan struct {
	Release  *Release  `json:"release,omitempty"`
	Manifest *Manifest `json:"manifest,omitempty"`
	Refused  []Refusal `json:"refused,omitempty"`
	// Withheld: the newest eligible release's manifest was missing or bad, so nothing is planned (update_manifest_withheld)
	Withheld bool `json:"withheld,omitempty"`
	raw      []byte
}

// Check reads the fetcher's spool under its lock, verifies it from the trusted root, records what the refresh
// carries (the newer root, the TUF versions, the floor, revocations) and chooses the release to install. The state is
// saved before it returns: what was trusted once is never taken back by a later, older refresh. An expired refresh
// returns an error wrapping tuf.ErrExpired; the installed release keeps running (decision 0029 point 6).
func Check(store Store, spoolDir string, e Edge, now time.Time) (*State, *Plan, error) {
	s, plan, _, err := CheckClock(store, spoolDir, e, wallOnly(now))
	return s, plan, err
}

// SpoolLockWait is how long a check waits for the fetcher to release the spool (U-C9).
const SpoolLockWait = 30 * time.Second

// MaxManifest caps a release manifest whatever its signed length says (security review 2026-12: a stolen targets
// key could name a manifest of gigabytes).
const MaxManifest = 64 << 10

// wallOnly is a clock with a wall reading alone (no boot clock): Check's time, as given.
type wallOnly time.Time

func (w wallOnly) Now() time.Time    { return time.Time(w) }
func (wallOnly) Boot() time.Duration { return 0 }
func (wallOnly) BootID() string      { return "" }

// CheckClock is Check on the updater's trusted time (trustedNow) rather than the wall clock as found; it returns that
// time, which update-status.json reports. A good refresh moves the anchor to it.
func CheckClock(store Store, spoolDir string, e Edge, c clock.Clock) (*State, *Plan, time.Time, error) {
	release, err := flock.LockWithin(spoolDir+".lock", SpoolLockWait)
	if errors.Is(err, flock.ErrHeld) {
		return nil, nil, c.Now(), fmt.Errorf("update_spool_locked: the fetcher has held the spool's lock for more "+
			"than %s; nothing was checked. Look at the fetcher (relikey-fetch): a hung fetcher holds it", SpoolLockWait)
	}
	if err != nil {
		return nil, nil, c.Now(), fmt.Errorf("the spool's lock: %w", err)
	}
	defer release()
	s, root, err := store.Load()
	if err != nil {
		return nil, nil, c.Now(), err
	}
	now, note := trustedNow(s.Anchor, c)
	s.ClockNote = note
	s, plan, err := check(store, s, root, spoolDir, e, now, TimeAnchor{Wall: now, BootID: c.BootID(), Boot: c.Boot()})
	return s, plan, now, err
}

func check(store Store, s *State, root []byte, spoolDir string, e Edge, now time.Time, anchor TimeAnchor) (*State, *Plan, error) {
	set, err := tuf.ReadSpool(spoolDir, s.RootVersion, tuf.DefaultLimits)
	if err != nil {
		return s, nil, err
	}
	v, err := tuf.Verify(root, s.TUF, set, now)
	if err != nil {
		return s, nil, err
	}
	if err := apply(s, v, set.Targets, now, e.Profile); err != nil {
		return s, nil, err
	}
	if v.RootVersion != s.RootVersion { // saved with the state below, in one write (RT-8)
		s.Root, s.RootVersion = bytes.Clone(v.Root), v.RootVersion
	}
	plan := choose(s, v, e, func(name string, max int64) ([]byte, error) { return tuf.ReadTarget(spoolDir, name, max) })
	s.Anchor = anchor // a good refresh: later checks act no earlier than this
	return s, plan, store.Save(s)
}

// apply records a verified refresh in the state: TUF versions, the hash of the targets metadata, the floor and
// revocations (decision 0029 point 5).
func apply(s *State, v *tuf.Verified, targets []byte, now time.Time, profile string) error {
	floor, revs, err := vendorFields(v.TargetsSigned)
	if err != nil {
		return err
	}
	// last_good_refresh moves only with a new timestamp: the same spool read again is no refresh (security review 2026-12:
	// a fetcher that died kept the status at "refreshed now" until the timestamp expired)
	if v.State.Timestamp != s.TUF.Timestamp || s.LastGoodRefresh.IsZero() {
		s.LastGoodRefresh = now
	}
	s.TUF = v.State
	h := sha256.Sum256(targets)
	s.TargetsHash = hex.EncodeToString(h[:])
	s.TimestampExpires = v.TimestampExpires
	// the floor never goes down by the targets key; when root rotates the targets key it resets to the installed
	// serial, so a stolen targets key that raised it cannot freeze the edge for good. It resets to the last release
	// whose gate passed, not to one installed and held (security review 2026-12).
	rotated := slices.Contains(v.RootRotatedKeys, tuf.RoleTargets)
	if rotated {
		s.Floor = s.LastPassed.Serial
		// revocations signed by the rotated-out key go with it unless the new targets lists them again, as the floor
		// does (decision 0032 point 5, security review 2026-12 D7)
		s.Revoked = nil
	}
	// A floor must name a serial that is a target of this edge's profile: a floor above every signed release would be
	// a freeze in all but name, so it is not taken (decision 0032 point 2, security review 2026-12 D4).
	s.FloorNote = ""
	if floor > s.Floor {
		if floorNamesTarget(v, profile, floor) {
			s.Floor = floor
		} else {
			s.FloorNote = fmt.Sprintf("the targets metadata names floor %d, which is no %s target: not taken; the floor "+
				"stays %d", floor, profile, s.Floor)
		}
	}
	for _, r := range revs {
		if !s.revoked(r.Serial) {
			s.Revoked = append(s.Revoked, r)
		}
	}
	if len(s.Revoked) > MaxRevoked { // bounded: the highest serials are kept, the oldest go first
		slices.SortFunc(s.Revoked, func(a, b Revocation) int { return int(a.Serial - b.Serial) })
		s.Revoked = s.Revoked[len(s.Revoked)-MaxRevoked:]
	}
	return nil
}

// MaxRevoked bounds the revocations the state keeps (decision 0032 point 5).
const MaxRevoked = 256

// floorNamesTarget says whether serial is the serial of a target of profile in the verified metadata.
func floorNamesTarget(v *tuf.Verified, profile string, serial int64) bool {
	for _, t := range v.Targets {
		if p, _ := t.Custom["profile"].(string); p == profile {
			if n, _ := t.Custom["serial"].(int64); n == serial {
				return true
			}
		}
	}
	return false
}

// vendorFields reads the targets role's "relikey" member: {"floor": N, "revocations": [{"serial", "replacement",
// "reason"}]}. Both are optional; when present they are checked, and a malformed member refuses the refresh.
func vendorFields(signed map[string]any) (int64, []Revocation, error) {
	raw, present := signed["relikey"]
	if !present {
		return 0, nil, nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return 0, nil, errors.New("targets: the relikey member is not an object")
	}
	for k := range m {
		if k != "floor" && k != "revocations" {
			return 0, nil, fmt.Errorf("targets: relikey.%s is not a member this updater knows", k)
		}
	}
	var floor int64
	if f, present := m["floor"]; present {
		if floor, ok = f.(int64); !ok || floor < 0 {
			return 0, nil, fmt.Errorf("targets: relikey.floor %v: a non-negative integer is required", f)
		}
	}
	var revs []Revocation
	if l, present := m["revocations"]; present {
		items, ok := l.([]any)
		if !ok || len(items) > 256 {
			return 0, nil, errors.New("targets: relikey.revocations: a list of at most 256 is required")
		}
		for _, it := range items {
			o, ok := it.(map[string]any)
			if !ok {
				return 0, nil, errors.New("targets: relikey.revocations: each is an object")
			}
			var r Revocation
			var ok1, ok2, ok3 bool
			r.Serial, ok1 = o["serial"].(int64)
			r.Replacement, ok2 = o["replacement"].(int64)
			r.Reason, ok3 = o["reason"].(string)
			if !ok1 || !ok2 || !ok3 || len(o) != 3 || r.Serial < 1 || r.Replacement <= r.Serial || len(r.Reason) > 500 {
				return 0, nil, fmt.Errorf("targets: relikey.revocations: %v: serial, a higher replacement and a reason", o)
			}
			revs = append(revs, r)
		}
	}
	return floor, revs, nil
}

// choose takes the newest valid target of the edge's profile above the installed serial. The fetcher's spool decides
// nothing: it can only withhold, because every candidate comes from the verified targets metadata.
func choose(s *State, v *tuf.Verified, e Edge, read func(name string, max int64) ([]byte, error)) *Plan {
	p := &Plan{}
	var cands []Release
	names := make([]string, 0, len(v.Targets))
	for n := range v.Targets {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		r, err := releaseOf(v.Targets[n])
		if err != nil {
			if prof, _ := v.Targets[n].Custom["profile"].(string); prof == e.Profile {
				p.Refused = append(p.Refused, Refusal{Name: n, Reason: err.Error()})
			}
			continue
		}
		if r.Profile != e.Profile {
			continue
		}
		switch {
		case r.Serial <= s.Installed.Serial:
			continue // older or installed: not a refusal, just not new
		case r.Serial < s.Floor:
			// above what runs (after a below-floor rollback) but under the vendor's own floor: known not to be safe
			p.Refused = append(p.Refused, Refusal{n, r.Serial, fmt.Sprintf("below the floor (%d)", s.Floor)})
		case s.revoked(r.Serial):
			p.Refused = append(p.Refused, Refusal{n, r.Serial, "revoked by the vendor"})
		case r.MinUpdater != "" && (!versionRe.MatchString(e.UpdaterVersion) || compareVersions(r.MinUpdater, e.UpdaterVersion) > 0):
			// security review 2026-12: min_updater was read and never compared
			p.Refused = append(p.Refused, Refusal{n, r.Serial, fmt.Sprintf("needs updater %s or later; this one is %q",
				r.MinUpdater, e.UpdaterVersion)})
		case r.target.Length > MaxManifest:
			p.Refused = append(p.Refused, Refusal{n, r.Serial, fmt.Sprintf("its manifest is %d bytes, more than the %d "+
				"a manifest may be", r.target.Length, MaxManifest)})
		case e.CoreVersion != "" && versionRe.MatchString(e.CoreVersion) && compareVersions(r.RequiresCore, e.CoreVersion) > 0:
			p.Refused = append(p.Refused, Refusal{n, r.Serial, fmt.Sprintf("requires core %s; this edge reaches %s", r.RequiresCore, e.CoreVersion)})
		case e.CoreVersion == "" || !versionRe.MatchString(e.CoreVersion):
			p.Refused = append(p.Refused, Refusal{n, r.Serial, "the core's version is unknown, so requires_core cannot be checked"})
		default:
			cands = append(cands, r)
		}
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].Serial > cands[j].Serial })
	// Only the newest eligible release (0029 point 7): when its manifest is missing or does not match the signed
	// hash, nothing is planned. Falling back to the next older one would let the fetcher, which writes the spool,
	// choose among signed releases by withholding the newest (security review 2026-12).
	if len(cands) > 0 {
		r := cands[0]
		b, err := read(r.Name, r.target.Length)
		if err == nil {
			err = r.target.Check(b)
		}
		var m Manifest
		if err == nil {
			m, err = parseManifest(b, r)
		}
		if err != nil {
			p.Withheld = true
			p.Refused = append(p.Refused, Refusal{r.Name, r.Serial, err.Error() + "; the newest release's manifest is " +
				"needed, so nothing is planned until the fetcher brings it (update_manifest_withheld)"})
			return p
		}
		p.Release, p.Manifest, p.raw = &r, &m, b
	}
	if s.FloorNote != "" {
		p.Refused = append(p.Refused, Refusal{Name: "floor", Reason: s.FloorNote})
	}
	return p
}
