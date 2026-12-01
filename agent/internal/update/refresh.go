// SPDX-License-Identifier: EUPL-1.2

package update

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"relikey/agent/internal/flock"
	"relikey/agent/internal/tuf"
)

// Edge is what the privileged unit knows of its own edge when it chooses a release.
type Edge struct {
	Profile     string // compose or hosted
	CoreVersion string // the ReliKey core this edge reaches; a target that requires a newer one is refused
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
	raw      []byte
}

// Check reads the fetcher's spool under its lock, verifies it from the trusted root, records what the refresh
// carries (the newer root, the TUF versions, the floor, revocations) and chooses the release to install. The state is
// saved before it returns: what was trusted once is never taken back by a later, older refresh. An expired refresh
// returns an error wrapping tuf.ErrExpired; the installed release keeps running (decision 0029 point 6).
func Check(store Store, spoolDir string, e Edge, now time.Time) (*State, *Plan, error) {
	release, err := flock.Lock(spoolDir + ".lock")
	if err != nil {
		return nil, nil, fmt.Errorf("the spool's lock: %w", err)
	}
	defer release()
	s, root, err := store.Load()
	if err != nil {
		return nil, nil, err
	}
	set, err := tuf.ReadSpool(spoolDir, s.RootVersion, tuf.DefaultLimits)
	if err != nil {
		return s, nil, err
	}
	v, err := tuf.Verify(root, s.TUF, set, now)
	if err != nil {
		return s, nil, err
	}
	if err := apply(s, v, set.Targets, now); err != nil {
		return s, nil, err
	}
	if v.RootVersion != s.RootVersion {
		if err := store.SaveRoot(v.Root); err != nil {
			return s, nil, err
		}
		s.RootVersion = v.RootVersion
	}
	plan := choose(s, v, e, func(name string, max int64) ([]byte, error) { return tuf.ReadTarget(spoolDir, name, max) })
	return s, plan, store.Save(s)
}

// apply records a verified refresh in the state: TUF versions, the hash of the targets metadata, the floor and
// revocations (decision 0029 point 5).
func apply(s *State, v *tuf.Verified, targets []byte, now time.Time) error {
	floor, revs, err := vendorFields(v.TargetsSigned)
	if err != nil {
		return err
	}
	s.TUF = v.State
	h := sha256.Sum256(targets)
	s.TargetsHash = hex.EncodeToString(h[:])
	s.TimestampExpires = v.TimestampExpires
	s.LastGoodRefresh = now
	// the floor never goes down by the targets key; when root rotates the targets key it resets to the installed
	// serial, so a stolen targets key that raised it cannot freeze the edge for good
	if slices.Contains(v.RootRotatedKeys, tuf.RoleTargets) {
		s.Floor = s.Installed.Serial
	}
	s.Floor = max(s.Floor, floor)
	for _, r := range revs {
		if !s.revoked(r.Serial) {
			s.Revoked = append(s.Revoked, r)
		}
	}
	return nil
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
		case s.revoked(r.Serial):
			p.Refused = append(p.Refused, Refusal{n, r.Serial, "revoked by the vendor"})
		case e.CoreVersion != "" && versionRe.MatchString(e.CoreVersion) && compareVersions(r.RequiresCore, e.CoreVersion) > 0:
			p.Refused = append(p.Refused, Refusal{n, r.Serial, fmt.Sprintf("requires core %s; this edge reaches %s", r.RequiresCore, e.CoreVersion)})
		case e.CoreVersion == "" || !versionRe.MatchString(e.CoreVersion):
			p.Refused = append(p.Refused, Refusal{n, r.Serial, "the core's version is unknown, so requires_core cannot be checked"})
		default:
			cands = append(cands, r)
		}
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].Serial > cands[j].Serial })
	for _, r := range cands {
		b, err := read(r.Name, r.target.Length)
		if err == nil {
			err = r.target.Check(b)
		}
		var m Manifest
		if err == nil {
			m, err = parseManifest(b, r)
		}
		if err != nil {
			p.Refused = append(p.Refused, Refusal{r.Name, r.Serial, err.Error()})
			continue
		}
		p.Release, p.Manifest, p.raw = &r, &m, b
		break
	}
	return p
}
