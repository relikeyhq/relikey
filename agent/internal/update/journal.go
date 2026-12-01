// SPDX-License-Identifier: EUPL-1.2

package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Step is where an install stands (decision 0029 point 7). The journal records the step reached before the next one's
// work starts, so a crash resumes by doing that work again: every profile action must be safe to repeat.
type Step string

const (
	StepFetched     Step = "fetched"     // chosen and its manifest checked; nothing pulled yet
	StepVerified    Step = "verified"    // every artefact pulled and hashed; nothing changed on the edge yet
	StepSnapshotted Step = "snapshotted" // the agent's state and the bastion's volume copied
	StepSwitched    Step = "switched"    // the new release runs; its gate has not passed yet
	StepGated       Step = "gated"       // the gate passed
	StepCommitted   Step = "committed"   // installed: the new release is what runs and the last that passed
	StepRestoring   Step = "restoring"   // the gate failed: switching back to the last release that passed
	StepRolledBack  Step = "rolled_back" // back on the last release that passed, its state restored
	StepHeld        Step = "held"        // the gate failed and no automatic way back: the new release stays, alarmed
	StepAborted     Step = "aborted"     // stopped before anything changed on the edge
)

// Journal is one install.
type Journal struct {
	Name     string          `json:"name"`
	Serial   int64           `json:"serial"`
	Version  string          `json:"version"`
	Rollback string          `json:"rollback"`
	Manifest json.RawMessage `json:"manifest"`
	Step     Step            `json:"step"`
	Snapshot string          `json:"snapshot,omitempty"`
	Started  time.Time       `json:"started"`
	Updated  time.Time       `json:"updated"`
	Event    string          `json:"event,omitempty"` // for the evidence chain and alarms (update_gate_failed_at_floor, ...)
	Error    string          `json:"error,omitempty"`
}

// Profile is what an install does on one kind of edge. Each method must be safe to call again after a crash part way
// through it.
type Profile interface {
	// Pull fetches every artefact the manifest names and checks each against its digest. Nothing on the edge changes.
	Pull(m Manifest) error
	// Snapshot copies the state a failed gate restores (the agent's state directory, the bastion's volume) under id.
	Snapshot(id string) error
	// Switch makes the manifest's release the one that runs.
	Switch(m Manifest) error
	// Gate checks the release that now runs is available (decision 0029 point 8): it started, loaded and applied its
	// state and held bundle, passed its offline self-tests, and applied a fresh bundle when the desk is reachable.
	Gate(m Manifest) error
	// Restore switches back to previous and puts back the state copied under id.
	Restore(id string, previous Manifest) error
}

// Begin starts an install of plan's release; it refuses while another install is pending.
func Begin(store Store, s *State, plan *Plan, now time.Time) error {
	if s.Pending != nil {
		return fmt.Errorf("an install of serial %d is pending at step %s: run relikey-update resume", s.Pending.Serial, s.Pending.Step)
	}
	if plan == nil || plan.Release == nil {
		return errors.New("there is no release to install")
	}
	r := plan.Release
	if r.Serial <= s.Installed.Serial || s.revoked(r.Serial) {
		return fmt.Errorf("serial %d is not installable here (installed %d)", r.Serial, s.Installed.Serial)
	}
	s.Pending = &Journal{Name: r.Name, Serial: r.Serial, Version: r.Version, Rollback: r.Rollback,
		Manifest: json.RawMessage(plan.raw), Step: StepFetched, Started: now, Updated: now}
	return store.Save(s)
}

// Run carries the pending install to its end from wherever it stands, saving the journal before each step's work.
// It returns nil when the install committed, and an error that says what happened otherwise; either way the state
// says where the edge stands.
func Run(store Store, s *State, p Profile, now func() time.Time) error {
	j := s.Pending
	if j == nil {
		return errors.New("no install is pending")
	}
	var m Manifest
	if err := json.Unmarshal(j.Manifest, &m); err != nil {
		return fmt.Errorf("the pending install's manifest: %w", err)
	}
	to := func(step Step) error {
		j.Step, j.Updated = step, now()
		return store.Save(s)
	}
	end := func(step Step, event string, cause error) error {
		j.Step, j.Updated, j.Event = step, now(), event
		if cause != nil {
			j.Error = cause.Error()
		}
		s.Last, s.Pending = j, nil
		if err := store.Save(s); err != nil {
			return err
		}
		return cause
	}
	for {
		switch j.Step {
		case StepFetched:
			if err := p.Pull(m); err != nil {
				return end(StepAborted, "update_aborted", fmt.Errorf("pulling serial %d: %w (nothing changed on the edge)", j.Serial, err))
			}
			if err := to(StepVerified); err != nil {
				return err
			}
		case StepVerified:
			if j.Rollback == RollbackSnapshot {
				j.Snapshot = fmt.Sprintf("serial-%d-from-%d", j.Serial, s.Installed.Serial)
				if err := p.Snapshot(j.Snapshot); err != nil {
					return end(StepAborted, "update_aborted", fmt.Errorf("the snapshot before serial %d: %w (nothing changed on the edge)", j.Serial, err))
				}
			}
			if err := to(StepSnapshotted); err != nil {
				return err
			}
		case StepSnapshotted:
			if err := p.Switch(m); err != nil {
				return failed(store, s, p, now, fmt.Errorf("switching to serial %d: %w", j.Serial, err))
			}
			if err := to(StepSwitched); err != nil {
				return err
			}
		case StepSwitched:
			if err := p.Gate(m); err != nil {
				return failed(store, s, p, now, fmt.Errorf("the gate of serial %d: %w", j.Serial, err))
			}
			if err := to(StepGated); err != nil {
				return err
			}
		case StepGated:
			in := Installed{Serial: j.Serial, Version: j.Version, Manifest: j.Manifest}
			s.Installed, s.LastPassed = in, in
			return end(StepCommitted, "update_installed", nil)
		case StepRestoring:
			return restore(store, s, p, now)
		default:
			return fmt.Errorf("the pending install stands at an unknown step %q", j.Step)
		}
	}
}

// failed decides the way back after a failed switch or gate (decision 0029 point 5): back to the last release that
// passed when it is at or above the floor and the target allows a rollback; otherwise the new release stays and the
// failure is held for the operator.
func failed(store Store, s *State, p Profile, now func() time.Time, cause error) error {
	j := s.Pending
	hold := func(event, why string) error {
		j.Step, j.Updated, j.Event, j.Error = StepHeld, now(), event, cause.Error()+"; "+why
		in := Installed{Serial: j.Serial, Version: j.Version, Manifest: j.Manifest}
		s.Installed = in // what runs now; LastPassed stays the release that passed
		s.Last, s.Pending = j, nil
		if err := store.Save(s); err != nil {
			return err
		}
		return fmt.Errorf("%s: %s", cause, why)
	}
	switch {
	case j.Rollback == RollbackNone:
		return hold("update_gate_failed_no_rollback", "the release is marked rollback: none, so it stays; the site operator decides")
	case s.LastPassed.Serial < s.Floor:
		return hold("update_gate_failed_at_floor", fmt.Sprintf("the last release that passed (serial %d) is below the floor (%d), so the "+
			"new release stays; going below needs the root's signature or relikey-update rollback --below-floor", s.LastPassed.Serial, s.Floor))
	case len(s.LastPassed.Manifest) == 0:
		return hold("update_gate_failed_no_previous", "the last release that passed has no manifest on record, so there is nothing to switch back to")
	}
	j.Error = cause.Error()
	j.Step, j.Updated = StepRestoring, now()
	if err := store.Save(s); err != nil {
		return err
	}
	return restore(store, s, p, now)
}

// restore switches back to the last release that passed and puts back its state; safe to resume.
func restore(store Store, s *State, p Profile, now func() time.Time) error {
	j := s.Pending
	var prev Manifest
	if err := json.Unmarshal(s.LastPassed.Manifest, &prev); err != nil {
		return fmt.Errorf("the last release that passed: its manifest: %w", err)
	}
	if err := p.Restore(j.Snapshot, prev); err != nil {
		// stays at restoring: the next resume tries again; the edge may be down, so it is said loudly
		return fmt.Errorf("restoring serial %d after a failed install of %d: %w; run relikey-update resume, and if it fails "+
			"again restore by hand (docs: the updater's runbook)", s.LastPassed.Serial, j.Serial, err)
	}
	cause := j.Error
	s.Installed = s.LastPassed
	s.reject(j.Serial, cause, now())
	j.Step, j.Updated, j.Event = StepRolledBack, now(), "update_rolled_back"
	s.Last, s.Pending = j, nil
	if err := store.Save(s); err != nil {
		return err
	}
	return fmt.Errorf("%s; rolled back to serial %d", cause, s.Installed.Serial)
}
