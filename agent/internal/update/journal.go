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
	// Snapshot copies what a failed gate restores (the agent's configuration, the bastion's volume) under id, and the
	// agent's state directory beside it for recovery by hand only.
	Snapshot(id string) error
	// Switch makes the manifest's release the one that runs. An error wrapping ErrNotStarted says the new release never
	// started and wrote nothing (no migration ran): the updater then switches back to the release that ran, images
	// only, whatever the floor (decision 0032 point 2). Switch on the previous manifest is that switch back.
	Switch(m Manifest) error
	// Gate checks the release that now runs is available (decision 0029 point 8): it started, loaded and applied its
	// state and held bundle, passed its offline self-tests, and applied a fresh bundle when the desk is reachable. A
	// failure of the last check alone wraps ErrDeskUnconfirmed: the updater holds the release and alarms, never rolls
	// back for it (decision 0032 point 1); every other failure is local and may roll back.
	Gate(m Manifest) error
	// Restore switches back to previous and puts back the release-shaped part copied under id (decision 0029 point 7,
	// amended 2026-12-01 and 2026-12-03): the agent's configuration, and the bastion's volume only when the target
	// changed its schema. It never writes the agent's state directory, where everything only grows or is made again
	// (floors, the event chain head, undelivered removals and incidents, unlock lockouts and used nonces, the agent's
	// own accounts, the activation): so nothing is rewound and a promotion survives a rollback.
	Restore(id string, previous Manifest) error
}

// ErrDeskUnconfirmed marks a gate failure that is the desk's, not the release's: reachable, but no fresh bundle applied
// in time. The core or the uplink can cause it, so it never rolls back (decision 0032 point 1, security review 2026-12 D3).
var ErrDeskUnconfirmed = errors.New("the desk answered but no fresh bundle was applied within the gate's window")

// ErrNotStarted marks a switch that failed before the new release started or wrote anything (decision 0032 point 2).
var ErrNotStarted = errors.New("the new release did not start and wrote nothing")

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
	// Before anything changes on the edge, a pending install is checked again (security review 2026-12): a journal
	// parked at fetched, verified or snapshotted may resume days later into a release revoked or put under the floor
	// since, or one named by metadata that has expired.
	if j.Step == StepFetched || j.Step == StepVerified || j.Step == StepSnapshotted {
		switch {
		case s.revoked(j.Serial):
			return end(StepAborted, "update_aborted_revoked", fmt.Errorf("serial %d was revoked by the vendor after the "+
				"install began (nothing changed on the edge)", j.Serial))
		case j.Serial < s.Floor:
			return end(StepAborted, "update_aborted_below_floor", fmt.Errorf("serial %d is below the floor (%d) raised "+
				"after the install began (nothing changed on the edge)", j.Serial, s.Floor))
		case !s.TimestampExpires.IsZero() && now().After(s.TimestampExpires):
			return end(StepAborted, "update_aborted_stale", fmt.Errorf("the update metadata that named serial %d "+
				"expired at %s: refresh, then install again (nothing changed on the edge)", j.Serial,
				s.TimestampExpires.Format(time.RFC3339)))
		}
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
				if errors.Is(err, ErrNotStarted) {
					return switchBack(store, s, p, now, fmt.Errorf("switching to serial %d: %w", j.Serial, err))
				}
				s.Running = Installed{} // what runs after a switch that failed part way is not known
				return failed(store, s, p, now, fmt.Errorf("switching to serial %d: %w", j.Serial, err))
			}
			s.Running = Installed{Serial: j.Serial, Version: j.Version, Manifest: j.Manifest}
			if err := to(StepSwitched); err != nil {
				return err
			}
		case StepSwitched:
			if err := p.Gate(m); err != nil {
				if errors.Is(err, ErrDeskUnconfirmed) {
					return holdRelease(store, s, now, "update_gate_desk_unconfirmed", fmt.Errorf("the gate of serial %d: "+
						"%w", j.Serial, err), "the desk did not confirm the release, which the core or the uplink can "+
						"cause, so it stays and is not rolled back (decision 0032 point 1); check the edge's pulls and the "+
						"desk, then confirm with relikey-update status")
				}
				return failed(store, s, p, now, fmt.Errorf("the gate of serial %d: %w", j.Serial, err))
			}
			if err := to(StepGated); err != nil {
				return err
			}
		case StepGated:
			in := Installed{Serial: j.Serial, Version: j.Version, Manifest: j.Manifest}
			s.Installed, s.LastPassed, s.Running = in, in, in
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
	hold := func(event, why string) error { return holdRelease(store, s, now, event, cause, why) }
	switch {
	case j.Rollback == RollbackNone:
		return hold("update_gate_failed_no_rollback", "the release is marked rollback: none, so it stays; the site operator decides")
	case s.revoked(s.LastPassed.Serial):
		return hold("update_gate_failed_previous_revoked", fmt.Sprintf("the last release that passed (serial %d) was "+
			"revoked by the vendor, so the new release stays; the updater never installs a revoked serial (security review 2026-12 "+
			"2026-12-01, U-C7)", s.LastPassed.Serial))
	case s.LastPassed.Serial < s.Floor:
		return hold("update_gate_failed_at_floor", fmt.Sprintf("the last release that passed (serial %d) is below the floor (%d), so the "+
			"new release stays; going below needs the site operator: relikey-update rollback --below-floor (decision 0032 "+
			"point 5)", s.LastPassed.Serial, s.Floor))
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

// holdRelease keeps the new release as the installed one and ends the install held for the operator; LastPassed stays
// the release that passed, Running says what is known to run.
func holdRelease(store Store, s *State, now func() time.Time, event string, cause error, why string) error {
	j := s.Pending
	j.Step, j.Updated, j.Event, j.Error = StepHeld, now(), event, cause.Error()+"; "+why
	s.Installed = Installed{Serial: j.Serial, Version: j.Version, Manifest: j.Manifest}
	s.Last, s.Pending = j, nil
	if err := store.Save(s); err != nil {
		return err
	}
	return fmt.Errorf("%s: %s", cause, why)
}

// switchBack returns to the release that ran after a switch that never started the new one (decision 0032 point 2):
// images only, no state restored (nothing was written), whatever the floor or rollback: none say, since the new
// release never ran. Safe to resume: switching to the release that ran again is the same switch.
func switchBack(store Store, s *State, p Profile, now func() time.Time, cause error) error {
	j := s.Pending
	if len(s.Installed.Manifest) == 0 {
		s.Running = Installed{}
		return holdRelease(store, s, now, "update_switch_failed_no_previous", cause, "the release that ran has no "+
			"manifest on record, so there is nothing to switch back to; restore by hand (the updater's runbook)")
	}
	var prev Manifest
	if err := json.Unmarshal(s.Installed.Manifest, &prev); err != nil {
		return fmt.Errorf("the release that ran: its manifest: %w", err)
	}
	if err := p.Switch(prev); err != nil {
		s.Running = Installed{}
		return holdRelease(store, s, now, "update_switch_back_failed", fmt.Errorf("%w; switching back to serial %d: %v",
			cause, s.Installed.Serial, err), "nothing may be running: restore by hand (the updater's runbook)")
	}
	s.Running = s.Installed
	s.reject(j.Serial, cause.Error(), now())
	j.Step, j.Updated, j.Event, j.Error = StepRolledBack, now(), "update_switch_failed_reverted", cause.Error()
	s.Last, s.Pending = j, nil
	if err := store.Save(s); err != nil {
		return err
	}
	return fmt.Errorf("%s; switched back to serial %d, which never stopped being installed", cause, s.Installed.Serial)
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
	s.Installed, s.Running = s.LastPassed, s.LastPassed
	s.reject(j.Serial, cause, now())
	j.Step, j.Updated, j.Event = StepRolledBack, now(), "update_rolled_back"
	s.Last, s.Pending = j, nil
	if err := store.Save(s); err != nil {
		return err
	}
	return fmt.Errorf("%s; rolled back to serial %d", cause, s.Installed.Serial)
}
