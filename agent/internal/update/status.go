// SPDX-License-Identifier: EUPL-1.2

package update

import (
	"encoding/json"
	"time"
)

// StatusSchema names update-status.json's format.
const StatusSchema = "relikey-update-status-v1"

// Status is update-status.json: what the agent reads and carries in its signed fleet report (decision 0029 point 7,
// the state and report; point 9, the hash of the trusted targets metadata).
type Status struct {
	Schema           string    `json:"schema"`
	At               time.Time `json:"at"`
	RootVersion      int64     `json:"root_version"`
	TimestampVersion int64     `json:"timestamp_version"`
	SnapshotVersion  int64     `json:"snapshot_version"`
	TargetsVersion   int64     `json:"targets_version"`
	TargetsHash      string    `json:"targets_hash,omitempty"`
	TimestampExpires time.Time `json:"timestamp_expires,omitzero"`
	LastGoodRefresh  time.Time `json:"last_good_refresh,omitzero"`
	Stale            bool      `json:"stale"`
	StaleReason      string    `json:"stale_reason,omitempty"`
	ClockNote        string    `json:"clock_note,omitempty"` // the check's time is not the wall clock, and why (U-C5)
	InstalledSerial  int64     `json:"installed_serial"`
	InstalledVersion string    `json:"installed_version"`
	RunningSerial    int64     `json:"running_serial"` // 0: not known to run (a switch that failed part way)
	Floor            int64     `json:"floor"`
	LastPassedSerial int64     `json:"last_passed_serial"`
	PendingSerial    int64     `json:"pending_serial,omitempty"`
	PendingStep      Step      `json:"pending_step,omitempty"`
	AvailableSerial  int64     `json:"available_serial,omitempty"`
	RejectedSerials  []int64   `json:"rejected_serials,omitempty"`
	LastEvent        string    `json:"last_event,omitempty"`
}

// StatusOf builds the report from the state, the latest plan (nil when the refresh failed) and the refresh's error.
func StatusOf(s *State, plan *Plan, refreshErr error, now time.Time) Status {
	st := Status{Schema: StatusSchema, At: now, RootVersion: s.RootVersion, TimestampVersion: s.TUF.Timestamp,
		SnapshotVersion: s.TUF.Snapshot, TargetsVersion: s.TUF.Targets, TargetsHash: s.TargetsHash,
		TimestampExpires: s.TimestampExpires, LastGoodRefresh: s.LastGoodRefresh, InstalledSerial: s.Installed.Serial,
		InstalledVersion: s.Installed.Version, RunningSerial: s.Running.Serial, Floor: s.Floor,
		LastPassedSerial: s.LastPassed.Serial,
		ClockNote:        s.ClockNote}
	if refreshErr != nil {
		st.Stale, st.StaleReason = true, refreshErr.Error()
	} else if !s.TimestampExpires.IsZero() && now.After(s.TimestampExpires) {
		st.Stale, st.StaleReason = true, "the trusted timestamp has expired"
	}
	if s.Pending != nil {
		st.PendingSerial, st.PendingStep = s.Pending.Serial, s.Pending.Step
	}
	if plan != nil && plan.Release != nil {
		st.AvailableSerial = plan.Release.Serial
	}
	for _, r := range s.Rejected {
		st.RejectedSerials = append(st.RejectedSerials, r.Serial)
	}
	if s.Last != nil {
		st.LastEvent = s.Last.Event
	}
	return st
}

// WriteStatus writes update-status.json atomically, readable by the agent.
func WriteStatus(path string, st Status) error {
	b, err := json.MarshalIndent(st, "", " ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(b, '\n'), 0o644)
}
