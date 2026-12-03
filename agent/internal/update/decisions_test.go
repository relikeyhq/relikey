// SPDX-License-Identifier: EUPL-1.2

package update

import (
	"strings"
	"testing"

	"relikey/agent/internal/tuf"
)

// Decision 0032 point 1 (security review 2026-12 D3): a gate the desk did not confirm holds the new release; it never rolls back.
func TestADeskUnconfirmedGateHoldsAndNeverRollsBack(t *testing.T) {
	store, s := begin(t, nil, 0)
	f := &fake{fail: map[string]int{"gate 5": 1}, errs: map[string]error{"gate 5": ErrDeskUnconfirmed}}
	if err := Run(store, s, f, fixedNow); err == nil || !strings.Contains(err.Error(), "not rolled back") {
		t.Fatalf("err = %v", err)
	}
	saved, _, _ := store.Load()
	if saved.Installed.Serial != 5 || saved.Running.Serial != 5 || saved.LastPassed.Serial != 4 ||
		saved.Last.Event != "update_gate_desk_unconfirmed" {
		t.Fatalf("state %+v", saved)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "restore") {
			t.Fatal("rolled back for the desk's silence")
		}
	}
}

// Decision 0032 point 2 (security review 2026-12 D4): a switch that never started the new release switches back to the one that
// ran, images only, even at the floor and with rollback: none.
func TestASwitchThatNeverStartedSwitchesBackWhateverTheFloor(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mod   func(*release)
		floor int64
	}{{"at the floor", nil, 5}, {"rollback none", func(r *release) { r.rollback = RollbackNone }, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			store, s := begin(t, tc.mod, tc.floor)
			f := &fake{fail: map[string]int{"switch 5": 1}, errs: map[string]error{"switch 5": ErrNotStarted}}
			if err := Run(store, s, f, fixedNow); err == nil || !strings.Contains(err.Error(), "switched back to serial 4") {
				t.Fatalf("err = %v", err)
			}
			saved, _, _ := store.Load()
			if saved.Installed.Serial != 4 || saved.Running.Serial != 4 || saved.Last.Event != "update_switch_failed_reverted" {
				t.Fatalf("state %+v", saved)
			}
			if got := f.calls[len(f.calls)-1]; got != "switch 4" {
				t.Fatalf("last call %s, want the switch back to 4", got)
			}
			for _, c := range f.calls {
				if strings.HasPrefix(c, "restore") {
					t.Fatal("state was restored after a switch that wrote nothing")
				}
			}
		})
	}
}

// Decision 0032 point 2: a switch that failed part way is held with nothing known to run.
func TestASwitchThatFailedPartWayIsHeldUnknownRunning(t *testing.T) {
	store, s := begin(t, nil, 5)
	f := &fake{fail: map[string]int{"switch 5": 1}}
	if err := Run(store, s, f, fixedNow); err == nil {
		t.Fatal("no error")
	}
	saved, _, _ := store.Load()
	if saved.Running.Serial != 0 || saved.Last.Step != StepHeld {
		t.Fatalf("state %+v", saved)
	}
	if st := StatusOf(saved, nil, nil, now); st.RunningSerial != 0 || st.InstalledSerial != 5 {
		t.Fatalf("status %+v", st)
	}
}

// Decision 0032 point 2: a floor that names no target of this profile is not taken.
func TestAFloorNamingNoTargetIsNotTaken(t *testing.T) {
	r, store, sp := setup(t)
	r.releases = []release{rel(5, "compose")}
	r.vendor = map[string]any{"floor": int64(1 << 40)}
	r.spool(sp)
	s, plan, err := Check(store, sp, edge, now)
	must(t, err)
	if s.Floor != 4 || plan.Release == nil {
		t.Fatalf("floor %d, plan %+v", s.Floor, plan.Release)
	}
	if len(plan.Refused) != 1 || plan.Refused[0].Name != "floor" {
		t.Fatalf("refused %+v", plan.Refused)
	}
}

// Decision 0032 point 5 (security review 2026-12 D7): a rotated-out targets key's revocations go with it; the list is capped.
func TestRevocationsGoWithARotatedTargetsKeyAndAreCapped(t *testing.T) {
	s := &State{Revoked: []Revocation{{Serial: 7, Replacement: 8}}, LastPassed: Installed{Serial: 4}}
	v := &tuf.Verified{RootRotatedKeys: []string{tuf.RoleTargets}, TargetsSigned: map[string]any{}}
	must(t, apply(s, v, []byte("{}"), now, "compose"))
	if len(s.Revoked) != 0 {
		t.Fatalf("revocations of the rotated-out key kept: %+v", s.Revoked)
	}
	for i := range MaxRevoked + 10 {
		s.Revoked = append(s.Revoked, Revocation{Serial: int64(10 + i), Replacement: int64(11 + i)})
	}
	must(t, apply(s, &tuf.Verified{TargetsSigned: map[string]any{}}, []byte("{}"), now, "compose"))
	if len(s.Revoked) != MaxRevoked || s.Revoked[0].Serial != 20 {
		t.Fatalf("%d revocations kept, the first %d", len(s.Revoked), s.Revoked[0].Serial)
	}
}
