// SPDX-License-Identifier: EUPL-1.2

package update

import (
	"errors"
	"strings"
	"testing"
	"time"

	"relikey/agent/internal/clock"
	"relikey/agent/internal/tuf"
)

// security review 2026-12: the updater acted on the wall clock as it found it, so a clock set back made expired
// metadata pass again.
func TestAClockSetBackDoesNotReviveExpiredMetadata(t *testing.T) {
	r, store, sp := setup(t)
	r.releases = []release{rel(5, "compose")}
	r.spool(sp)
	if _, _, _, err := CheckClock(store, sp, edge, &clock.Fake{Wall: now, Up: time.Hour, ID: "b1"}); err != nil {
		t.Fatal(err)
	}
	// three days later in the same boot, the wall clock set back to the moment of the good refresh
	s, plan, at, err := CheckClock(store, sp, edge, &clock.Fake{Wall: now, Up: 73 * time.Hour, ID: "b1"})
	if !errors.Is(err, tuf.ErrExpired) || plan != nil {
		t.Fatalf("a clock set back passed expired metadata: err %v plan %v", err, plan)
	}
	if !at.Equal(now.Add(72*time.Hour)) || !strings.Contains(s.ClockNote, "behind") {
		t.Fatalf("time %v, note %q", at, s.ClockNote)
	}
	if st := StatusOf(s, plan, err, at); !st.Stale || st.ClockNote == "" {
		t.Fatalf("status %+v", st)
	}
}

func TestAClockSetForwardDoesNotMoveTheAnchor(t *testing.T) {
	r, store, sp := setup(t)
	r.releases = []release{rel(5, "compose")}
	r.spool(sp)
	if _, _, _, err := CheckClock(store, sp, edge, &clock.Fake{Wall: now, Up: time.Hour, ID: "b1"}); err != nil {
		t.Fatal(err)
	}
	s, _, at, err := CheckClock(store, sp, edge, &clock.Fake{Wall: now.Add(72 * time.Hour), Up: time.Hour + time.Minute, ID: "b1"})
	if err != nil || !at.Equal(now.Add(time.Minute)) || !strings.Contains(s.ClockNote, "ahead") {
		t.Fatalf("err %v time %v note %q", err, at, s.ClockNote)
	}
	if s.Anchor.Wall.After(now.Add(time.Hour)) {
		t.Fatalf("the anchor moved ahead with the clock: %v", s.Anchor.Wall)
	}
}

func TestAfterARebootTimeIsNoEarlierThanTheLastGoodRefresh(t *testing.T) {
	a := TimeAnchor{Wall: now, BootID: "b1", Boot: time.Hour}
	at, note := trustedNow(a, &clock.Fake{Wall: now.Add(-24 * time.Hour), Up: time.Minute, ID: "b2"})
	if !at.Equal(now) || !strings.Contains(note, "before the last good refresh") {
		t.Fatalf("time %v note %q", at, note)
	}
	if at, note := trustedNow(a, &clock.Fake{Wall: now.Add(time.Hour), Up: time.Minute, ID: "b2"}); !at.Equal(now.Add(time.Hour)) || note != "" {
		t.Fatalf("a later wall clock after a reboot: %v %q", at, note)
	}
	if at, note := trustedNow(TimeAnchor{}, &clock.Fake{Wall: now}); !at.Equal(now) || note != "" {
		t.Fatalf("no anchor yet: %v %q", at, note)
	}
}

// security review 2026-12: init trusted whatever root file it was given.
func TestTheFirstRootMustMatchItsPin(t *testing.T) {
	root := []byte(`{"signed":{}}`)
	if err := CheckRootPin(root, "0000"); err == nil || !strings.Contains(err.Error(), "not the pinned") {
		t.Fatalf("a root that does not match its pin: %v", err)
	}
	if err := CheckRootPin(root, ""); err == nil {
		t.Fatal("no pin given was accepted")
	}
	if err := CheckRootPin(root, strings.ToUpper(rootPinOf(root))); err != nil {
		t.Fatal(err)
	}
}
