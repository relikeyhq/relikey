// SPDX-License-Identifier: EUPL-1.2

package agent

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"relikey/agent/internal/apply"
	"relikey/agent/internal/clock"
	"relikey/agent/internal/kcedge"
	"relikey/agent/internal/state"
	"relikey/agent/internal/unlock"
	"relikey/agent/pkg/events"
)

func skLine(t *testing.T) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(nil)
	var blob []byte
	for _, s := range [][]byte{[]byte(unlock.TypeSKEd25519), pub, []byte("ssh:")} {
		blob = binary.BigEndian.AppendUint32(blob, uint32(len(s)))
		blob = append(blob, s...)
	}
	return unlock.TypeSKEd25519 + " " + base64.StdEncoding.EncodeToString(blob)
}

// seedUnlock turns phoned unlock on for the rig's agent with one live grant and its event, as the commands leave them.
func seedUnlock(t *testing.T, a *Agent, line string, judge func(person, target, role string, minutes int) error) {
	t.Helper()
	dir := t.TempDir()
	a.UnlockDir = dir
	a.UnlockSetup = func(st *unlock.State) (unlock.Params, error) {
		return unlock.Params{Edge: "edge-a", Node: "n1", Targets: map[string]string{"plc": "plc-operator"},
			Secret: func() ([]byte, error) { return make([]byte, 32), nil }}, nil
	}
	a.unlockJudge = func(string) func(person, target, role string, minutes int) error { return judge }
	err := unlock.Update(dir, func(st *unlock.State) error {
		st.Grants = append(st.Grants, unlock.Grant{Account: "unlock-abcdefgh", Person: "op:ann", Target: "plc",
			Role: "plc-operator", Key: line, Nonce: "ABCDEFGHIJKLMNOP", Minutes: 30,
			From: unlock.Mark{Boot: a.Clock.BootID(), Up: a.Clock.Boot()}, GrantedAt: a.Clock.Now()})
		st.Reported = append(st.Reported, kcedge.UnlockGrant{Node: "n1", Nonce: "ABCDEFGHIJKLMNOP", Person: "op:ann",
			Target: "plc", Fingerprint: "SHA256:x", Minutes: 30, Receipt: "ABCDEF",
			GrantedAt: a.Clock.Now().UTC().Format(time.RFC3339)})
		st.Events = append(st.Events, unlock.Event{Kind: "granted", Node: "n1", Person: "op:ann", Target: "plc",
			Nonce: "ABCDEFGHIJKLMNOP", Minutes: 30, At: a.Clock.Now()})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Decision 0030 point 1: a grant the ceiling allows is a visit lease on its own account, holding the person's key and
// the target's role; the commands' events reach the chain through the tick.
func TestAPhonedUnlockGrantReachesWarpgate(t *testing.T) {
	line := skLine(t)
	r := newRigTuned(t, func(a *Agent) { seedUnlock(t, a, line, func(string, string, string, int) error { return nil }) })
	r.eventually("the unlock account holds the person's key and the role", func() bool {
		v, _ := r.wg.Snapshot(apply.Marker)
		_, role := v["unlock-abcdefgh"]["plc-operator"]
		return role && slices.Contains(r.wg.Keys("unlock-abcdefgh"), line)
	})
	if got := r.wg.DescriptionOf("unlock-abcdefgh"); got != apply.Marker+apply.PersonSep+"op:ann" {
		t.Fatalf("the unlock account does not name its person: %q", got)
	}
	r.eventually("the grant's event is in the chain", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return slices.ContainsFunc(r.events, func(e events.Event) bool { return e.Type == "relikey.unlock.granted.v1" })
	})
	r.kc.SetEnded(true) // an ended edge holds no access, phoned or not
	r.eventually("the desk ends the edge and the unlock account goes", func() bool {
		v, _ := r.wg.Snapshot(apply.Marker)
		return v["unlock-abcdefgh"] == nil
	})
}

// Until the officer's ceiling has unlock rules (edge protocol 1.7) it refuses every grant: nothing reaches Warpgate,
// and the record still does.
func TestAGrantTheCeilingRefusesIsNotApplied(t *testing.T) {
	line := skLine(t)
	r := newRigTuned(t, func(a *Agent) {
		seedUnlock(t, a, line, func(string, string, string, int) error { return errors.New("no unlock rules") })
	})
	r.eventually("the grant's event is in the chain", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return slices.ContainsFunc(r.events, func(e events.Event) bool { return e.Type == "relikey.unlock.granted.v1" })
	})
	ticks := r.status().Ticks
	r.eventually("ten more ticks", func() bool { return r.status().Ticks >= ticks+10 })
	if v, _ := r.wg.Snapshot(apply.Marker); v["unlock-abcdefgh"] != nil {
		t.Fatal("a grant the ceiling refuses reached Warpgate")
	}
}

// A node that never verified a bundle, or an ended edge, applies no grant (decision 0030 point 1).
func TestNoGrantWithoutAVerifiedBundle(t *testing.T) {
	a := &Agent{Clock: &clock.Fake{Wall: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC), Up: time.Hour, ID: "b"},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	seedUnlock(t, a, skLine(t), func(string, string, string, int) error { return nil })
	if got := a.unlockVisits(state.Record{}); len(got) != 0 {
		t.Fatalf("a node without a verified bundle applied %d grants", len(got))
	}
	if got := a.unlockVisits(state.Record{Ended: true}); len(got) != 0 {
		t.Fatalf("an ended edge applied %d grants", len(got))
	}
}

// Edge protocol 1.7: the report carries this node's grants from phoned unlock codes, so the desk matches each to the
// code it read; a running grant stays in the state to be reported again with its end.
func TestTheReportCarriesTheNodesUnlockGrants(t *testing.T) {
	line := skLine(t)
	var dir string
	r := newRigTuned(t, func(a *Agent) {
		seedUnlock(t, a, line, func(string, string, string, int) error { return nil })
		dir = a.UnlockDir
	})
	r.eventually("a report with the grant", func() bool {
		var rep struct {
			Unlocks []map[string]any `json:"unlocks"`
		}
		b := r.kc.LastReport()
		if b == nil || json.Unmarshal(b, &rep) != nil || len(rep.Unlocks) != 1 {
			return false
		}
		u := rep.Unlocks[0]
		end, has := u["ended_at"]
		return u["nonce"] == "ABCDEFGHIJKLMNOP" && u["node"] == "n1" && u["receipt"] == "ABCDEF" && has && end == nil
	})
	if err := unlock.Update(dir, func(st *unlock.State) error {
		if len(st.Reported) != 1 {
			t.Errorf("a running grant left the state once reported: %+v", st.Reported)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// adversarial review 2026-11-30: one grant the desk cannot take (granted while this node's clock ran ahead) must not hold every
// report back: the report goes without the grants, and they stay to be reported later.
func TestAGrantTheDeskRefusesDoesNotHoldTheReportBack(t *testing.T) {
	line := skLine(t)
	var dir string
	r := newRigTuned(t, func(a *Agent) {
		seedUnlock(t, a, line, func(string, string, string, int) error { return nil })
		dir = a.UnlockDir
	})
	carries := func() (sent, unlocks bool) {
		b := r.kc.LastReport()
		return b != nil, strings.Contains(string(b), `"unlocks"`)
	}
	r.eventually("a report with the grant", func() bool { _, u := carries(); return u })
	r.kc.SetRefuseUnlocks(true)
	r.eventually("a report without the refused grants", func() bool { s, u := carries(); return s && !u })
	if err := unlock.Update(dir, func(st *unlock.State) error {
		if len(st.Reported) != 1 {
			t.Errorf("a grant the desk refused left the state: %+v", st.Reported)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
