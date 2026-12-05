package agent

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json/v2"
	"testing"
	"time"

	"relikey/agent/internal/fakes"
	"relikey/agent/internal/kcedge"
	"relikey/agent/internal/keyclerk"
)

// A rolling lease renewed (edge protocol 1.8): the same lease id with a later window moves the grant's expiry; the
// account and its assignment stay, so its sessions go on.
func TestARenewedWindowMovesTheGrant(t *testing.T) {
	r := newRig(t, Enforce)
	first := time.Now().Add(time.Hour).Truncate(time.Second)
	r.kc.SetLeases([]fakes.FakeLease{lease("L-1", first)}, nil)
	r.eventually("ann gets the role until the first window's end", func() bool {
		e, ok := r.roles("ann")["plc-operator"]
		return ok && e.Sub(first).Abs() < 2*time.Second
	})
	sid, err := r.wg.OpenSession("ann", "plc")
	if err != nil {
		t.Fatal(err)
	}
	second := first.Add(2 * time.Hour)
	r.kc.SetLeases([]fakes.FakeLease{lease("L-1", second)}, nil)
	r.eventually("the grant moves to the second window's end", func() bool {
		e, ok := r.roles("ann")["plc-operator"]
		return ok && e.Sub(second).Abs() < 2*time.Second
	})
	time.Sleep(500 * time.Millisecond) // a few ticks after the move
	if !r.wg.SessionOpen(sid) {
		t.Fatal("a renewal closed ann's session: it must move the expiry in place")
	}
}

// A bundle naming another node active fences this one (edge protocol 1.9): the lease it applied runs on, a new lease
// is not applied, and the report says standby. Named active again, it takes the new lease.
func TestAFencedNodeTakesNoNewLease(t *testing.T) {
	r := newRig(t, Enforce)
	r.kc.SetLeases([]fakes.FakeLease{lease("L-1", time.Now().Add(time.Hour))}, nil)
	r.eventually("ann gets the role", func() bool { _, ok := r.roles("ann")["plc-operator"]; return ok })

	other := "00112233445566ff"
	r.kc.SetActive(other)
	bob := lease("L-2", time.Now().Add(time.Hour))
	bob.Person, bob.Username, bob.Email = "idp:ann", "bob", "bob@example.test"
	r.kc.SetLeases([]fakes.FakeLease{lease("L-1", time.Now().Add(time.Hour)), bob}, nil)
	r.eventually("the report says standby", func() bool {
		var rep keyclerk.Report
		return json.Unmarshal(r.kc.LastReport(), &rep) == nil && rep.AppliedSerial == r.kc.Serial() && rep.Standby
	})
	if _, ok := r.roles("ann")["plc-operator"]; !ok {
		t.Fatal("a fenced node took away the lease it had applied: it runs to its own until")
	}
	if _, ok := r.roles("bob")["plc-operator"]; ok {
		t.Fatal("a fenced node applied a new lease")
	}

	own := kcedge.KeyID(hex.EncodeToString(r.enrol.Public().(ed25519.PublicKey)))
	r.kc.SetActive(own)
	r.eventually("named active, the node takes the new lease", func() bool {
		_, ok := r.roles("bob")["plc-operator"]
		return ok && !r.status().Standby
	})
}
