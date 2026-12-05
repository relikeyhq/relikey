package kcedge

import (
	"testing"
	"time"
)

// KeyClerk's rolling_window family (edge protocol 1.8): the same window for every cut between two ticks.
func TestRollingWindowVectors(t *testing.T) {
	var set conformance
	load(t, "edge.json", &set)
	if len(set.RollingWindow.Cases) == 0 {
		t.Fatal("no rolling_window cases: the vendored vectors predate KeyClerk 0.32.0")
	}
	at := func(s *string) time.Time {
		if s == nil {
			return time.Time{}
		}
		v, err := ParseTime(*s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range set.RollingWindow.Cases {
		now := at(&c.Now)
		from, until := RollWindow(c.Hours, now, at(c.Start), at(c.End))
		if formatTime(from) != c.Expected.From || formatTime(until) != c.Expected.Until {
			t.Errorf("%s: %s..%s, want %s..%s", c.Name, formatTime(from), formatTime(until), c.Expected.From,
				c.Expected.Until)
		}
	}
}

// PersonKeyFingerprint against keyclerk.edge.person_key_fingerprint (KeyClerk v0.32.0): the SSH key's comment is not
// part of it, a missing SSH key hashes as empty, and no relay key gives none.
func TestPersonKeyFingerprintMatchesKeyClerk(t *testing.T) {
	for _, c := range []struct{ pub, ssh, want string }{
		{"ab12cd", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample comment here", "b1a2ff8f2ebe3e513aa2b91054c55c8d"},
		{"ab12cd", "", "6a1f5bab2ff2367c6541ea1de23f1fe1"},
		{"", "ssh-ed25519 AAAA", ""},
	} {
		if got := PersonKeyFingerprint(c.pub, c.ssh); got != c.want {
			t.Errorf("PersonKeyFingerprint(%q, %q) = %q, want %q", c.pub, c.ssh, got, c.want)
		}
	}
}

// A key binding admits the lease whose person key matches, and refuses another (edge protocol 1.9).
func TestBindingByKey(t *testing.T) {
	fp := PersonKeyFingerprint("ab12cd", "ssh-ed25519 AAAA")
	ceiling := Object{"bindings": Object{"P-1": Object{"keys": []Value{fp}}}}
	if why := bindingRefusal(ceiling, "P-1", "alice", "ab12cd", "ssh-ed25519 AAAA other-comment"); why != "" {
		t.Errorf("the bound key refused: %s", why)
	}
	if why := bindingRefusal(ceiling, "P-1", "alice", "ab12cd", "ssh-ed25519 BBBB"); why == "" {
		t.Error("another SSH key admitted")
	}
	if why := bindingRefusal(ceiling, "P-2", "bob", "", ""); why != "" {
		t.Errorf("a person without a binding refused: %s", why)
	}
}

// A visit lease that breaks its person's binding is left out, as a lease is (edge protocol 1.9); KeyClerk's vectors
// bind ordinary leases only.
func TestAVisitLeaseBreakingItsBindingIsLeftOut(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	serial, issued := int64(7), formatTime(now)
	horizons, revoked := map[string]int64{"low": 24}, []string{}
	visit := func(id, username string) VisitLease {
		return VisitLease{LeaseID: id, Person: "P-1", Username: username, Targets: []string{"plc"},
			From: formatTime(now.Add(-time.Hour)), Until: formatTime(now.Add(time.Hour))}
	}
	visits := []VisitLease{visit("V-1", "ann"), visit("V-2", "mallory")}
	o := &opened{b: bundle{Serial: &serial, Issued: &issued, Horizons: &horizons, Leases: &[]Lease{},
		VisitLeases: &visits, Revoked: &revoked}, obj: Object{}, issued: now}
	doc := Object{"max_offline_hours": Number("24"), "bindings": Object{"P-1": Object{"username": "ann"}}}
	out, err := o.evaluate(doc, now, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.VisitLeases) != 1 || out.VisitLeases[0].LeaseID != "V-1" || !equalStrings(out.RefusedByCeiling, []string{"V-2"}) {
		t.Fatalf("visits %+v, refused %v: want V-1 live and V-2 refused", out.VisitLeases, out.RefusedByCeiling)
	}
}
