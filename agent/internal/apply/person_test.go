// SPDX-License-Identifier: EUPL-1.2

package apply

import (
	"testing"
	"time"

	"relikey/agent/internal/kcedge"
)

// Decision 0030 point 1: an account made for one person carries the person's anchor beside the marker, and the agent
// still knows it as its own; any other text after the marker is not the agent's.
func TestManagedIsTheMarkerAloneOrWithAPlainAnchor(t *testing.T) {
	for desc, want := range map[string]bool{
		Marker:                                 true,
		Marker + PersonSep + "op:ann":          true,
		Marker + PersonSep + "idp:7c1f-ann":    true,
		Marker + PersonSep + "ann":             false, // not an anchor
		Marker + PersonSep + "op:a|b":          false,
		Marker + PersonSep + "op:ann\nx":       false,
		Marker + " and some text":              false,
		"made by an operator":                  false,
		Marker + PersonSep + "op:" + long(201): false,
	} {
		if Managed(desc) != want {
			t.Errorf("Managed(%q) = %v, want %v", desc, !want, want)
		}
	}
}

func long(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = 'a'
	}
	return string(b)
}

func TestAVisitAccountNamesItsPersonAndALeaseAccountDoesNot(t *testing.T) {
	fw, wg := visitSetup(t)
	key := sshKey("sk-ssh-ed25519@openssh.com", 7)
	v := []kcedge.VisitLease{visit("V-1", "vera", "plc-operator", []string{"target-plc"}, key, t0.Add(3*time.Hour))}
	applyLive(t, wg, []kcedge.Lease{lease("L-1", "ann", "plc-operator", t0.Add(3*time.Hour))}, v)
	if got := fw.DescriptionOf("vera"); got != Marker+PersonSep+"idp:vera" {
		t.Fatalf("the visit account's description is %q", got)
	}
	if got := fw.DescriptionOf("ann"); got != Marker {
		t.Fatalf("the lease account's description is %q", got)
	}
	if p := planLive(t, wg, []kcedge.Lease{lease("L-1", "ann", "plc-operator", t0.Add(3*time.Hour))}, v); len(p.Actions) > 0 {
		t.Fatalf("the agent did not recognise its own accounts: %v", p.Actions)
	}
}
