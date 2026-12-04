// SPDX-License-Identifier: EUPL-1.2

package kcedge

import (
	"strings"
	"testing"
)

// A phoned unlock (ReliKey decision 0030) is its own kind, which a ceiling without unlock rules (edge protocol 1.7)
// denies: even a person, role and target the ceiling names in full for leases.
func TestTheCeilingDeniesEveryUnlockUntilItHasUnlockRules(t *testing.T) {
	c := Object{"persons": []Value{"op:ann"}, "roles": []Value{"plc-operators"}, "targets": []Value{"plc-ssh"},
		"classes": []Value{"low"}, "max_lease_hours": Number("24"), "max_offline_hours": Number("24"), "profile": "assured"}
	allow, why := CeilingDecision(c, CeilingEntry{Kind: "unlock", Person: "op:ann", Roles: []string{"plc-operators"},
		Targets: []string{"plc-ssh"}, Minutes: &[]int64{20}[0], AttestedProfile: "assured"})
	if allow || len(why) != 1 || !strings.Contains(why[0], "allows no phoned unlock") {
		t.Fatalf("allow %v, refusals %v", allow, why)
	}
	if ok, _ := CeilingDecision(c, CeilingEntry{Kind: "lease", Person: "op:ann", Roles: []string{"plc-operators"},
		Targets: []string{"plc-ssh"}, Class: "low", Hours: 1}); !ok {
		t.Fatal("the same person's lease was refused: the test ceiling is wrong")
	}
}
