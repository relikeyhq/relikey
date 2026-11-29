// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"strings"
	"testing"
)

// Decision 0030 point 3: the self-service entry works only where the site turned it on; the admin's always works.
func TestSelfServiceUnlockIsOffUntilTheSiteTurnsItOn(t *testing.T) {
	c := &Config{}
	if err := entryAllowed(c, "admin"); err != nil {
		t.Fatalf("the admin's entry was refused: %v", err)
	}
	if err := entryAllowed(c, "self"); err == nil || !strings.Contains(err.Error(), "unlock.self_service") {
		t.Fatalf("self-service worked with the option off: %v", err)
	}
	c.Unlock.SelfService = true
	if err := entryAllowed(c, "self"); err != nil {
		t.Fatalf("self-service was refused with the option on: %v", err)
	}
	if err := entryAllowed(c, "web"); err == nil {
		t.Fatal("an unknown entry was taken")
	}
}
