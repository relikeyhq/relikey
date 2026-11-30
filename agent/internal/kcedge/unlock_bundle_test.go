// SPDX-License-Identifier: EUPL-1.2

package kcedge

import (
	"encoding/base64"
	"encoding/json/jsontext"
	"slices"
	"testing"
)

// verifierCase returns a KeyClerk verifier case's sealed bundle, its pins and its decoded body.
func verifierCase(t *testing.T, name string) (Sealed, Pins, Object) {
	t.Helper()
	var set conformance
	load(t, "edge.json", &set)
	for _, c := range set.Verifier.Cases {
		if c.Name != name {
			continue
		}
		sv, err := Parse(c.Sealed)
		if err != nil {
			t.Fatal(err)
		}
		s, err := SealedFrom(sv)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := base64.StdEncoding.DecodeString(s.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		v, err := Parse(jsontext.Value(raw))
		if err != nil {
			t.Fatal(err)
		}
		return s, c.Pins, v.(Object)
	}
	t.Fatalf("no verifier case %q in testdata/edge.json", name)
	return Sealed{}, Pins{}, nil
}

// resealed signs a changed bundle body with a test bundle key and pins that key instead.
func resealed(t *testing.T, body Object, pins Pins) (Sealed, Pins) {
	t.Helper()
	k, pub := testKey(9)
	format, _ := body["format"].(string)
	b := Object{}
	for kk, v := range body {
		b[kk] = v
	}
	b["key_id"] = KeyID(pub)
	s, err := SealedFrom(seal(t, k, pub, b, format))
	if err != nil {
		t.Fatal(err)
	}
	pins.BundleKey = pub
	return s, pins
}

func TestTheBundlesUnlockLimitsAreRead(t *testing.T) {
	s, pins, _ := verifierCase(t, "a bundle with the unlock limits (1.7)")
	l, err := BundleUnlockLimits(s, pins)
	if err != nil || l == nil || l.MaxMinutes != 60 || l.PerHour != 3 {
		t.Fatalf("limits %+v, %v; want {60 3}", l, err)
	}
	s, pins, _ = verifierCase(t, "only leases inside their window are live")
	if l, err := BundleUnlockLimits(s, pins); err != nil || l != nil {
		t.Fatalf("a bundle without unlock_limits gave %+v, %v", l, err)
	}
	s, pins, _ = verifierCase(t, "unlock limits past a day (1.7)")
	if _, err := BundleUnlockLimits(s, pins); err == nil {
		t.Fatal("limits past a day are read")
	}
}

func TestUnlockRolesAreTheLowClassUnrevokedLeasesRoles(t *testing.T) {
	_, pins, body := verifierCase(t, "a bundle with the unlock limits (1.7)")
	base := body["leases"].([]Value)[0].(Object)
	lease := func(id, person, target, class string, roles ...string) Value {
		l := Object{}
		for k, v := range base {
			l[k] = v
		}
		rs := []Value{}
		for _, r := range roles {
			rs = append(rs, r)
		}
		l["lease_id"], l["person"], l["target"], l["class"], l["roles"] = id, person, target, class, rs
		return l
	}
	body["leases"] = []Value{
		lease("L-1", "idp:7c1f-ann", "plc-ssh", "low", "plc-operators"),
		lease("L-2", "idp:7c1f-ann", "plc-ssh", "low", "plc-operators", "plc-viewers"), // a duplicate role is kept once
		lease("L-3", "idp:7c1f-ann", "hmi-rdp", "elevated", "hmi-admins"),              // not low: never counts
		lease("L-4", "idp:8d2a-bob", "plc-ssh", "low", "plc-admins"),                   // revoked: never counts
	}
	body["revoked"] = []Value{"L-4"}
	s, pins := resealed(t, body, pins)
	got, err := UnlockRoles(s, pins)
	if err != nil {
		t.Fatal(err)
	}
	ann := got["idp:7c1f-ann"]
	if !slices.Equal(ann["plc-ssh"], []string{"plc-operators", "plc-viewers"}) {
		t.Fatalf("ann's roles on plc-ssh: %v", ann["plc-ssh"])
	}
	if len(ann["hmi-rdp"]) != 0 {
		t.Fatalf("an elevated lease's roles counted: %v", ann["hmi-rdp"])
	}
	if len(got["idp:8d2a-bob"]["plc-ssh"]) != 0 {
		t.Fatalf("a revoked lease's roles counted: %v", got["idp:8d2a-bob"])
	}
	other := pins
	other.BundleKey = "00" + pins.BundleKey[2:]
	if _, err := UnlockRoles(s, other); err == nil {
		t.Fatal("a bundle under another key gave roles")
	}
}
