// SPDX-License-Identifier: EUPL-1.2

package kcedge

import (
	"fmt"
	"slices"
)

// CeilingDecision is keyclerk/policy/ceiling.rego (KeyClerk v0.30.0) in Go, rule for
// rule, until the signed policy module runs in process (wazero, decision 0007). It is
// tested against KeyClerk's ceiling policy vectors (tests/conformance/edge.json).
// Refusals come back sorted, as the policy's set is.
func CeilingDecision(ceiling Object, e CeilingEntry) (allow bool, refusals []string) {
	strsOf := func(k string) []string {
		var out []string
		l, _ := ceiling[k].([]Value)
		for _, v := range l {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	persons, roles, targets, classes := strsOf("persons"), strsOf("roles"), strsOf("targets"), strsOf("classes")
	maxLease, _ := asInt(ceiling["max_lease_hours"])
	maxOffline, _ := asInt(ceiling["max_offline_hours"])
	profile, _ := ceiling["profile"].(string)

	// The unlock rules (edge protocol 1.7): an optional member, {persons, roles, targets, max_minutes, basic}.
	unlockRules, hasUnlock := ceiling["unlock"].(Object)
	unlockStrs := func(k string) []string {
		var out []string
		l, _ := unlockRules[k].([]Value)
		for _, v := range l {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	unlockPerson := hasUnlock && (slices.Contains(unlockStrs("persons"), e.Person) ||
		slices.ContainsFunc(e.Roles, func(r string) bool { return slices.Contains(unlockStrs("roles"), r) }))

	inside := slices.Contains(persons, e.Person)
	if !inside && e.Kind == "lease" && e.Class == "low" {
		inside = slices.ContainsFunc(e.Roles, func(r string) bool { return slices.Contains(roles, r) })
	}
	if !inside && e.Kind == "unlock" {
		inside = unlockPerson
	}
	add := func(s string) {
		if !slices.Contains(refusals, s) {
			refusals = append(refusals, s)
		}
	}
	if !inside {
		add("the person is outside the edge's ceiling")
	}
	for _, t := range e.Targets {
		if !slices.Contains(targets, t) {
			add("a target outside the edge's ceiling")
		}
	}
	if e.Kind == "lease" && !slices.Contains(classes, e.Class) {
		add("a lease class the ceiling does not allow")
	}
	if e.Kind == "lease" && e.Hours > maxLease {
		add("longer than the ceiling's longest lease")
	}
	if e.Kind == "visit" && e.Hours > maxOffline {
		add("a visit window longer than the ceiling's longest offline validity")
	}
	if e.Kind == "visit" && (profile != "assured" || e.AttestedProfile != "assured") {
		add("visit leases need an assured edge, by its ceiling and its attestation")
	}
	// A phoned unlock (ReliKey decision 0030) is its own kind, bounded by the ceiling's unlock rules (edge protocol 1.7,
	// KeyClerk 0.30.0). A ceiling without them denies every unlock.
	if e.Kind == "unlock" {
		if len(e.Targets) == 0 {
			add("a phoned unlock names at least one target")
		}
		if !hasUnlock {
			add("the edge's ceiling allows no phoned unlock")
		} else {
			if !unlockPerson {
				add("the person is outside the ceiling's phoned-unlock rules")
			}
			for _, t := range e.Targets {
				if !slices.Contains(unlockStrs("targets"), t) {
					add("a target outside the ceiling's phoned-unlock rules")
				}
			}
			maxMinutes, okMax := asInt(unlockRules["max_minutes"])
			if e.Minutes == nil || !okMax || *e.Minutes < 1 || *e.Minutes > maxMinutes {
				add("longer than the ceiling's longest phoned unlock")
			}
			basic, _ := unlockRules["basic"].(bool)
			if !(profile == "assured" && e.AttestedProfile == "assured") && !basic {
				add("a phoned unlock on a basic edge needs the ceiling's consent")
			}
		}
	}
	slices.Sort(refusals)
	if refusals == nil {
		refusals = []string{}
	}
	return len(refusals) == 0, refusals
}

// CeilingPolicyGo adapts CeilingDecision to the verifier's hook.
func CeilingPolicyGo(ceiling Object, e CeilingEntry) (bool, error) {
	allow, _ := CeilingDecision(ceiling, e)
	return allow, nil
}

// CeilingNotes says when a sealed ceiling lets fewer leases in than its officer likely meant. KeyClerk drops the leases
// outside the ceiling before they reach the edge, so without these notes such an edge gets no leases and nothing on it
// says why.
//   - No persons: only a low-class lease by one of its roles is inside, and with no roles or no low class, nobody is
//     (walk 2026-11-06, F20).
//   - A longest lease under a day: memberships are granted in whole days and a lease runs to the membership's end,
//     counted from now, so a one-day membership's lease is dropped until its last max_lease_hours (KeyClerk's
//     `edge_cli ceiling` defaults to 8; rc.3 walk R5, #166).
func CeilingNotes(ceiling Object) []string {
	if ceiling == nil {
		return nil
	}
	var notes []string
	count := func(k string) int { l, _ := ceiling[k].([]Value); return len(l) }
	if count("persons") == 0 {
		classes, _ := ceiling["classes"].([]Value)
		low := slices.ContainsFunc(classes, func(v Value) bool { return v == "low" })
		if count("roles") == 0 || !low {
			notes = append(notes, "the edge's ceiling names no persons and lets no low-class lease in by role: it admits "+
				"nobody, so no lease reaches this edge; the edge officer seals a new ceiling that names the persons (their anchors)")
		} else {
			notes = append(notes, "the edge's ceiling names no persons: only low-class leases by its roles reach this edge; "+
				"the edge officer seals a new ceiling that names the persons (their anchors) for any other lease")
		}
	}
	if h, ok := asInt(ceiling["max_lease_hours"]); ok && h < 24 {
		notes = append(notes, fmt.Sprintf("the edge's ceiling allows leases of at most %d hours, but memberships are granted "+
			"in whole days: the desk drops a membership's lease (\"longer than the ceiling's longest lease\") until its last "+
			"%d hours; the edge officer seals a new ceiling whose max_lease_hours covers the longest membership granted (the "+
			"desk's form defaults to 30 days, 720 hours)", h, h))
	}
	return notes
}
