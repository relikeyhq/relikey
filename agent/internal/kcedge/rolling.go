package kcedge

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Edge protocol 1.8 (rolling leases) and 1.9 (bindings, the active node): the verifier's checks, as
// keyclerk.edge in KeyClerk v0.32.0.

// PersonKeyFingerprintFormat is what a person key fingerprint is computed under (KeyClerk decision 0041 point 4).
const PersonKeyFingerprintFormat = "kc-person-key-v1"

// PersonKeyFingerprint is keyclerk.edge.person_key_fingerprint: the first 32 hex characters of the SHA-256 of
// kc-person-key-v1|relay key|the SSH key's type and body (empty without one); "" without a relay key. An officer
// compares it with the person out of band before binding it.
func PersonKeyFingerprint(publicKey, sshKey string) string {
	if publicKey == "" {
		return ""
	}
	f := strings.Fields(sshKey)
	body := strings.Join(f[:min(2, len(f))], " ")
	sum := sha256.Sum256([]byte(PersonKeyFingerprintFormat + "|" + publicKey + "|" + body))
	return hex.EncodeToString(sum[:])[:32]
}

// bindingErrors is keyclerk.edge.binding_errors: {anchor: {username?, keys?}}, each anchor a person the ceiling names.
func bindingErrors(v Value, persons Value) []string {
	b, ok := v.(Object)
	if !ok || len(b) > 500 {
		return []string{"bindings: {anchor: {username?, keys?}}, at most 500"}
	}
	names, _ := persons.([]Value)
	anchors := make([]string, 0, len(b))
	for a := range b {
		anchors = append(anchors, a)
	}
	slices.Sort(anchors)
	var errs []string
	for _, a := range anchors {
		if !slices.Contains(names, Value(a)) {
			errs = append(errs, fmt.Sprintf("bindings.%s: not a person this ceiling names", truncRunes(a, 64)))
			continue
		}
		m, ok := b[a].(Object)
		extra := false
		for k := range m {
			if k != "username" && k != "keys" {
				extra = true
			}
		}
		if !ok || len(m) == 0 || extra {
			errs = append(errs, fmt.Sprintf("bindings.%s: username, keys, or both", a))
			continue
		}
		if u, has := m["username"]; has {
			if s, isStr := u.(string); !isStr || s == "" || utf8.RuneCountInString(s) > 256 {
				errs = append(errs, fmt.Sprintf("bindings.%s.username: 1 to 256 characters", a))
			}
		}
		if k, has := m["keys"]; has {
			l, isList := k.([]Value)
			good := isList && len(l) >= 1 && len(l) <= 4
			for _, e := range l {
				if s, isStr := e.(string); !isStr || !hex32.MatchString(s) {
					good = false
				}
			}
			if !good {
				errs = append(errs, fmt.Sprintf("bindings.%s.keys: 1 to 4 person key fingerprints, 32 lower-case hex", a))
			}
		}
	}
	return errs
}

// bindingRefusal is keyclerk.edge.binding_refusal: why a lease or visit lease breaks its person's binding, or "".
func bindingRefusal(ceiling Object, person, username, publicKey, sshKey string) string {
	bs, _ := ceiling["bindings"].(Object)
	b, _ := bs[person].(Object)
	if len(b) == 0 {
		return ""
	}
	if u, has := b["username"]; has && u != username {
		return "another username than the officer bound"
	}
	if k, has := b["keys"]; has {
		keys, _ := k.([]Value)
		if !slices.Contains(keys, Value(PersonKeyFingerprint(publicKey, sshKey))) {
			return "a person key the officer did not bind"
		}
	}
	return ""
}

// leaseEndsError checks each lease's optional ends (edge protocol 1.8): a signed time when present; null is refused.
func leaseEndsError(obj Object) string {
	leases, _ := obj["leases"].([]Value)
	for _, l := range leases {
		x, _ := l.(Object)
		e, has := x["ends"]
		if !has {
			continue
		}
		s, isStr := e.(string)
		if !isStr {
			return fmt.Sprintf("%v: ends must be a UTC time", x["lease_id"])
		}
		if _, err := ParseTime(s); err != nil {
			return fmt.Sprintf("%v: %v", x["lease_id"], err)
		}
	}
	return ""
}

// activeError checks the bundle's optional active member (edge protocol 1.9): {node_key (an enrolment key id), since}.
func activeError(obj Object) string {
	v, has := obj["active"]
	if !has {
		return ""
	}
	const shape = "active: {node_key (an enrolment key id), since}"
	a, ok := v.(Object)
	if !ok || !sameKeys(a, []string{"node_key", "since"}) {
		return shape
	}
	if k, isStr := a["node_key"].(string); !isStr || !hex16.MatchString(k) {
		return shape
	}
	s, isStr := a["since"].(string)
	if !isStr {
		return "active.since: a UTC time"
	}
	if _, err := ParseTime(s); err != nil {
		return "active.since: " + err.Error()
	}
	return ""
}

// RollWindow is keyclerk.edge.roll_window: a rolling lease's window of hours, moved in steps of half of it on a grid
// from the epoch, the tick taken at now minus Skew; never before start (zero: none) nor after end (zero: none).
func RollWindow(hours int64, now, start, end time.Time) (time.Time, time.Time) {
	step := max(1, hours*3600/2)
	t := now.Add(-Skew).Unix()
	from := time.Unix(t-floorMod(t, step), 0).UTC()
	if !start.IsZero() && start.After(from) {
		from = start
	}
	until := from.Add(time.Duration(hours) * time.Hour)
	if !end.IsZero() && end.Before(until) {
		until = end
	}
	return from, until
}

func floorMod(a, b int64) int64 {
	return a - floorDiv(a, b)*b
}

func truncRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
