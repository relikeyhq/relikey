// SPDX-License-Identifier: EUPL-1.2

package unlock

import (
	"errors"
	"fmt"
	"strings"

	"relikey/agent/internal/kcedge"
)

// CeilingJudge judges a grant with the officer's sealed ceiling (canonical JSON, as State.Ceiling holds it) as its own
// kind, unlock: the person, the target's role, the one target, the minutes, the attested profile (decision 0030 point
// 1). The commands and the tick use the same judge.
func CeilingJudge(ceiling string) func(person, target, role string, minutes int) error {
	return func(person, target, role string, minutes int) error {
		v, err := kcedge.Parse([]byte(ceiling))
		if err != nil {
			return fmt.Errorf("the stored ceiling is not valid canonical JSON")
		}
		doc, ok := v.(kcedge.Object)
		if !ok {
			return fmt.Errorf("the stored ceiling is not an object")
		}
		m := int64(minutes)
		allow, refusals := kcedge.CeilingDecision(doc, kcedge.CeilingEntry{Kind: "unlock", Person: person,
			Roles: []string{role}, Targets: []string{target}, Minutes: &m,
			AttestedProfile: kcedge.AttestedProfile})
		if !allow {
			return errors.New(strings.Join(refusals, "; "))
		}
		return nil
	}
}
