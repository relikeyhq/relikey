// SPDX-License-Identifier: EUPL-1.2

package agent

import (
	"relikey/agent/internal/kcedge"
	"relikey/agent/internal/state"
	"relikey/agent/internal/unlock"
	"relikey/agent/pkg/events"
)

// unlockVisits is the tick's part of phoned unlock (decision 0030): it records the ceiling of the last verified bundle
// for the commands, ends what ran out, judges every live grant against that ceiling again, and moves the commands'
// events into the chain (the tick is the chain's only writer). A grant applies after a reboot's "nothing live" or an
// expired bundle, never on an ended edge or a node that never verified a bundle; a reboot itself ends every grant.
func (a *Agent) unlockVisits(rec state.Record) []kcedge.VisitLease {
	if a.UnlockSetup == nil || a.UnlockDir == "" {
		return nil
	}
	usable := rec.Bundle != nil && !rec.Ended
	var out []kcedge.VisitLease
	err := unlock.Update(a.UnlockDir, func(st *unlock.State) error {
		st.Ceiling, st.LeaseRoles, st.Limits = "", nil, nil
		if usable {
			if doc, err := kcedge.Ceiling(*rec.Bundle, a.Pins); err == nil && doc != nil {
				st.Ceiling = string(kcedge.Encode(doc))
			}
			roles, rerr := kcedge.UnlockRoles(*rec.Bundle, a.Pins)
			l, lerr := kcedge.BundleUnlockLimits(*rec.Bundle, a.Pins)
			if rerr != nil || lerr != nil {
				// What bounds an unlock could not be read from the bundle: without a ceiling nothing is judged, so
				// nothing is granted or applied, instead of an unlock under no policy limits.
				a.Log.Warn("phoned unlock: the bundle's unlock rules cannot be read; no unlock is granted or applied",
					"roles", rerr, "limits", lerr)
				st.Ceiling = ""
			} else {
				st.LeaseRoles = roles
				if l != nil {
					st.Limits = &unlock.Limits{MaxMinutes: int(l.MaxMinutes), PerHour: int(l.PerHour)}
				}
			}
		}
		p, err := a.UnlockSetup(st)
		if err != nil {
			return err
		}
		unlock.Prune(st, a.Clock, p)
		if usable && st.Ceiling != "" {
			judgeFor := func(c string) func(person, target, role string, minutes int) error {
				return unlock.CeilingJudge(c, st.LeaseRoles)
			}
			if a.unlockJudge != nil {
				judgeFor = a.unlockJudge
			}
			judge := judgeFor(st.Ceiling)
			for _, g := range unlock.Live(st, a.Clock) {
				if err := judge(g.Person, g.Target, g.Role, g.Minutes); err != nil {
					a.Log.Warn("phoned unlock: the ceiling refuses a live grant; it is not applied", "account", g.Account, "why", err)
					continue
				}
				out = append(out, unlock.VisitLeases([]unlock.Grant{g}, a.Clock)...)
			}
		}
		for _, e := range st.Events {
			a.emitUnlock(e)
		}
		st.Events = nil
		return nil
	})
	if err != nil {
		a.Log.Warn("phoned unlock: its state was not read; no unlock grant applies this tick", "err", err)
		return nil
	}
	return out
}

// unlockReport reads this node's phoned-unlock grants for the report (edge protocol 1.7); none when phoned unlock is
// off or its state cannot be read (the next report carries them).
func (a *Agent) unlockReport() []kcedge.UnlockGrant {
	if a.UnlockSetup == nil || a.UnlockDir == "" {
		return nil
	}
	var out []kcedge.UnlockGrant
	if err := unlock.Update(a.UnlockDir, func(st *unlock.State) error {
		out = unlock.ForReport(st)
		return nil
	}); err != nil {
		a.Log.Warn("phoned unlock: its state was not read; the report carries no unlocks this time", "err", err)
		return nil
	}
	return out
}

// unlocksDelivered drops the grants a delivered report carried ended.
func (a *Agent) unlocksDelivered(sent []kcedge.UnlockGrant) {
	if len(sent) == 0 {
		return
	}
	if err := unlock.Update(a.UnlockDir, func(st *unlock.State) error {
		unlock.Delivered(st, sent)
		return nil
	}); err != nil {
		a.Log.Warn("phoned unlock: the delivered grants were not recorded; they are reported again", "err", err)
	}
}

// emitUnlock writes one phoned-unlock record into the chain: never the code.
func (a *Agent) emitUnlock(e unlock.Event) {
	outcome, severity := events.Success, events.Info
	switch e.Kind {
	case "refused":
		outcome, severity = events.Failure, events.Warning
	case "locked_out":
		outcome, severity = events.Failure, events.Critical
	case "granted":
		severity = events.Warning // access outside the core's live grants: the officer reviews each
	}
	name, category := ocsfClass(ocsfUserAccess)
	a.emit("relikey.unlock."+e.Kind+".v1", "edge:"+a.Pins.Edge+"/unlock", outcome, severity, e.Kind,
		map[string]any{"class_uid": ocsfUserAccess, "category_uid": category, "class_name": name, "activity_id": 99,
			"severity_id": 1, "metadata": metadata(),
			"unmapped": map[string]any{"relikey": map[string]any{"unlock": e}}})
}
