// SPDX-License-Identifier: EUPL-1.2

package update

import (
	"strings"
	"testing"
	"time"

	"relikey/agent/internal/tuf"
)

// security review 2026-12: the same spool read again is no refresh.
func TestAnUnchangedSpoolDoesNotRenewTheLastGoodRefresh(t *testing.T) {
	r, store, sp := setup(t)
	r.releases = []release{rel(5, "compose")}
	r.spool(sp)
	if _, _, err := Check(store, sp, edge, now); err != nil {
		t.Fatal(err)
	}
	s, _, err := Check(store, sp, edge, now.Add(time.Hour))
	if err != nil || !s.LastGoodRefresh.Equal(now) {
		t.Fatalf("err %v, last good refresh %v, want %v", err, s.LastGoodRefresh, now)
	}
}

// security review 2026-12: a targets-key rotation resets the floor to the last release that passed.
func TestATargetsRotationResetsTheFloorToTheLastPassed(t *testing.T) {
	s := &State{Installed: Installed{Serial: 9}, LastPassed: Installed{Serial: 7}, Floor: 9}
	v := &tuf.Verified{RootRotatedKeys: []string{tuf.RoleTargets}, TargetsSigned: map[string]any{}}
	if err := apply(s, v, []byte("{}"), now, "compose"); err != nil {
		t.Fatal(err)
	}
	if s.Floor != 7 {
		t.Fatalf("floor %d, want the last passed 7", s.Floor)
	}
}

// security review 2026-12.
func TestCustomMembersAndManifestSize(t *testing.T) {
	base := map[string]any{"profile": "compose", "version": "0.5.0", "serial": int64(5), "requires_core": "0.5.0"}
	with := func(k string, v any) map[string]any {
		c := map[string]any{}
		for a, b := range base {
			c[a] = b
		}
		c[k] = v
		return c
	}
	if _, err := releaseOf(tuf.Target{Name: "x", Custom: with("surprise", 1)}); err == nil ||
		!strings.Contains(err.Error(), "unknown custom member") {
		t.Fatalf("an unknown member: %v", err)
	}
	if _, err := releaseOf(tuf.Target{Name: "x", Custom: with("reference_values", "no")}); err == nil {
		t.Fatal("reference_values that is not an object was taken")
	}
	r, err := releaseOf(tuf.Target{Name: "x", Custom: with("min_updater", "0.6.0")})
	if err != nil {
		t.Fatal(err)
	}
	s := &State{Installed: Installed{Serial: 4}}
	v := &tuf.Verified{Targets: map[string]tuf.Target{"x": {Name: "x", Length: 10, Custom: with("min_updater", "0.6.0")},
		"y": {Name: "y", Length: MaxManifest + 1, Custom: with("serial", int64(6))}}}
	p := choose(s, v, Edge{Profile: "compose", CoreVersion: "0.5.0", UpdaterVersion: "0.5.0"},
		func(string, int64) ([]byte, error) { return nil, nil })
	reasons := ""
	for _, f := range p.Refused {
		reasons += f.Reason + "|"
	}
	if !strings.Contains(reasons, "needs updater 0.6.0") || !strings.Contains(reasons, "more than the") || r.MinUpdater != "0.6.0" {
		t.Fatalf("refusals %q", reasons)
	}
}

// security review 2026-12: SemVer pre-release order.
func TestPreReleasesInSemVerOrder(t *testing.T) {
	for _, c := range [][2]string{{"0.5.0-rc.9", "0.5.0-rc.10"}, {"0.5.0-alpha", "0.5.0-alpha.1"}, {"0.5.0-1", "0.5.0-alpha"},
		{"0.5.0-rc.10", "0.5.0"}} {
		if compareVersions(c[0], c[1]) >= 0 || compareVersions(c[1], c[0]) <= 0 {
			t.Errorf("%s should sort below %s", c[0], c[1])
		}
	}
}
