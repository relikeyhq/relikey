// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"relikey/agent/internal/agent"
	"relikey/agent/internal/kcedge"
	"relikey/agent/internal/state"
)

// The site-statement vectors (internal/kcedge/testdata/site.json, from KeyClerk's verify_site): seed keys 21 (site),
// 22 (the node it names) and 23 (another node).
type siteVectors struct {
	SiteKey string `json:"site_key"`
	Cases   []struct {
		Name      string         `json:"name"`
		Statement jsontext.Value `json:"statement"`
	} `json:"cases"`
}

func siteSet(t *testing.T) siteVectors {
	t.Helper()
	at(t, "2026-11-06T13:00:00Z") // an hour after the vectors' statements, inside their not_after
	b, err := os.ReadFile(filepath.Join("..", "..", "internal", "kcedge", "testdata", "site.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v siteVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (v siteVectors) statement(t *testing.T, name string) []byte {
	t.Helper()
	for _, c := range v.Cases {
		if c.Name == name {
			return c.Statement
		}
	}
	t.Fatalf("no site case %q", name)
	return nil
}

// promoteRig is a node's configuration with the site key pinned, its enrolment key (seed n) and a statement file.
func promoteRig(t *testing.T, seed byte, siteKey string, stmt []byte) (cfg, stateDir, stmtFile string) {
	t.Helper()
	dir := t.TempDir()
	stateDir = filepath.Join(dir, "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "enrolment.key")
	seedBytes := make([]byte, 32)
	for i := range seedBytes {
		seedBytes[i] = seed
	}
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(seedBytes)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pins := `"pins": {"bundle_key": "` + key + `", "officer_key": "` + key + `"` +
		map[bool]string{true: `, "site_key": "` + siteKey + `"`, false: ""}[siteKey != ""] + `}`
	body := `{"edge": "plant-a", "mode": "shadow", "state_dir": "` + filepath.ToSlash(stateDir) + `", "enrolment_key_file": "` +
		filepath.ToSlash(keyFile) + `", ` + pins + `, ` + clerkOK + `, ` + bastionOK + `}`
	cfg = filepath.Join(dir, "agent.json")
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	// a node that verified a bundle a minute ago (promote refuses a stale one: security review 2026-12)
	st, err := state.Open(stateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	rec := st.Get()
	rec.WallAtVerify = wallNow().Add(-time.Minute).UTC().Format(time.RFC3339Nano)
	if err := st.Save(rec); err != nil {
		t.Fatal(err)
	}
	st.Close()
	stmtFile = filepath.Join(dir, "promotion.json")
	if err := os.WriteFile(stmtFile, stmt, 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg, stateDir, stmtFile
}

// decision 0028: the spare's promotion is checked against the pinned site key and this node, recorded whole, and
// reported as a break_glass activation; the same statement never promotes twice.
func TestPromoteRecordsABreakGlassActivationForThisNode(t *testing.T) {
	v := siteSet(t)
	good := v.statement(t, "a promotion signed by the site key and the node it names")
	cfg, stateDir, stmt := promoteRig(t, 22, v.SiteKey, good)
	if err := promote([]string{"-config", cfg, "-statement", stmt}); err != nil {
		t.Fatalf("promote: %v", err)
	}
	act, err := agent.ReadActivation(filepath.Join(stateDir, agent.ActivationName))
	if err != nil || act == nil || act.By != "break_glass" || len(act.Statement) == 0 {
		t.Fatalf("activation %+v, %v", act, err)
	}
	want := jsontext.Value(good)
	_ = want.Compact()
	if string(act.Statement) != string(want) {
		t.Fatal("the statement is not recorded whole, as given")
	}
	if err := promote([]string{"-config", cfg, "-statement", stmt}); err == nil || !strings.Contains(err.Error(), "newer statement") {
		t.Fatalf("the same statement promoted again: %v", err)
	}
}

func TestPromoteRefusesWithTheNextStep(t *testing.T) {
	v := siteSet(t)
	good := v.statement(t, "a promotion signed by the site key and the node it names")
	for _, tc := range []struct {
		name      string
		seed      byte
		site      string
		stmt      []byte
		why, next string
	}{
		{"no site key pinned", 22, "", good, "pins.site_key is not set", "as the officer recorded it at the desk"},
		{"another node's statement", 23, v.SiteKey, good, "not this node", "Run promote on the node it names"},
		{"a provisional statement", 22, v.SiteKey, v.statement(t, "a provisional statement"), "a promotion is kc-edge-site-v2",
			"Ask the officer for a promotion statement"},
		{"signed by the site key alone", 22, v.SiteKey, v.statement(t, "signed by the site key alone"), "signed by exactly",
			"nothing was recorded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, stateDir, stmt := promoteRig(t, tc.seed, tc.site, tc.stmt)
			err := promote([]string{"-config", cfg, "-statement", stmt})
			if err == nil || !strings.Contains(err.Error(), tc.why) || !strings.Contains(err.Error(), tc.next) {
				t.Fatalf("got %v, want %q and %q", err, tc.why, tc.next)
			}
			if _, err := os.Stat(filepath.Join(stateDir, agent.ActivationName)); err == nil {
				t.Fatal("a refused promotion recorded an activation")
			}
		})
	}
}

func TestASiteKeyEqualToTheOfficersIsRefused(t *testing.T) {
	_, err := loadConfig(write(t, strings.Replace(config(clerkOK, bastionOK), `"officer_key": "`+key+`"`,
		`"officer_key": "`+key+`", "site_key": "`+key+`"`, 1)))
	if err == nil || !strings.Contains(err.Error(), "a key of its own") {
		t.Fatalf("got %v", err)
	}
}

// at sets the wall clock promote reads for this test.
func at(t *testing.T, s string) {
	t.Helper()
	w, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	old := wallNow
	wallNow = func() time.Time { return w }
	t.Cleanup(func() { wallNow = old })
}

// edge protocol 1.6: a promotion statement promotes only before its not_after, judged at the later of the wall clock
// and the newest signed time this edge holds, so a clock set back does not revive an expired statement.
func TestPromoteRefusesAnExpiredStatement(t *testing.T) {
	v := siteSet(t)
	good := v.statement(t, "a promotion signed by the site key and the node it names")
	t.Run("the wall clock past not_after", func(t *testing.T) {
		at(t, "2026-11-07T12:00:01Z")
		cfg, stateDir, stmt := promoteRig(t, 22, v.SiteKey, good)
		err := promote([]string{"-config", cfg, "-statement", stmt})
		if err == nil || !strings.Contains(err.Error(), "expired at") || !strings.Contains(err.Error(), "nothing was recorded") {
			t.Fatalf("got %v, want an expired statement refused", err)
		}
		if _, err := os.Stat(filepath.Join(stateDir, agent.ActivationName)); err == nil {
			t.Fatal("an expired statement recorded an activation")
		}
	})
	t.Run("a clock set back behind the newest signed time", func(t *testing.T) {
		cfg, stateDir, stmt := promoteRig(t, 22, v.SiteKey, good)
		st, err := state.Open(stateDir, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Save(state.Record{Floors: kcedge.State{Newest: "2026-11-08T00:00:00Z"}}); err != nil {
			t.Fatal(err)
		}
		_ = st.Close()
		err = promote([]string{"-config", cfg, "-statement", stmt})
		if err == nil || !strings.Contains(err.Error(), "expired at") {
			t.Fatalf("got %v, want the newest signed time to win over the wall clock", err)
		}
	})
}

// adversarial review 2026-11-30 (decision 0028): a spare set to enforce without a recorded promotion does not start; with the
// promotion recorded it does, and a node that pins no site key is not a spare.
func TestASpareEnforcesOnlyOncePromoted(t *testing.T) {
	v := siteSet(t)
	good := v.statement(t, "a promotion signed by the site key and the node it names")
	cfg, _, stmt := promoteRig(t, 22, v.SiteKey, good)
	c, err := loadConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := coldSpareMayEnforce(c); err != nil {
		t.Fatalf("a spare in shadow mode was refused: %v", err)
	}
	c.Mode = agent.Enforce
	if err := coldSpareMayEnforce(c); err == nil || !strings.Contains(err.Error(), "promote -statement") {
		t.Fatalf("a spare set to enforce without a promotion started: %v", err)
	}
	if err := promote([]string{"-config", cfg, "-statement", stmt}); err != nil {
		t.Fatalf("promote: %v", err)
	}
	if err := coldSpareMayEnforce(c); err != nil {
		t.Fatalf("a promoted spare was refused: %v", err)
	}
	plain, _, _ := promoteRig(t, 22, "", good)
	p, err := loadConfig(plain)
	if err != nil {
		t.Fatal(err)
	}
	p.Mode = agent.Enforce
	if err := coldSpareMayEnforce(p); err != nil {
		t.Fatalf("a node that pins no site key was refused: %v", err)
	}
}

// Only a spare (a node that pins the site key) hardens its bastion in shadow mode; in enforce mode the flag is moot,
// and a node in shadow mode without the pin (a trial) changes nothing (decision loop D1, review 2026-11-30).
func TestOnlyASpareHardensInShadowMode(t *testing.T) {
	v := siteSet(t)
	cfg, _, _ := promoteRig(t, 23, v.SiteKey, v.statement(t, "a promotion signed by the site key and the node it names"))
	c, err := loadConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != agent.Shadow || c.Pins.SiteKey == "" {
		t.Fatalf("the rig is not a spare in shadow mode: mode %v, site key %q", c.Mode, c.Pins.SiteKey)
	}
	if !hardensInShadow(c) {
		t.Fatal("a spare in shadow mode does not harden its bastion")
	}
	c.Pins.SiteKey = ""
	if hardensInShadow(c) {
		t.Fatal("a node in shadow mode without the site key would harden its bastion")
	}
	c.Pins.SiteKey, c.Mode = v.SiteKey, agent.Enforce
	if hardensInShadow(c) {
		t.Fatal("the shadow flag is set in enforce mode")
	}
}

// E-M1 (security review 2026-12): a hand-written activation does not let a spare enforce; only a statement that verifies
// against the pinned site key for this node does.
func TestAHandWrittenActivationDoesNotLetASpareEnforce(t *testing.T) {
	v := siteSet(t)
	cfg, stateDir, _ := promoteRig(t, 22, v.SiteKey, v.statement(t, "a promotion signed by the site key and the node it names"))
	c, err := loadConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.Mode = agent.Enforce
	for name, body := range map[string]string{
		"an empty statement": `{"by":"break_glass","at":"2026-12-01T00:00:00Z","statement":{"x":1}}`,
		"a witness":          `{"by":"witness","at":"2026-12-01T00:00:00Z"}`,
	} {
		if err := os.WriteFile(filepath.Join(stateDir, agent.ActivationName), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := coldSpareMayEnforce(c); err == nil || !strings.Contains(err.Error(), "promote -statement") {
			t.Fatalf("%s: a spare enforced on it: %v", name, err)
		}
	}
}

// E-M2 (security review 2026-12): promote refuses a node whose last verified bundle is old, unless told -stale-ok.
func TestPromoteRefusesAStaleSpareUnlessToldStaleOK(t *testing.T) {
	v := siteSet(t)
	cfg, stateDir, stmt := promoteRig(t, 22, v.SiteKey, v.statement(t, "a promotion signed by the site key and the node it names"))
	st, err := state.Open(stateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	rec := st.Get()
	rec.WallAtVerify = wallNow().Add(-3 * time.Hour).UTC().Format(time.RFC3339Nano)
	if err := st.Save(rec); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if err := promote([]string{"-config", cfg, "-statement", stmt}); err == nil || !strings.Contains(err.Error(), "-stale-ok") {
		t.Fatalf("a stale spare was promoted: %v", err)
	}
	if err := promote([]string{"-config", cfg, "-statement", stmt, "-stale-ok"}); err != nil {
		t.Fatalf("-stale-ok: %v", err)
	}
}

// security review 2026-12: guide step 5 removes activation.json when the node returns as the spare; the promotion
// floor stays, so the same statement, still inside its day, does not promote it again.
func TestAReturnedSpareIsNotPromotedAgainByTheSameStatement(t *testing.T) {
	v := siteSet(t)
	good := v.statement(t, "a promotion signed by the site key and the node it names")
	cfg, stateDir, stmt := promoteRig(t, 22, v.SiteKey, good)
	if err := promote([]string{"-config", cfg, "-statement", stmt}); err != nil {
		t.Fatalf("promote: %v", err)
	}
	if err := os.Remove(filepath.Join(stateDir, agent.ActivationName)); err != nil { // guide step 5
		t.Fatal(err)
	}
	if err := promote([]string{"-config", cfg, "-statement", stmt}); err == nil || !strings.Contains(err.Error(), "newer statement") {
		t.Fatalf("a replayed statement promoted the returned spare: %v", err)
	}
}

// security review 2026-12: a node in shadow mode grants no phoned unlock.
func TestAShadowNodeGrantsNoPhonedUnlock(t *testing.T) {
	if err := unlockEnforcing(&Config{Mode: agent.Shadow}); err == nil || !strings.Contains(err.Error(), "shadow mode") {
		t.Fatalf("shadow: %v", err)
	}
	if err := unlockEnforcing(&Config{Mode: agent.Enforce}); err != nil {
		t.Fatalf("enforce: %v", err)
	}
}

// A node promoted before the promotion floor existed has activation.json and no floor file: the activation's own
// statement still stops the same statement promoting it again.
func TestANodePromotedBeforeTheFloorIsNotPromotedAgainByTheSameStatement(t *testing.T) {
	v := siteSet(t)
	good := v.statement(t, "a promotion signed by the site key and the node it names")
	cfg, stateDir, stmt := promoteRig(t, 22, v.SiteKey, good)
	if err := promote([]string{"-config", cfg, "-statement", stmt}); err != nil {
		t.Fatalf("promote: %v", err)
	}
	if err := os.Remove(filepath.Join(stateDir, PromotionFloorName)); err != nil { // an install from before the floor
		t.Fatal(err)
	}
	if err := promote([]string{"-config", cfg, "-statement", stmt}); err == nil || !strings.Contains(err.Error(), "newer statement") {
		t.Fatalf("the same statement promoted a node without a floor again: %v", err)
	}
}
