// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"relikey/agent/internal/agent"
	"relikey/agent/internal/kcedge"
	"relikey/agent/internal/keyclerk"
	"relikey/agent/internal/state"
)

// promote makes this node the edge's active node by hand (decision 0028, a spare taking over): it checks the site
// key's promotion statement (edge protocol 1.6 section 14, kc-edge-site-v2) for this edge and this node, against
// pins.site_key and before its not_after in the trusted time (promotionNow), and
// records the activation in the state directory; the agent reports it as a break_glass activation (section 7.3) from
// its next report, and the desk records the promotion and raises its incident.
func promote(args []string) error {
	fs := flag.NewFlagSet("promote", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/relikey/agent.json", "the agent's configuration")
	stmtPath := fs.String("statement", "", "the site key's promotion statement for this node (kc-edge-site-v2)")
	staleOK := fs.Bool("stale-ok", false, "promote although this node's last verified bundle is older than an hour")
	_ = fs.Parse(args)
	if *stmtPath == "" {
		return errors.New("usage: relikey-agent promote [-config FILE] -statement STATEMENT")
	}
	c, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if c.Pins.SiteKey == "" {
		return errors.New("pins.site_key is not set: a promotion is checked against the site's physical key. Add it to " +
			"agent.json as the officer recorded it at the desk (the edge's site_key), then run promote again")
	}
	key, err := enrolmentKey(c.EnrolmentKeyFile)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*stmtPath)
	if err != nil {
		return err
	}
	v, err := kcedge.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s: not JSON (%w); give the statement edge_cli site-statement wrote, signed by the site key "+
			"and this node", *stmtPath, err)
	}
	now, err := promotionNow(c.StateDir, wallNow())
	if err != nil {
		return err
	}
	st, err := kcedge.VerifySite(v, c.Pins.SiteKey, c.Edge, "promotion", now)
	if err != nil {
		return fmt.Errorf("%s: %w; nothing was recorded. Ask the officer for a promotion statement for edge %s and "+
			"this node, signed by the site key and this node (relikey-agent cosign signs officer statements; the "+
			"site statement is signed with KeyClerk's edge_cli cosign under kc-edge-site-v2, valid for at most a day)",
			*stmtPath, err, c.Edge)
	}
	pub := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	if st["node_key"] != pub {
		return fmt.Errorf("the statement promotes node %v, not this node (%s): nothing was recorded. Run promote on the "+
			"node it names, or ask for a statement that names this one", st["node_key"], pub)
	}
	// How fresh is what this node would serve (security review 2026-12): a spare whose pulls failed for hours holds
	// a bundle from before the last revocations, and promoting it brings them back until it pulls again.
	if rec, err := state.Peek(c.StateDir); err == nil {
		at := parseVerifyTime(rec.WallAtVerify)
		switch age := wallNow().Sub(at); {
		case at.IsZero():
			if !*staleOK {
				return errors.New("this node has never verified a bundle, so it would serve nothing current: let it " +
					"pull from the desk first (shadow mode), or promote with -stale-ok if the site is cut off and you " +
					"accept that")
			}
		case age > maxPromoteAge && !*staleOK:
			return fmt.Errorf("this node last verified a bundle %s ago: revocations made since are not in what it "+
				"would serve. Let it pull from the desk first (check pulls_failed on its status page), or promote "+
				"with -stale-ok if the site is cut off and you accept that", age.Truncate(time.Minute))
		default:
			fmt.Printf("this node's last verified bundle: %s ago\n", age.Truncate(time.Second))
		}
	}
	// The promotion floor: the newest statement time this node was ever promoted by, kept in a file of its own that
	// guide step 5 (activation.json removed when the node returns as the spare) leaves in place, so a statement still
	// inside its day cannot promote it again (security review 2026-12).
	floorPath := filepath.Join(c.StateDir, PromotionFloorName)
	if b, err := os.ReadFile(floorPath); err == nil {
		if floor := strings.TrimSpace(string(b)); floor != "" && floor >= st["at"].(string) {
			return fmt.Errorf("this node was promoted by a statement of %s already (%s); a promotion needs a newer "+
				"statement than that (an old one never promotes again): ask for a fresh one", floor, floorPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s: %w; nothing was recorded", floorPath, err)
	}
	path := filepath.Join(c.StateDir, agent.ActivationName)
	if old, err := agent.ReadActivation(path); err == nil && old != nil && old.By == "break_glass" {
		if ov, err := kcedge.Parse(old.Statement); err == nil {
			// the last statement is read for its at only: it may have expired since (time.Time{} skips that check)
			if ost, err := kcedge.VerifySite(ov, c.Pins.SiteKey, c.Edge, "promotion", time.Time{}); err == nil {
				if oa, _ := ost["at"].(string); oa >= st["at"].(string) {
					return fmt.Errorf("this node was promoted by a statement of %s already; a promotion needs a newer "+
						"statement than the last one (an old one never promotes again): ask for a fresh one", oa)
				}
			}
		}
	}
	compact := jsontext.Value(raw)
	if err := compact.Compact(); err != nil {
		return err
	}
	act := keyclerk.Activation{By: "break_glass", At: time.Now().UTC().Format("2006-01-02T15:04:05Z"), Statement: compact}
	// the floor first: a crash between the two leaves a floor without an activation (promote again with a newer
	// statement), never an activation a replayed statement could recreate
	if err := writeFileAtomic(floorPath, []byte(st["at"].(string)+"\n")); err != nil {
		return fmt.Errorf("%s: %w; the promotion is not recorded", floorPath, err)
	}
	if err := agent.WriteActivation(path, act); err != nil {
		return fmt.Errorf("%s: %w; the promotion is not recorded", path, err)
	}
	fmt.Printf("promoted: node %s of edge %s by the site key's statement of %s (%s).\n", pub[:16], c.Edge, st["at"], st["reason"])
	if c.Mode != agent.Enforce {
		fmt.Println("next: this agent runs in shadow mode; set \"mode\": \"enforce\" in agent.json and restart it, " +
			"or it applies nothing.")
	}
	fmt.Println("the agent reports this activation (break_glass) from its next report; the desk records it and raises " +
		"its incident.")
	return nil
}

// PromotionFloorName is the file in the state directory holding the newest promotion statement time this node took.
const PromotionFloorName = "promotion-floor"

// writeFileAtomic writes path through a temporary file in its directory, then renames it.
func writeFileAtomic(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// wallNow is the wall clock promote reads; tests set it.
var wallNow = func() time.Time { return time.Now().UTC() }

// promotionNow is the time a promotion statement is judged at: the wall clock, or the newest signed time this edge has
// verified when that is later, so a node whose clock was set back cannot take an expired statement (KeyClerk's rule
// for relay statements, max(now, newest)). The state is read without the agent's lock: promote runs beside it.
func promotionNow(stateDir string, wall time.Time) (time.Time, error) {
	rec, err := state.Peek(stateDir)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w; the newest signed time this edge holds cannot be read, so no promotion "+
			"is judged: restore the state directory, or re-enrol the node", err)
	}
	if rec.Floors.Newest == "" {
		return wall, nil
	}
	newest, err := kcedge.ParseTime(rec.Floors.Newest)
	if err != nil {
		return time.Time{}, fmt.Errorf("the stored newest signed time: %w", err)
	}
	if newest.After(wall) {
		return newest, nil
	}
	return wall, nil
}

// coldSpareMayEnforce refuses enforce mode on a node that pins the site key until its promotion is recorded: the
// rule of decision 0028's cold spare (point 1), where one node applies at a time. Only a spare pins the site key (the
// operations guide, "A spare node"), and a spare changes nothing until the site key's statement made it the active
// node: without this, "mode": "enforce" alone made a spare apply leases beside the active node, with no activation
// in its report and no incident at the desk. Decision 0028's Option A (two whole edges, both enforcing) lifts this
// rule by its own profile when it is built; it is the cold spare's, not every two-node edge's.
// hardensInShadow says whether this node, in shadow mode, keeps its own bastion hardened: a cold spare does (it pins
// the site key; decision loop D1, 2026-11-30); any other node in shadow mode changes nothing, so a trial beside an
// operator's bastion never turns off what its people use. A copied agent.json carries the pin with it: the agent
// says at start that it hardens, and the guide warns against copying the pin into a canary.
func hardensInShadow(c *Config) bool {
	return c.Mode != agent.Enforce && c.Pins.SiteKey != ""
}

func coldSpareMayEnforce(c *Config) error {
	if c.Mode != agent.Enforce || c.Pins.SiteKey == "" {
		return nil
	}
	path := filepath.Join(c.StateDir, agent.ActivationName)
	act, err := agent.ReadActivation(path)
	if err != nil {
		return fmt.Errorf("enforce mode on a spare (pins.site_key is set): its activation cannot be read: %w; run "+
			"relikey-agent promote again with the site key's promotion statement, or use shadow mode", err)
	}
	if act == nil {
		return errors.New("enforce mode on a spare (pins.site_key is set) needs a recorded promotion, and " + path +
			" holds none: sign a promotion statement with the site key and run relikey-agent promote -statement FILE " +
			"first, or keep \"mode\": \"shadow\" (the operations guide, A spare node, Take over)")
	}
	// The recorded promotion is checked again, not only read (security review 2026-12): a hand-written activation,
	// or one recorded for another node or edge, does not let a spare enforce. Its age is not checked here: a promotion
	// stays in force until the node is re-enrolled.
	again := func(why string) error {
		return fmt.Errorf("enforce mode on a spare: the promotion recorded in %s %s; run relikey-agent promote "+
			"-statement FILE with the site key's statement for this node, or keep \"mode\": \"shadow\"", path, why)
	}
	if act.By != "break_glass" {
		return again(fmt.Sprintf("is by %q, and a spare enforces only on the site key's promotion statement", act.By))
	}
	v, err := kcedge.Parse(act.Statement)
	if err != nil {
		return again("carries no readable statement")
	}
	st, err := kcedge.VerifySite(v, c.Pins.SiteKey, c.Edge, "promotion", time.Time{})
	if err != nil {
		return again("does not verify against pins.site_key for this edge: " + err.Error())
	}
	key, err := enrolmentKey(c.EnrolmentKeyFile)
	if err != nil {
		return err
	}
	if pub := hex.EncodeToString(key.Public().(ed25519.PublicKey)); st["node_key"] != pub {
		return again(fmt.Sprintf("names node %v, not this node", st["node_key"]))
	}
	return nil
}

// maxPromoteAge: promote refuses a node whose last verified bundle is older (unless -stale-ok), below the shortest
// lease class horizon.
const maxPromoteAge = time.Hour

// parseVerifyTime reads the state's wall_at_verify; the zero time when absent or unreadable.
func parseVerifyTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}
