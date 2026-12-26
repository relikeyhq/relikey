# SPDX-License-Identifier: EUPL-1.2
"""Mutation check for the verifier: remove one guard at a time, the tests must fail every time.

A guard whose removal leaves the tests green is untested. Equivalent mutants are left out with the reason:
- a key listed twice in a multi-signed object: the signer list then never equals the deduplicated required set, so
  it is refused by the next check either way; the explicit check stays for the reference's message.
- the pinned-key comparison in Unseal: the signature is verified with the pinned key right after, so a different key
  is refused either way; the comparison stays for the reference's message. Run from agent/:  python mutants.py
Each mutant names the file, the exact text and its replacement; the file is restored after every run.

    python mutants.py                   every mutant (main, the nightly run, before a release)
    python mutants.py --changed BASE    the mutants a change since BASE can affect (a pull request): those in a changed
                                        file or in a package whose tests or test data changed; a change to a shared
                                        test helper, this script, build.py or a go.mod/go.sum runs all of them
    python mutants.py --shard 2/4       the second of four deterministic parts of the list (CI runs them in parallel)
"""
import argparse
import hashlib
import json
import os
import posixpath
import subprocess
import sys
from pathlib import Path

K = Path("internal/kcedge")
A = Path("internal/apply")
G = Path("internal/agent")
MUTANTS = [
    ("the ceiling policy is not run on the tick", G / "agent.go",
     "kcedge.LiveAt(*rec.Bundle, a.nodePins(), now, start, kcedge.CeilingPolicyGo)",
     "kcedge.LiveAt(*rec.Bundle, a.nodePins(), now, start, nil)"),
    ("the ceiling refuses no one", K / "ceiling.go",
     "\tif !inside {\n", "\tif false {\n"),
    ("two people may share a username", A / "apply.go",
     "if p, seen := person[l.Username]; seen && p != l.Person {", "if false {"),
    ("roles without a lease are kept", A / "apply.go",
     "if _, ok := du.Roles[role]; !ok && ou.Roles[role].Active {", "if false {"),
    ("users without a lease are kept", A / "apply.go",
     "add(Action{Kind: DeleteUser, Username: name, UserID: ou.ID, Why: \"no live lease\"})", ""),
    ("orphaned sessions stay open", A / "apply.go",
     "\tfor _, s := range o.Orphans {", "\tfor _, s := range o.Orphans[:0] {"),
    ("a session still signing in is closed as an orphan", A / "apply.go",
     "if s.AccountID == \"\" && s.Account == \"\" && len(s.Targets) == 0 {", "if false {"),
    ("an unmanaged account holding a governed role goes unreported", A / "governed.go",
     "if g.Active && governed[g.Role] &&", "if false && g.Active && governed[g.Role] &&"),
    ("an ungoverned role on an unmanaged account is reported", A / "governed.go",
     "if g.Active && governed[g.Role] &&", "if g.Active &&"),
    ("an expired grant on an unmanaged account is reported", A / "governed.go",
     "(now.IsZero() || g.Expires == nil || g.Expires.After(now))", "true"),
    ("a governed-roles file that is not a SCIM list reads as nothing governed", A / "governed.go",
     "if !slices.Contains(l.Schemas, scimList) {", "if false {"),
    ("a malformed governed_roles is read as absent", Path("internal/kcedge") / "bundle.go",
     "governed, why := governedRoles(obj)", "governed, why := governedRoles(obj)\n\twhy = \"\""),
    ("the clerk's signed governed roles are ignored", Path("internal/agent") / "agent.go",
     "if desired.Governed != nil {", "if false {"),
    ("a rogue-account finding is emitted on every tick", Path("internal/agent") / "emit.go",
     "if a.rogue[name] == current[name] {", "if false {"),
    ("an unchanged state record is written again (flash wear, AG-14)", Path("internal/state") / "state.go",
     "if s.cur != -1 && bytes.Equal(body, s.body) {", "if false {"),
    ("the status files are written on every idle tick (flash wear)", G / "agent.go",
     "unchanged := a.statusKey != nil && bytes.Equal(key, a.statusKey)",
     "unchanged := false && bytes.Equal(key, a.statusKey)"),
    ("a changed status waits for the heartbeat", G / "agent.go",
     "unchanged := a.statusKey != nil && bytes.Equal(key, a.statusKey)",
     "unchanged := a.statusKey != nil || bytes.Equal(key, a.statusKey)"),
    ("an idle agent's status is never written again (no heartbeat: a live agent looks stalled)", G / "agent.go",
     "if !force && unchanged && time.Since(a.statusAt) < a.StatusHeartbeat {", "if !force && unchanged {"),
    ("a failing metrics copy rewrites the status on every tick (flash wear)", G / "agent.go",
     "\tst.MetricsDirFailures = 0\n", ""),
    ("a same-content bundle with a new serial is not stored (its floors are lost: an older bundle replays)",
     G / "agent.go", "\trec.Floors, rec.Bundle = applied.State, got.Bundle\n\trec.BootID, rec.BootAtVerify",
     "\tif d, _ := kcedge.ContentDigest(*got.Bundle, a.Pins); d == a.digest {\n\t\treturn\n\t}\n"
     "\trec.Floors, rec.Bundle = applied.State, got.Bundle\n\trec.BootID, rec.BootAtVerify"),
    ("an address the desk learns after the lease went live is never asked for again", Path("internal/agent") / "agent.go",
     "|| (f.ok && !f.has && time.Since(f.tried) >= noAddressRetry)", "|| (false && f.ok && !f.has && time.Since(f.tried) >= noAddressRetry)"),
    ("a transient read of the bastion is not asked again within the tick", Path("internal/agent") / "agent.go",
     "if err == nil || attempt >= readAttempts ||", "if true || err == nil || attempt >= readAttempts ||"),
    ("a permanent read failure is asked again", Path("internal/agent") / "agent.go",
     "|| !bastion.Transient(err) ||", "|| false ||"),
    ("a read is asked again past the tick", Path("internal/agent") / "agent.go",
     "|| time.Now().Add(wait).After(budget) {", "|| (false && time.Now().Add(wait).After(budget)) {"),
    ("the agent's changes are not emitted as events", Path("internal/agent") / "agent.go",
     "a.emitApplied(res.Applied)", "_ = res.Applied"),
    ("a held or changed long-poll answer waits the full interval", Path("internal/agent") / "agent.go",
     "(r.held >= max(heldMin, a.Wait/2) || changed)", "(false && changed)"),
    ("an immediate unchanged answer is polled again at once (a tight loop)", Path("internal/agent") / "agent.go",
     "(r.held >= max(heldMin, a.Wait/2) || changed)", "(true || changed)"),
    ("an unchecked tick resolves a finding", Path("internal/agent") / "emit.go",
     "return // no check ran this tick: the last reported state stands", "_ = 0 // no check ran this tick"),
    ("an unchecked account's finding is not carried forward", Path("internal/agent") / "emit.go",
     "(o.RoguePartial || o.RogueUnchecked[name])", "(false && o.RogueUnchecked[name])"),
    ("a replayed fleet report is accepted", Path("../fleet/internal/fleet") / "inventory.go",
     "if e.Last != nil && r.Seq <= e.Last.Seq {", "if false {"),
    ("a fleet report with a stray clock is accepted", Path("../fleet/internal/fleet") / "inventory.go",
     "if d := r.At.Sub(now); d > fleetproto.Skew || d < -fleetproto.Skew {", "if d := r.At.Sub(now); false && d > fleetproto.Skew {"),
    ("a fleet report's signature is not checked", Path("pkg/fleetproto") / "report.go",
     "if !ed25519.Verify(key, message(raw), sig) {", "if false && !ed25519.Verify(key, message(raw), sig) {"),
    ("a silent edge is never marked silent", Path("../fleet/internal/fleet") / "inventory.go",
     "if e.Last != nil && now.Sub(e.LastSeen) > inv.silence {", "if false {"),
    ("a fleet answer other than 204 counts as delivered", Path("pkg/fleetproto") / "client.go",
     "if resp.StatusCode != http.StatusNoContent {", "if false {"),
    ("the agent reports to the fleet on every tick", Path("internal/agent") / "agent.go",
     "if !a.fleetLast.IsZero() && time.Since(a.fleetLast) < a.Pull {", "if false {"),
    ("an unreadable user without a live lease is kept", Path("internal/apply") / "apply.go",
     "if d.Users[name] != nil || ou == nil {", "if true || d.Users[name] != nil || ou == nil {"),
    ("an ended lease keeps its role while a close fails", Path("internal/apply") / "apply.go",
     "if ou.Roles[role].Active {", "if false {"),
    ("the agent changes the bastion in shadow mode", Path("internal/agent") / "agent.go",
     "case a.Mode != Enforce && !a.HardenInShadow:", "case false:"),
    ("a node in shadow mode that is not a spare hardens its bastion", Path("internal/agent") / "agent.go",
     "case a.Mode != Enforce && !a.HardenInShadow:", "case a.Mode != Enforce && false:"),
    ("a spare in shadow mode leaves its bastion weak", Path("internal/agent") / "agent.go",
     "case a.Mode != Enforce && !a.HardenInShadow:", "case a.Mode != Enforce:"),
    ("a node that pins no site key hardens in shadow mode", Path("cmd/relikey-agent") / "promote.go",
     "return c.Mode != agent.Enforce && c.Pins.SiteKey != \"\"", "return c.Mode != agent.Enforce"),
    ("the agent never restores the bastion's hardening", Path("internal/agent") / "agent.go",
     "if err := h.Harden(ctx); err != nil {", "if err := error(nil); err != nil {"),
    ("a credential no lease grants stays on a leased account", A / "apply.go",
     "\n\t\tfor _, c := range ou.Credentials {", "\n\t\tfor _, c := range ou.Credentials[:0] {"),
    ("a revocation whose close fails keeps the other credentials", A / "apply.go",
     'add(Action{Kind: DeleteCredential, Username: name, UserID: ou.ID, Credential: c, Why: "no live lease"})', "_ = c"),
    ("credentials that cannot be listed read as none", A / "apply.go",
     "ou.Credentials, err = bas.Credentials(ctx, u.ID)", "ou.Credentials, _ = bas.Credentials(ctx, u.ID)"),
    # enrolment-key rotation (#26)
    ("a key the desk did not take is promoted", Path("internal/keyclerk") / "keyclerk.go",
     "if err != nil || !accepted(s2) {", "if err != nil {"),
    ("a refused key is never retried with the staged key", Path("internal/keyclerk") / "keyclerk.go",
     "next := c.Rotation.Next()", "next := ed25519.PrivateKey(nil)"),
    ("an interrupted promotion is read as a handover", Path("internal/enrolkey") / "enrolkey.go",
     "case k.old != nil && k.old.Equal(k.current):", "case false:"),
    ("the old key is not kept for the fleet", Path("internal/enrolkey") / "enrolkey.go",
     "if err := writeKey(k.o.old(), k.current); err != nil {", "if err := error(nil); err != nil {"),
    ("a rotation that changes the edge's officer is taken", Path("internal/enrolkey") / "enrolkey.go",
     "if f.OfficerKey != o.OfficerKey {", "if false {"),
    ("a second rotation is staged before the fleet took the first", Path("internal/enrolkey") / "enrolkey.go",
     "case k.next != nil && k.old != nil:", "case false:"),
    # a role removed behind the agent (edge protocol 1.4 lease_ended_early; TestTheRemovalSaysWhoAndWhat)
    ("a role still held is reported as removed outside", Path("internal/agent") / "agent.go",
     "if g, ok := ou.Roles[role]; ok && g.Active {", "if g, ok := ou.Roles[role]; ok && g.Active && false {"),
    ("a lease already ended is reported as a removal", Path("internal/agent") / "agent.go",
     "if !live || (!d.Now.IsZero() && !end.After(d.Now)) {", "if !live {"),
    # the person on a bastion account (decision 0030 point 1)
    ('the agent manages accounts it did not make', Path('internal/apply') / 'apply.go',
     '\t\tif !Managed(u.Description) {', '\t\tif !Managed(u.Description) && false {'),
    ('any text after the marker counts as a person', Path('internal/apply') / 'apply.go',
     '\treturn ok && plainAnchor(p)', '\treturn ok && (plainAnchor(p) || true)'),
    ('a person with a separator is a plain anchor', Path('internal/apply') / 'apply.go',
     '|| strings.Contains(s, "|") {', '|| strings.Contains(s, "|") && false {'),
    ('a person with a control character is a plain anchor', Path('internal/apply') / 'apply.go',
     '\treturn !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })', '\treturn true || !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })'),
    ('an account made for a person does not name the person', Path('internal/apply') / 'apply.go',
     'ok && d.DescribesAccounts() && plainAnchor(a.Person) {', 'ok && d.DescribesAccounts() && plainAnchor(a.Person) && false {'),
    # phoned unlock in the tick and the ceiling (decision 0030)
    ('self-service unlock works with the option off', Path("cmd/relikey-agent") / 'unlock.go',
     '\t\tif !c.Unlock.SelfService {', '\t\tif false {'),
    ('the ceiling allows a phoned unlock before it has unlock rules', Path("internal/kcedge") / "ceiling.go",
     '\tif e.Kind == "unlock" {', '\tif false {'),
    ('a grant applies on a node that never verified a bundle', Path("internal/agent") / "unlock.go",
     'usable := rec.Bundle != nil && !rec.Ended', 'usable := !rec.Ended'),
    ('a grant applies on an ended edge', Path("internal/agent") / "unlock.go",
     'usable := rec.Bundle != nil && !rec.Ended', 'usable := rec.Bundle != nil'),
    ('the tick applies a grant the ceiling refuses', Path("internal/agent") / "unlock.go",
     'if err := judge(g.Person, g.Target, g.Role, g.Minutes); err != nil {', 'if err := judge(g.Person, g.Target, g.Role, g.Minutes); err != nil && false {'),
    # phoned unlock at the edge (decision 0030, C-08): internal/unlock, every guard
    ('an unlock takes a plain ed25519 key', Path("internal/unlock") / 'sshkey.go',
     'if !slices.Contains(KeyTypes, f[0]) {', 'if !slices.Contains(KeyTypes, f[0]) && false {'),
    ('an unlock takes a key made for a web application', Path("internal/unlock") / 'sshkey.go',
     'if !strings.HasPrefix(k.Application, "ssh:") {', 'if !strings.HasPrefix(k.Application, "ssh:") && false {'),
    ("a proof by another key than the challenge's is taken", Path("internal/unlock") / 'sshsig.go',
     'if !bytes.Equal(pub, k.Blob) {', 'if !bytes.Equal(pub, k.Blob) && false {'),
    ('a proof in another namespace is taken', Path("internal/unlock") / 'sshsig.go',
     'if string(ns) != Namespace {', 'if string(ns) != Namespace && false {'),
    ('a proof made without touching the key is taken', Path("internal/unlock") / 'sshsig.go',
     'if flags&FlagUserPresent == 0 {', 'if flags&FlagUserPresent == 0 && false {'),
    ('a proof made without the PIN is taken where the PIN is required', Path("internal/unlock") / 'sshsig.go',
     'if requirePIN && flags&FlagUserVerified == 0 {', 'if requirePIN && flags&FlagUserVerified == 0 && false {'),
    ("an ed25519 security key's proof is not verified", Path("internal/unlock") / 'sshsig.go',
     'if len(s) != ed25519.SignatureSize || !ed25519.Verify(k.ed, d, s) {', 'if len(s) != ed25519.SignatureSize {'),
    ("a P-256 security key's proof is not verified", Path("internal/unlock") / 'sshsig.go',
     'if !ecdsa.Verify(k.ec, digest[:], new(big.Int).SetBytes(rb), new(big.Int).SetBytes(sb)) {', 'if !ecdsa.Verify(k.ec, digest[:], new(big.Int).SetBytes(rb), new(big.Int).SetBytes(sb)) && false {'),
    ('a challenge takes a person who is not an anchor', Path("internal/unlock") / 'unlock.go',
     'if !anchor.MatchString(person) {', 'if !anchor.MatchString(person) && false {'),
    ('a challenge takes a target the edge does not have', Path("internal/unlock") / 'unlock.go',
     'role, ok := p.Targets[target]\n\tif !ok {', 'role, ok := p.Targets[target]\n\tif !ok && false {'),
    ("a challenge asks for more than the edge's maximum", Path("internal/unlock") / 'unlock.go',
     'if minutes < 1 || minutes > p.MaxMinutes {', 'if minutes < 1 {'),
    ('challenges are not capped per hour', Path("internal/unlock") / 'unlock.go',
     'if recent >= p.ChallengesPerHour {', 'if recent >= p.ChallengesPerHour && false {'),
    ('a new challenge leaves the old one for the same person and target', Path("internal/unlock") / 'unlock.go',
     'return x.Person == person && x.Target == target && x.Entry == entry\n',
     'return x.Person == person && x.Target == target && x.Entry == entry && false\n'),
    ('an unproven challenge unlocks', Path("internal/unlock") / 'unlock.go',
     'if !ch.Proven {', 'if !ch.Proven && false {'),
    ('a locked-out entry unlocks', Path("internal/unlock") / 'unlock.go',
     'if until, locked := st.locked(c, p, entry); locked {', 'if until, locked := st.locked(c, p, entry); locked && false {'),
    ("one entry's lock-out locks out the other", Path("internal/unlock") / 'unlock.go',
     'if until, locked := st.locked(c, p, entry); locked {', 'if until, locked := st.locked(c, p, EntryAdmin); locked {'),
    ("the approver's code may grant more minutes than asked", Path("internal/unlock") / 'unlock.go',
     'if minutes < 1 || minutes > ch.Minutes {', 'if minutes < 1 {'),
    ('any code unlocks', Path("internal/unlock") / 'unlock.go',
     'subtle.ConstantTimeCompare([]byte(normaliseCode(code)), []byte(want)) != 1', 'subtle.ConstantTimeCompare([]byte(normaliseCode(code)), []byte(want)) != 1 && false'),
    ('a challenge survives three wrong codes', Path("internal/unlock") / 'unlock.go',
     'if st.Pending[i].Wrong >= p.WrongPerChallenge {', 'if st.Pending[i].Wrong >= p.WrongPerChallenge && false {'),
    ('five wrong codes do not lock out', Path("internal/unlock") / 'unlock.go',
     'if st.countWrong(c, entry) >= p.WrongPerHour {', 'if st.countWrong(c, entry) >= p.WrongPerHour && false {'),
    ('a grant survives a reboot', Path("internal/unlock") / 'unlock.go',
     'if g.From.Boot == c.BootID() && c.Boot()-g.From.Up', 'if c.Boot()-g.From.Up'),
    ('a grant outlives its minutes', Path("internal/unlock") / 'unlock.go',
     'c.Boot()-g.From.Up < time.Duration(g.Minutes)*time.Minute {', 'true {'),
    ('a reboot shortens a lock-out', Path("internal/unlock") / 'unlock.go',
     'if m.Boot != c.BootID() {\n\t\treturn c.Boot()\n\t}\n', ''),
    ('a challenge outlives its life', Path("internal/unlock") / 'unlock.go',
     'return !alive(x.Made, p.ChallengeLife)\n', 'return !alive(x.Made, p.ChallengeLife) && false\n'),
    ('the hourly wrong-code limit may be loosened', Path("internal/unlock") / 'unlock.go',
     'p.WrongPerHour < 1 || p.WrongPerHour > 10', 'p.WrongPerHour < 1 || p.WrongPerHour > 100'),
    ('the lock-out may be shortened below 10 minutes', Path("internal/unlock") / 'unlock.go',
     'case p.Lockout < 10*time.Minute:', 'case p.Lockout < 0:'),
    # the bundle's dropped member (edge protocol 1.6): informs, never grants, but a malformed one refuses the bundle
    ("a malformed dropped member is read as absent", Path("internal/kcedge") / "bundle.go",
     "\tif why := droppedError(obj); why != \"\" {", "\tif why := droppedError(obj); false {"),
    ("a dropped reason may run past 200 characters", Path("internal/kcedge") / "bundle.go",
     "!ok || n == 0 || n > droppedTextMax", "!ok || n == 0"),
    ("a dropped entry may carry another member", Path("internal/kcedge") / "bundle.go",
     "if !ok || len(m) != 2 {", "if !ok {"),
    # the site key's promotion statement and the spare's promotion (decision 0028, edge protocol 1.5 section 14)
    ("a site statement for another edge is taken", Path("internal/kcedge") / "site.go",
     "\tif st[\"edge\"] != edge {", "\tif false {"),
    ("a provisional statement serves as a promotion", Path("internal/kcedge") / "site.go",
     "\tif st[\"purpose\"] != purpose {", "\tif false {"),
    ("a site statement's reason may be empty", Path("internal/kcedge") / "site.go",
     "!ok || n < 3 || n > 300", "!ok || n < 0 || n > 300"),
    ("a statement for another node promotes this one", Path("cmd/relikey-agent") / "promote.go",
     "\tif st[\"node_key\"] != pub {", "\tif false {"),
    ("an old promotion statement promotes again", Path("cmd/relikey-agent") / "promote.go",
     "floor != \"\" && floor >= st[\"at\"].(string)", "floor != \"\" && false"),
    ("a node promoted before the promotion floor is promoted again by the same statement",
     Path("cmd/relikey-agent") / "promote.go",
     "oa >= st[\"at\"].(string)", "false && oa >= st[\"at\"].(string)"),
    # edge protocol 1.6: a promotion is kc-edge-site-v2 and promotes only before its not_after, in the trusted time
    ("an expired promotion statement promotes", Path("internal/kcedge") / "site.go",
     "!now.IsZero() && now.After(na)", "false && now.After(na)"),
    ("a promotion statement may live longer than a day", Path("internal/kcedge") / "site.go",
     "|| na.After(at.Add(SiteMaxHours*time.Hour))", "|| false && na.After(at.Add(SiteMaxHours*time.Hour))"),
    ("a promotion statement may end at its own at", Path("internal/kcedge") / "site.go",
     "if !at.Before(na) ||", "if false && !at.Before(na) ||"),
    ("a clock set back revives an expired promotion", Path("cmd/relikey-agent") / "promote.go",
     "	if newest.After(wall) {", "	if false {"),
    # a rotation that could not finish where the key is kept (#134)
    ("a staged rotation is taken where the swap cannot rename", Path("internal/enrolkey") / "enrolkey.go",
     "\tif swapErr != nil {\n\t\treturn nil, swapErr", "\tif false {\n\t\treturn nil, swapErr"),
    ("a key mounted as a file of its own passes", Path("internal/enrolkey") / "swappable.go",
     "\tif own {", "\tif own && false {"),   # `own` stays used: "if false" alone fails to build on Linux
    ("an unwritable key directory passes", Path("internal/enrolkey") / "swappable.go",
     "probe, err := os.CreateTemp(dir, \".relikey-swap-probe-*\")",
     "probe, err := os.CreateTemp(os.TempDir(), \".relikey-swap-probe-*\")"),
    ("the mount table is never matched", Path("internal/enrolkey") / "swappable.go",
     "if unescapeMount(f[4]) == want {", "if f[4] == want+\"!\" {"),
    ("a handover's old key need not be the one the fleet holds", Path("pkg/fleetproto") / "handover.go",
     "case h.OldKey != hex.EncodeToString(key):", "case false:"),
    ("a handover without the old key's signature is taken", Path("pkg/fleetproto") / "handover.go",
     "case !ed25519.Verify(key, handoverMessage(raw), oldSig):", "case false:"),
    ("a handover without the new key's signature is taken", Path("pkg/fleetproto") / "handover.go",
     "case !ed25519.Verify(next, handoverMessage(raw), newSig):", "case false && !ed25519.Verify(next, handoverMessage(raw), newSig):"),
    ("a statement for another key is handed over", Path("pkg/fleetproto") / "handover.go",
     'case node == nil || node["enrolment_key"] != newKey:', 'case false && node["enrolment_key"] != newKey:'),
    ("the edge reports with the new key before the fleet refuses the old one", Path("pkg/fleetproto") / "client.go",
     "if next != nil && errors.Is(err, ErrRefused) {", "if next != nil {"),
    ("the old key is never retired", Path("pkg/fleetproto") / "client.go", "c.Rotation.Retire()", "_ = c.Rotation"),
    ("an approved rotation does not move a configured edge", Path("../fleet/internal/fleet") / "server.go",
     "out[r.Edge] = ed25519.PublicKey(k)", "_ = k"),
    ("a rotation is approved without the officer's passkey", Path("../fleet/internal/enrol") / "rotation.go",
     "if _, err := rp.Verify(sig, reg.Officers[i], st, now); err != nil {",
     "if _, err := rp.Verify(sig, reg.Officers[i], st, now); false && err != nil {"),
    ("a rotation is approved on fewer than 80 bits of the new key", Path("../fleet/internal/enrol") / "rotation.go",
     "case len(typed) < MinTypedKey ||", "case len(typed) < 1 ||"),
    ("a lease's role may reach targets the lease does not name", Path("internal/apply") / "apply.go",
     "if len(extra) > 0 {", "if false && len(extra) > 0 {"),
    ("a lease without a target is applied", Path("internal/apply") / "apply.go",
     'if l.Username == "" || l.Role == "" || l.Target == "" {', 'if l.Username == "" || l.Role == "" {'),
    ("outside text may rearrange the edge page", Path("internal/agent") / "page.go",
     "return utf8.RuneError", "return r + 0*utf8.RuneError"),
    ("a fleet report's fields may hold any text", Path("pkg/fleetproto") / "report.go",
     "if err := r.Check(); err != nil {", "if err := r.Check(); false && err != nil {"),
    ("the fleet answers any Host (DNS rebinding)", Path("../fleet/internal/fleet") / "server.go",
     'if ip := net.ParseIP(strings.Trim(host, "[]")); !(host == "localhost" || (ip != nil && ip.IsLoopback())) {',
     'if ip := net.ParseIP(strings.Trim(host, "[]")); false && !(host == "localhost" || (ip != nil && ip.IsLoopback())) {'),
    ("one operator pushes out another's sessions", Path("../fleet/internal/page") / "page.go",
     "if mine >= maxPerPerson {", "if false && mine >= maxPerPerson {"),
    ("the fleet page takes an answer from another issuer", Path("../fleet/internal/page") / "page.go",
     'if iss := r.URL.Query().Get("iss"); iss != "" && iss != p.Cfg.Issuer {', "if false {"),
    ("a registry change without a device-bound signature is taken", Path("../fleet/internal/registry") / "registry.go", "case !bound:", "case false && !bound:"),
    ("an officer is removed without a majority", Path("../fleet/internal/registry") / "registry.go",
     "if _, kept := next.officer(o.ID); !kept && !majority {", "if _, kept := next.officer(o.ID); false && !kept && !majority {"),
    ("an added officer need not prove their passkey", Path("../fleet/internal/registry") / "registry.go", "if _, ok := added[o.ID]; !ok {", "if _, ok := added[o.ID]; false && !ok {"),
    ("an older registry can come back", Path("../fleet/internal/registry") / "registry.go", "case next.Version != cur.Version+1:", "case false:"),
    ("a registry change need not name its previous", Path("../fleet/internal/registry") / "registry.go", "case next.Previous != cur.Hash():", "case false:"),
    ("an anchor without every officer's proof is taken", Path("../fleet/internal/registry") / "registry.go", "if _, ok := signed[o.ID]; !ok {", "if _, ok := signed[o.ID]; false && !ok {"),
    ("a passkey signed for another relying party is taken", Path("../fleet/internal/registry") / "webauthn.go",
     "if subtle.ConstantTimeCompare(raw[:32], want[:]) != 1 {", "if false && subtle.ConstantTimeCompare(raw[:32], want[:]) != 1 {"),
    ("a passkey signed on another origin is taken", Path("../fleet/internal/registry") / "webauthn.go", "case cd.Origin != origin:", "case false:"),
    ("a passkey signature without user verification is taken", Path("../fleet/internal/registry") / "webauthn.go",
     "if a.flags&flagUP == 0 || a.flags&flagUV == 0 {", "if false {"),
    ("a passkey signature for another statement is taken", Path("../fleet/internal/registry") / "webauthn.go",
     "case subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(base64.RawURLEncoding.EncodeToString(challenge))) != 1:",
     "case false && subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(base64.RawURLEncoding.EncodeToString(challenge))) != 1:"),
    ("a presentation without the code's secret is taken", Path("../fleet/internal/enrol") / "enrol.go",
     "case p.Slot != s.ID || !hmac.Equal([]byte(hash(p.Secret)), []byte(s.SecretHash)):",
     "case false && (p.Slot != s.ID || !hmac.Equal([]byte(hash(p.Secret)), []byte(s.SecretHash))):"),
    ("a presented key need not prove possession", Path("../fleet/internal/enrol") / "enrol.go",
     "if !ed25519.Verify(key, presentMessage(fleet, s.ID, s.SecretHash), sig) {",
     "if false && !ed25519.Verify(key, presentMessage(fleet, s.ID, s.SecretHash), sig) {"),
    ("a second key replaces the first for a slot", Path("../fleet/internal/enrol") / "enrol.go", 'case s.Active || s.Key != "":', "case s.Active:"),
    ("a short typed fingerprint check is taken", Path("../fleet/internal/enrol") / "enrol.go", "if len(typed) < MinTyped {", "if len(typed) < 1 {"),
    ("the last 16 typed characters (76 bits) are taken", Path("../fleet/internal/enrol") / "enrol.go",
     "strings.Contains(fp[:len(fp)-1], typed) ||", "strings.Contains(fp, typed) ||"),
    ("a code pins a leaf certificate", Path("../fleet/internal/enrol") / "enrol.go", "if !cert.IsCA {", "if false {"),
    ("enrolment loads without the codes' address or CA", Path("../fleet/cmd/relikey-fleet") / "main.go",
     "if c.Admin != nil && c.Page != nil && (", "if false && c.Admin != nil && c.Page != nil && ("),
    ("an activation may name another key's fingerprint", Path("../fleet/internal/enrol") / "enrol.go", "case plain(it.Fingerprint) != plain(Fingerprint(s.Key)):", "case false:"),
    ("a relay is admitted without the approver reading its screen", Path("../fleet/internal/enrol") / "enrol.go",
     'case (s.Kind == Relay || s.Kind == Site) && (it.ReadBy != a.Approver || it.ReadHow != "on site"):', "case false:"),
    ("a batch may exceed ten slots", Path("../fleet/internal/enrol") / "enrol.go", "if len(a.Items) == 0 || len(a.Items) > MaxBatch {", "if len(a.Items) == 0 {"),
    ("a slot is opened from another origin", Path("../fleet/internal/page") / "page.go",
     'return err == nil && r.Header.Get("Origin") == u.Scheme+"://"+u.Host', 'return err == nil || r.Header.Get("Origin") == u.Scheme+"://"+u.Host'),
    ("a slot is opened without a session", Path("../fleet/internal/page") / "page.go",
     'if why := p.actionRefusal(r, ok); why != "" {', 'if why := p.actionRefusal(r, ok); false && why != "" {'),
    ("a second key for a slot is answered as taken in", Path("../fleet/internal/fleet") / "server.go",
     "case errors.Is(err, enrol.ErrTaken):", "case false && errors.Is(err, enrol.ErrTaken):"),
    ("an e-mail answer to another request is taken", Path("internal/kcedge") / "sealed.go",
     'errs = append(errs, "an answer for another lease")\n\t}\n\tif obj["nonce"] != nonce {',
     'errs = append(errs, "an answer for another lease")\n\t}\n\tif false && obj["nonce"] != nonce {'),
    ("an e-mail answer for another lease is taken", Path("internal/kcedge") / "sealed.go",
     'if obj["lease_id"] != leaseID {', 'if false && obj["lease_id"] != leaseID {'),
    ("a 1.3 lease never gets its address", Path("internal/agent") / "agent.go",
     "l.leases = a.withEmails(ctx, l.leases)", "_ = l.leases"),
    ("the address is fetched on every tick", Path("internal/agent") / "agent.go",
     "if !seen || (!f.ok && time.Since(f.tried) >= 15*time.Second) ||", "if true ||"),
    ("the fleet page admits without the client role", Path("../fleet/internal/page") / "page.go",
     "case !slices.Contains(cl.Resource[p.Cfg.ClientID].Roles, p.Cfg.Role):", "case false && !slices.Contains(cl.Resource[p.Cfg.ClientID].Roles, p.Cfg.Role):"),
    ("the fleet page takes another sign-in's ID token", Path("../fleet/internal/page") / "page.go",
     "case cl.Nonce != pd.Nonce:", "case false:"),
    ("the fleet page takes a forged state", Path("../fleet/internal/page") / "page.go",
     'if r.URL.Query().Get("state") != pd.State {', "if false {"),
    ("the fleet page takes a stale sign-in", Path("../fleet/internal/page") / "page.go",
     "if !ok || p.Now().Sub(time.Unix(pd.At, 0)) > pendingTTL {", "if !ok {"),
    ("the fleet page takes any signed token as a logout", Path("../fleet/internal/page") / "page.go",
     "cl.Nonce != nil || cl.Events[logoutEvent] == nil ||", "cl.Nonce != nil ||"),
    ("a user is deleted although its session could not be closed", A / "apply.go",
     "if a.Kind == DeleteUser && closeFailed[a.Username] {", "if false {"),
    ("grants start after the shutdown signal", A / "apply.go",
     "if a.Kind.Grant() && ctx.Err() != nil {", "if false {"),
    ("sessions may run past their cap", A / "apply.go",
     "allowed > 0 && !d.Now.IsZero() &&", "allowed > 0 && false &&"),
    ("unmanaged users are planned for", A / "apply.go",
     "\t\tif o.Unmanaged[name] {\n\t\t\tp.Drift", "\t\tif false {\n\t\t\tp.Drift"),
    ("a session on a target no live role reaches stays open", A / "apply.go",
     "if !slices.ContainsFunc(o.TargetRoles[ts.TargetID], func(r string) bool { _, ok := du.Roles[r]; return ok }) {",
     "if false {"),
    ("signed bytes need not be canonical", K / "sealed.go",
     "v, err := CheckCanonical(raw)", "v, err := Parse(raw)"),
    ("the outer key id is not compared", K / "sealed.go",
     " || s.KeyID != KeyID(pinnedHex)", ""),
    ("the format inside is not checked", K / "sealed.go",
     'obj["format"] != format || ', ""),
    ("the key id inside is not checked", K / "sealed.go",
     ' || obj["key_id"] != KeyID(pinnedHex)', ""),
    ("another edge's bundle accepted", K / "bundle.go",
     "if o.b.Edge != pins.Edge {\n\t\terrs", "if false {\n\t\terrs"),
    ("an old serial accepted", K / "bundle.go",
     "if *o.b.Serial <= state.Serial {", "if false {"),
    ("issued in the future accepted", K / "bundle.go",
     "if o.issued.After(now.Add(Skew)) {", "if false {"),
    ("the clock may go back", K / "bundle.go",
     "if now.Before(newest.Add(-Skew)) {", "if false {"),
    ("an issue time before the newest accepted", K / "bundle.go",
     "if o.issued.Before(newest.Add(-Skew)) {", "if false {"),
    ("module hashes and release not checked", K / "bundle.go",
     "errs = append(errs, checkPolicy(o.b.Policy, pins)...)", "_ = checkPolicy"),
    ("leases without a ceiling accepted", K / "bundle.go",
     "if len(*o.b.Leases) > 0 || len(*o.b.VisitLeases) > 0 {", "if false {"),
    ("the held ceiling may disappear", K / "bundle.go",
     "if floor != 0 {", "if false {"),
    ("the ceiling does not narrow offline validity", K / "bundle.go",
     "min(classHorizon, offlineCap)", "min(classHorizon, offlineCap+1000000)"),
    ("revoked leases stay live", K / "bundle.go",
     "age <= time.Duration(horizon)*time.Hour &&\n\t\t\t!slices.Contains(*b.Revoked, x.LeaseID)",
     "age <= time.Duration(horizon)*time.Hour"),
    ("revoked visit leases stay live", K / "bundle.go",
     "age <= time.Duration(offlineCap)*time.Hour &&\n\t\t\t!slices.Contains(*b.Revoked, x.LeaseID) {",
     "age <= time.Duration(offlineCap)*time.Hour {"),
    # edge protocol 1.8 and 1.9 (KeyClerk 0.32.0): rolling windows, the officer's bindings, the active node
    ("a rolled window past its membership's end is live", K / "bundle.go",
     "until.After(ends) {", "false && until.After(ends) {"),
    ("a malformed ends is read as absent", K / "bundle.go",
     "\tif why := leaseEndsError(obj); why != \"\" {", "\tif why := leaseEndsError(obj); false {"),
    ("a lease breaking its binding is live", K / "bundle.go",
     "if bindingRefusal(doc, x.Person, x.Username, x.PublicKey, x.SSHKey) != \"\" { // 1.9",
     "if false { // 1.9"),
    ("a visit lease breaking its binding is live", K / "bundle.go",
     "if bindingRefusal(doc, x.Person, x.Username, x.PublicKey, x.SSHKey) != \"\" {\n\t\t\tout.RefusedByCeiling = append(out.RefusedByCeiling, x.LeaseID)\n\t\t\tcontinue\n\t\t}\n\t\t// The offline",
     "if false {\n\t\t\tout.RefusedByCeiling = append(out.RefusedByCeiling, x.LeaseID)\n\t\t\tcontinue\n\t\t}\n\t\t// The offline"),
    ("a malformed binding is taken", K / "bundle.go",
     "errs = append(errs, bindingErrors(b, c[\"persons\"])...)", "_ = b"),
    ("a malformed active is read as absent", K / "bundle.go",
     "\tif why := activeError(obj); why != \"\" {", "\tif why := activeError(obj); false {"),
    ("a node another is named active over takes new leases", K / "bundle.go",
     "a.Active != nil && pins.NodeKey != \"\" && a.Active.NodeKey != pins.NodeKey", "false"),
    # the bastion adapter socket (relikey-bastion-v1, decision 0035)
    ("an adapter speaking another protocol is taken", Path("internal/bastion/remote") / "remote.go",
     "if b.hello.Protocol != Protocol {", "if false {"),
    ("an adapter's answer may be any length", Path("internal/bastion/remote") / "remote.go",
     "if buf.Len()+len(chunk) > MaxAnswer {", "if false {"),
    ("an adapter's not_found is not a removal done", Path("internal/bastion/remote") / "remote.go",
     "case \"not_found\":", "case \"not_found-x\":"),
    ("an adapter's transient error is not asked again", Path("internal/bastion/remote") / "remote.go",
     "case \"transient\":", "case \"transient-x\":"),
    ("an adapter may declare another product", Path("internal/bastion/remote") / "remote.go",
     "if w.Product != b.hello.Product {", "if false {"),
    ("a bastion without single sign-on is asked to bind an address", Path("internal/apply") / "apply.go",
     "if provider != \"\" && du.Email != \"\"", "if du.Email != \"\""),
    ("a lease's key is never installed on a bastion without single sign-on", Path("internal/agent") / "agent.go",
     "if a.Provider == \"\" { // a bastion without single sign-on: the lease's key is the way in (decision 0035)\n\t\tdesired.AddLeaseKeys(l.leases)\n\t}\n\toctx",
     "if false {\n\t\tdesired.AddLeaseKeys(l.leases)\n\t}\n\toctx"),
    ("a lease key of a type a visit may not install is installed", Path("internal/apply") / "apply.go",
     "\t\tkey, why := normaliseKey(l.SSHKey)\n\t\tif why != \"\" {", "\t\tkey, why := l.SSHKey, \"\"\n\t\tif why != \"\" {"),
    ("a fenced node evaluates with no node key", Path("internal/agent") / "agent.go",
     "kcedge.LiveAt(*rec.Bundle, a.nodePins(), now", "kcedge.LiveAt(*rec.Bundle, a.Pins, now"),
    ("leases live before their start", K / "bundle.go",
     "\treturn !from.After(nowStart) && now.Before(until)", "\treturn now.Before(until)"),
    ("the ratchet ignores the wall clock (a frozen boot clock loses time)", Path("internal/clock") / "clock.go",
     "\tif wall.After(carried) {\n\t\treturn wall, boot", "\tif false {\n\t\treturn wall, boot"),
    ("a bundle goes live after a reboot without the desk's time", G / "agent.go",
     "if cur := a.Clock.BootID(); cur != \"\" && rec.BootID != cur {",
     "if cur := a.Clock.BootID(); false && cur != \"\" && rec.BootID != cur {"),
    ("a time answer held back past the wait is taken", Path("internal/kcedge") / "sealed.go",
     "\tif waited < 0 || waited > TimeMaxWait {", "\tif false {"),
    ("a time answer to another request is taken", Path("internal/kcedge") / "sealed.go",
     'if obj["nonce"] != nonce {\n\t\terrs = append(errs, "an answer to another request: replayed")\n\t}\n\tif waited',
     'if false && obj["nonce"] != nonce {\n\t\terrs = append(errs, "an answer to another request: replayed")\n\t}\n\tif waited'),
    ("starts are judged on the trusted time (a wall set forward opens a later start)", G / "agent.go",
     "\tif !ok { // no verified time in this boot: nothing starts",
     "\tstart = now\n\tif !ok { // no verified time in this boot: nothing starts"),
    # Two guards hold a lease back after a reboot until verified time arrives, each on its own: the reboot lock (a
    # stored boot other than this one, a fresh install's empty one included) and the start gate (no start anchor in
    # this boot, nothing starts). Removing either alone changes nothing a test can see, so neither is a mutant here;
    # both stay, as layers.
    ("a bundle's reductions wait for the desk's time", G / "agent.go",
     "\trec.Floors, rec.Bundle = applied.State, got.Bundle\n\tif err := a.Store.Save(rec); err != nil {\n\t\ta.Log.Error(\"cannot store the bundle's reductions\"",
     "\t_ = applied\n\tif err := error(nil); err != nil {\n\t\ta.Log.Error(\"cannot store the bundle's reductions\""),
    ("the ceiling key set is not checked", K / "bundle.go",
     "\tif !sameKeys(base, ceilingKeys) {\n\t\treturn []string{\"a ceiling has exactly \"", "\tif false {\n\t\treturn []string{\"a ceiling has exactly \""),
    ("the ceiling signature is not checked", K / "bundle.go",
     "c, _, err := UnsealValue(sealed, officerHex, CeilingFormat)", "c, _, err := Object(nil), []byte(nil), error(nil); if o, ok := sealed.(Object); ok { if b, e := rawBytes(o[\"bytes\"].(string)); e == nil { c, _ = parseSigned(b) } }"),
    # KeyClerk 0.23.0 (amendment 0014d, AG-18, modules by hash)
    ("a sealed object may carry extra members", K / "sealed.go",
     'if !ok || !sameKeys(o, []string{"bytes", "key", "key_id", "signature"}) {', "if !ok {"),
    ("non-canonical base64 accepted", K / "sealed.go",
     "if err != nil || base64.StdEncoding.EncodeToString(raw) != b64 {", "if err != nil {"),
    ("an ended notice for other enrolment keys is acted on", K / "sealed.go",
     "if !slices.Contains(keys, Value(KeyID(ownEnrolmentKey))) {", "if keys != nil && false {"),
    ("an ended notice for another edge is acted on", K / "sealed.go",
     '\tif obj["edge"] != pins.Edge {\n\t\terrs = append(errs, "an ended notice for another edge")', '\tif false {\n\t\terrs = append(errs, "an ended notice for another edge")'),
    ("a statement may lack a required signer", K / "sealed.go",
     "if !slices.Equal(slices.Sorted(slices.Values(keys)), need) {", "if len(keys) == 0 {"),
    ("a statement signature is not verified", K / "sealed.go",
     "if err != nil || !verifyHex(key, raw, s.Signature) {\n\t\t\treturn nil, fmt.Errorf(\"the signature of key", "if _ = key; err != nil {\n\t\t\treturn nil, fmt.Errorf(\"the signature of key"),
    ("a policy module may carry bytes beside its hash", K / "bundle.go",
     "if len(mods[name]) != 1 || !ok || !hex64.MatchString(sum) {", "if !ok && sum != \"\" {"),
    ("fetched module bytes are not checked against the hash", K / "bundle.go",
     "if hex.EncodeToString(sum[:]) != expectedSHA256 {", "if hex.EncodeToString(sum[:]) == \"\" {"),
    ("an unlock field may hold a separator", K / "unlock.go",
     'if f == "" || strings.ContainsAny(f, "|\\r\\n") {', 'if f == "" {'),
    ("the ceiling may name another edge", K / "bundle.go",
     'if c["edge"] != edgeID {', "if false {"),
    ("an older ceiling accepted", K / "bundle.go",
     "} else if serial < floor {", "} else if false {"),
    ("ports are not checked", K / "bundle.go",
     "if n, isInt := asInt(p); !isInt || n < 1 || n > 65535 {", "if n, isInt := asInt(p); false && (!isInt || n < 1 || n > 65535) {"),
    ("classes are not checked", K / "bundle.go",
     "if !slices.Contains(classes, v.(string)) {", "if false && !slices.Contains(classes, v.(string)) {"),
    ("the newest time does not rise", K / "bundle.go",
     "if newest.IsZero() || o.issued.After(newest) {", "if newest.IsZero() {"),
    ("strings escape like RFC 8785 (no short forms)", K / "canon.go",
     "\t\tcase '\\b':\n\t\t\tb.WriteString(`\\b`)\n", ""),
    ("names in byte order reversed", K / "canon.go",
     "slices.Sort(names)", "slices.Sort(names); slices.Reverse(names)"),
    ("-0 accepted", K / "canon.go", ' || s == "-0"', ""),
    ("integers beyond 2^53-1 accepted", K / "sealed.go", "n < 0 || n > maxSafe", "n < 0"),
    ("negative integers accepted", K / "sealed.go", "n < 0 || n > maxSafe", "n > maxSafe"),
    ("a class without a horizon is live", K / "bundle.go",
     "classHorizon, ok := (*b.Horizons)[x.Class]", "classHorizon, ok := (*b.Horizons)[x.Class], true"),
    ("loose times accepted", K / "bundle.go",
     "if !isoTime.MatchString(s) {\n\t\treturn time.Time{}", "if false {\n\t\treturn time.Time{}"),
    # W2: officer passkeys and the anchor ceremony (decision 0026 points 16, 21, 30)
    ("a registration's client data is not checked", Path('../fleet/internal/registry') / 'webauthn.go',
     'if err := checkClientData(clientDataJSON, "webauthn.create", challenge, rp.Origin); err != nil {', 'if err := checkClientData(clientDataJSON, "webauthn.create", challenge, rp.Origin); false && err != nil {'),
    ('a registration without a credential is taken', Path('../fleet/internal/registry') / 'webauthn.go',
     'case a.flags&flagAT == 0 || a.coseKey == nil:', 'case false:'),
    ('a credential id of any length is taken', Path('../fleet/internal/registry') / 'webauthn.go',
     'case len(a.credID) < 16 || len(a.credID) > MaxCredentialID:', 'case false:'),
    ('backed up but not backup eligible is taken', Path('../fleet/internal/registry') / 'webauthn.go',
     'case a.flags&flagBS != 0 && a.flags&flagBE == 0:', 'case false:'),
    ('a registered key of any kind is taken', Path('../fleet/internal/registry') / 'webauthn.go',
     'if _, err := parseCOSE(a.coseKey); err != nil {', 'if _, err := parseCOSE(a.coseKey); false && err != nil {'),
    ('a synced passkey counts as device-bound', Path('../fleet/internal/registry') / 'webauthn.go',
     'DeviceBound: a.flags&flagBE == 0}', 'DeviceBound: true}'),
    ('a passkey is registered after the anchor', Path('../fleet/internal/admin') / 'admin.go',
     '\tif len(s.d.Versions) > 0 {\n\t\treturn errAnchored\n\t}\n\tfor id, c := range s.d.Candidates {', '\tif false {\n\t\treturn errAnchored\n\t}\n\tfor id, c := range s.d.Candidates {'),
    ('one passkey serves two officers', Path('../fleet/internal/admin') / 'admin.go',
     'if id != o.ID && c.CredentialID == o.CredentialID {', 'if false && id != o.ID && c.CredentialID == o.CredentialID {'),
    ('registering again keeps the signed draft', Path('../fleet/internal/admin') / 'admin.go',
     '\tif s.d.Draft != nil {\n\t\ts.d.Draft = nil\n', '\tif false && s.d.Draft != nil {\n\t\ts.d.Draft = nil\n'),
    ('the anchor is drafted before every named officer registered', Path('../fleet/internal/admin') / 'admin.go',
     'return registry.Change{}, false, nil // someone has not registered yet', 'continue'),
    ('the draft changes while it can be signed', Path('../fleet/internal/admin') / 'admin.go',
     'if s.d.Draft != nil && now.Before(s.d.Draft.Statement.Expires) {', 'if false && s.d.Draft != nil && now.Before(s.d.Draft.Statement.Expires) {'),
    ('an expired draft can be signed', Path('../fleet/internal/admin') / 'admin.go',
     'if d == nil || !now.Before(d.Statement.Expires) {', 'if d == nil {'),
    ('an anchor signature is not verified when given', Path('../fleet/internal/admin') / 'admin.go',
     'if _, err := rp.Verify(sig, d.Registry.Officers[i], d.Statement, now); err != nil {', 'if _, err := rp.Verify(sig, d.Registry.Officers[i], d.Statement, now); false && err != nil {'),
    ('an officer signing the anchor twice counts twice', Path('../fleet/internal/admin') / 'admin.go',
     '\td.Signatures = slices.DeleteFunc(d.Signatures, func(x registry.Signature) bool { return x.Officer == sig.Officer })\n', ''),
    ('an operator not named begins a registration', Path('../fleet/internal/page') / 'officers.go',
     '\tif !p.named(s.name) {\n\t\tfail(w, http.StatusForbidden, "you are not named as a first officer: the installer names them in fleet.json (officers)")\n\t\treturn\n\t}\n\tch :=', '\tif false {\n\t\tfail(w, http.StatusForbidden, "you are not named as a first officer: the installer names them in fleet.json (officers)")\n\t\treturn\n\t}\n\tch :='),
    ('a registration challenge is used twice', Path('../fleet/internal/page') / 'officers.go',
     '\tdelete(p.challenges, p.sessionID(r)) // one use, whatever the outcome\n', ''),
    ('a registration challenge never expires', Path('../fleet/internal/page') / 'officers.go',
     'if !had || !p.Now().Before(ch.until) {', 'if !had {'),
    ('a passkey step takes a form', Path('../fleet/internal/page') / 'officers.go',
     'case ct != "application/json":', 'case false && ct != "application/json":'),
    ('a passkey step comes from another origin', Path('../fleet/internal/page') / 'page.go',
     'case !p.sameOrigin(r):', 'case false:'),
    ('a passkey step runs after the anchor', Path('../fleet/internal/page') / 'officers.go',
     'case !anchored && p.Admin.Anchor() != "":', 'case false:'),
    ('an activation step runs before the anchor', Path('../fleet/internal/page') / 'officers.go',
     'case anchored && p.Admin.Anchor() == "":', 'case false:'),
    ('a non-officer begins an activation', Path('../fleet/internal/page') / 'activate.go',
     'i := slices.IndexFunc(reg.Officers, func(o registry.Officer) bool { return o.ID == s.sub })',
     'i := slices.IndexFunc(reg.Officers, func(o registry.Officer) bool { return true })'),
    ('an enrolled name opens a new slot', Path('../fleet/internal/admin') / 'admin.go',
     'if sl.Active && sl.Name == name {', 'if false && sl.Active && sl.Name == name {'),
    ('an enrolled name is activated under a second key', Path('../fleet/internal/admin') / 'admin.go',
     'if sl.Active && names[sl.Name] {', 'if false && sl.Active && names[sl.Name] {'),
    ('a configured and an enrolled key for one name both count', Path('../fleet/internal/fleet') / 'server.go',
     'if have, ok := out[name]; ok && !have.Equal(ed25519.PublicKey(k)) {', 'if false {'),
    ('a presented key reports before its activation', Path('../fleet/internal/admin') / 'admin.go',
     '\t\tif sl.Active {\n\t\t\tout[sl.Name] = sl.Key', '\t\tif true {\n\t\t\tout[sl.Name] = sl.Key'),
    ('the enrolment route takes any number of presentations', Path('../fleet/internal/fleet') / 'server.go',
     'return s.tried <= MaxPresentPerMinute', 'return true'),
    ('refused presentations never close a slot', Path('../fleet/internal/enrol') / 'enrol.go',
     'case len(s.Refused) >= MaxRefused:', 'case false:'),
    ('a passkey step takes unknown fields', Path('../fleet/internal/page') / 'officers.go',
     '\tdec.DisallowUnknownFields()\n', ''),
    ('an operator not named is offered the passkey steps', Path('../fleet/internal/page') / 'officers.go',
     'MeNamed: p.named(s.name)', 'MeNamed: true'),
    ("the page's policy allows any inline script", Path('../fleet/internal/page') / 'page.go',
     'script-src \'"+scriptHash+"\'; ', "script-src 'unsafe-inline'; "),
    ("a second account under an officer's name registers", Path('../fleet/internal/admin') / 'admin.go',
     'if id != o.ID && c.Name == o.Name {', 'if false && id != o.ID && c.Name == o.Name {'),
    ("a passkey under your name from another account goes unflagged", Path('../fleet/internal/page') / 'officers.go',
     'if name == s.name && ok && o.ID != s.sub {', 'if false && name == s.name && ok && o.ID != s.sub {'),
    # The event chain (decision 0025 point 2)
    ("an event record skips the hash of its line", Path("pkg/events") / "chain.go",
     "next.Hash = hex.EncodeToString(sum[:])", "next.Hash = hex.EncodeToString(sum[:0])"),
    ("the verifier skips the hash of the record before", Path("pkg/events") / "chain.go",
     "case *c.Prev != head.Hash:", "case false:"),
    ("an event is written before its chain head is stored", Path("pkg/events") / "chain.go",
     "if err := c.save(next); err != nil {", "if err := error(nil); err != nil {"),
    ("a stored event sequence may go down (a number used twice)", Path("internal/state") / "state.go",
     "if h.Seq <= s.chain.Seq || h.Epoch < s.chain.Epoch {", "if false {"),
]


# Which mutants a change can affect (--changed). A mutant is judged only by the tests of its own package (main() runs
# `go test ./<package>/`), so a weakened test or test data reaches only the mutants of that package. Shared test code
# reaches every package: a change to any of these runs every mutant. Paths are relative to the repository.
HARNESS_DIRS = ("agent/internal/fakes/", "agent/internal/testemit/", "fleet/internal/registry/regtest/")
HARNESS_FILES = ("agent/mutants.py", "agent/build.py")
# Files a package's tests read from outside the package (tests/test_mutants.py finds every "..": keep this complete).
TEST_INPUTS = {
    "agent/internal/agent": ("brand/mark/geometry.json",),   # page_test.go: the mark's geometry
    "agent/internal/apply": ("agent/internal/agent/",),       # seam_test.go: the agent package's imports
    "fleet/internal/fleet": ("deploy/edge/install.py",),      # enrolled_test.go: the edge installer's enrolment
    "agent/internal/clock": ("agent/internal/kcedge/testdata/edge.json",),   # vectors_test.go: KeyClerk's time vectors
    "agent/cmd/relikey-agent": ("agent/internal/kcedge/testdata/site.json",),   # promote_test.go: the site vectors
    "agent/internal/unlock": ("agent/internal/kcedge/testdata/edge.json",),   # vectors_test.go: KeyClerk's fingerprints
}


def repo_path(path: Path) -> str:
    """The mutated file relative to the repository root, as git names it (the mutant paths are relative to agent/)."""
    return posixpath.normpath("agent/" + path.as_posix())


def shared(f: str) -> bool:
    """Whether a changed file (repository-relative) is test code or build input shared by every package."""
    return f.startswith(HARNESS_DIRS) or f in HARNESS_FILES or posixpath.basename(f) in ("go.mod", "go.sum")


def tested_packages(f: str) -> set[str]:
    """The packages whose tests a changed file is part of: its own for a _test.go or test data, and any package that
    reads it from outside (TEST_INPUTS)."""
    pkgs = {p for p, inputs in TEST_INPUTS.items() if any(f == i or (i.endswith("/") and f.startswith(i))
                                                          for i in inputs)}
    if f.endswith("_test.go"):
        pkgs.add(posixpath.dirname(f))
    elif "/testdata/" in "/" + f:
        pkgs.add(("/" + f).split("/testdata/")[0].lstrip("/"))
    return pkgs


def select_changed(mutants: list, changed: list[str]) -> tuple[list, str]:
    """The mutants a change can affect, and why: all of them (shared test code changed), those in a changed file or in
    a package whose tests changed, or none."""
    harness = sorted(f for f in changed if shared(f))
    if harness:
        more = f" and {len(harness) - 1} more" if len(harness) > 1 else ""
        return list(mutants), f"shared test code or the harness changed ({harness[0]}{more}): every mutant"
    files = set(changed)
    pkgs = set().union(*(tested_packages(f) for f in changed))
    picked = [m for m in mutants if repo_path(m[1]) in files or posixpath.dirname(repo_path(m[1])) in pkgs]
    if not picked:
        return [], "no mutated file and no test of a mutated package changed: no mutant to run"
    mutated = {repo_path(m[1]) for m in picked} & files
    tested = {posixpath.dirname(repo_path(m[1])) for m in picked} & pkgs
    return picked, f"{len(mutated)} mutated file(s) and the tests of {len(tested)} package(s) changed"


def parse_shard(spec: str) -> tuple[int, int]:
    """'i/n' with 1 <= i <= n."""
    try:
        i, n = (int(x) for x in spec.split("/"))
    except ValueError:
        raise argparse.ArgumentTypeError(f"--shard takes i/n, such as 2/4: {spec!r}") from None
    if not 1 <= i <= n:
        raise argparse.ArgumentTypeError(f"--shard i/n needs 1 <= i <= n: {spec!r}")
    return i, n


def shard(mutants: list, i: int, n: int) -> list:
    """Part i of n, round robin over the list: the parts are disjoint, cover the list and differ by one at most."""
    return mutants[i - 1::n]


def changed_files(base: str) -> list[str]:
    """Files changed on this branch since it left BASE (git diff BASE...HEAD), plus uncommitted changes to tracked
    files. A failing git (an unknown BASE, a shallow clone) stops the run: it must never select nothing by accident."""
    mb = subprocess.run(["git", "merge-base", base, "HEAD"], capture_output=True, text=True)
    if mb.returncode != 0:
        sys.exit(f"git merge-base {base} HEAD failed (a shallow clone needs fetch-depth: 0): {mb.stderr.strip()}")
    r = subprocess.run(["git", "diff", "--name-only", "--no-renames", mb.stdout.strip()],
                       capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"git diff against {base} failed: {r.stderr.strip()}")
    return [f for f in r.stdout.splitlines() if f]


PENDING = Path(".mutant-pending.json")   # the file under mutation and its source, while a mutant is in place


def restore_pending() -> None:
    """A run killed while a mutant was in place (a stopped job: `finally` never ran) left the mutant in the source,
    where the next test run fails for no visible reason. The pending record holds the original: put it back."""
    if not PENDING.exists():
        return
    rec = json.loads(PENDING.read_text(encoding="utf-8"))
    path = Path(rec["path"])
    now = path.read_text(encoding="utf-8") if path.exists() else ""
    if hashlib.sha256(now.encode()).hexdigest() != rec.get("mutant_sha256"):
        # the file is not the mutant this record was written for (another branch checked out since, or the mutant
        # already undone): writing the recorded source back would replace today's file with an old one (2026-11-29:
        # an old record turned a rebased agent.go back into its version before edge protocol 1.5)
        sys.exit(f"{PENDING}: a stopped run's record for {path}, but the file no longer holds that mutant. Check "
                 f"`git status` and `git diff {path}`, restore the file with git if a mutant is in it, then delete "
                 f"{PENDING} and run again")
    path.write_text(rec["src"], encoding="utf-8", newline="\n")
    PENDING.unlink()
    print(f"restored {path}: a previous run was stopped with a mutant in place")


def main(argv=None) -> int:
    restore_pending()
    ap = argparse.ArgumentParser(description="Remove one guard at a time; the tests must fail every time.")
    ap.add_argument("--changed", metavar="BASE", help="only the mutants a change since BASE can affect")
    ap.add_argument("--shard", type=parse_shard, metavar="I/N", help="run part I of N of the (selected) mutants")
    args = ap.parse_args(argv)
    mutants = MUTANTS
    if args.changed:
        mutants, why = select_changed(MUTANTS, changed_files(args.changed))
        print(f"since {args.changed}: {why}")
    if args.shard:
        mutants = shard(mutants, *args.shard)
        print(f"shard {args.shard[0]}/{args.shard[1]}: {len(mutants)} mutants")
    env = {**os.environ, "GOTOOLCHAIN": "local"}
    survived = []
    for name, path, old, new in mutants:
        src = path.read_text(encoding="utf-8")
        if src.count(old) != 1:
            print(f"STALE  {name}: the text to mutate is not found exactly once in {path}")
            survived.append(name)
            continue
        mutant = src.replace(old, new)
        PENDING.write_text(json.dumps({"path": str(path), "src": src,
                                       "mutant_sha256": hashlib.sha256(mutant.encode()).hexdigest()}), encoding="utf-8")
        try:
            path.write_text(mutant, encoding="utf-8", newline="\n")
            cwd, pkg = Path("."), path.parent
            if path.parts[0] == "..":   # another module of the repository (the fleet service, decision 0026)
                cwd, pkg = Path(*path.parts[:2]), Path(*path.parts[2:]).parent
            r = subprocess.run(["go", "test", "-count=1", "./" + str(pkg).replace("\\", "/") + "/"], cwd=cwd, env=env,
                               capture_output=True, text=True)
        finally:
            path.write_text(src, encoding="utf-8", newline="\n")
            PENDING.unlink(missing_ok=True)
        killed = r.returncode != 0 and "build failed" not in r.stdout + r.stderr
        print(("killed " if killed else "ALIVE  ") + name + ("" if killed or r.returncode == 0 else " (build failed)"))
        if not killed:
            survived.append(name)
    print(f"{len(mutants) - len(survived)}/{len(mutants)} mutants killed")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
