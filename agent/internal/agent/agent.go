// SPDX-License-Identifier: EUPL-1.2

// Package agent is the edge agent's loop: pull and verify bundles from KeyClerk, keep
// the floors, and make Warpgate hold exactly what the live leases allow.
//
// One goroutine owns the loop (no shared mutable state). Every tick it recomputes the
// live leases from the stored, verified bundle at the trusted time, so leases end on the
// edge without asking anyone; every pull it verifies a new bundle against the floors.
// In shadow mode it computes and reports the plan and changes no lease on the bastion: the canary. A cold spare (it
// pins the site key) still keeps its own bastion hardened in shadow mode (HardenInShadow), which only takes powers away.
package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"encoding/json/v2"

	"relikey/agent/internal/apply"
	"relikey/agent/internal/bastion"
	"relikey/agent/internal/clock"
	"relikey/agent/internal/httpx"
	"relikey/agent/internal/kcedge"
	"relikey/agent/internal/keyclerk"
	"relikey/agent/internal/state"
	"relikey/agent/internal/unlock"
	"relikey/agent/pkg/events"
	"relikey/agent/pkg/fleetproto"
)

// Mode is enforce (apply the plan) or shadow (report it only).
type Mode string

const (
	Enforce Mode = "enforce"
	Shadow  Mode = "shadow"
)

// Agent wires the parts. All fields are set by the caller (cmd/relikey-agent).
type Agent struct {
	// Lab: agent.json's lab flag, which waives guards; reported as drift every tick (E-L2)
	Lab      bool
	Pins     kcedge.Pins
	Provider string                       // the SSO provider name in Warpgate (decision 0010)
	decl     *keyclerk.BastionDeclaration // the last declaration read (edge protocol 1.4), nil until one is
	declAt   time.Time
	// System names the bastion in removal confirmations (edge protocol 1.4): its adapter kind, "warpgate" by default.
	System string
	// ActivationFile holds how this node became active (relikey-agent promote writes it; edge protocol 1.5 section
	// 7.3); read at each report, so a promotion is reported without a restart. Empty or absent: no activation.
	ActivationFile string
	Mode           Mode
	// HardenInShadow makes a node in shadow mode restore the bastion settings ReliKey depends on (no self-service
	// credentials, no password SSH, API tokens capped at an hour) while still applying no lease: a cold spare's own
	// bastion (decision 0028), never an operator's existing bastion under a trial in shadow mode.
	HardenInShadow bool
	Version        string
	// Release is the bare version the fleet report carries ("v0.27.0", "dev-26734a855cd6"); Version is the display
	// string with the program, commit and Go (full-stack run 5: the display string failed the report's format).
	Release string
	Store   *state.Store
	Clerk   Clerk         // the clerk role: whatever speaks the edge protocol (decision 0023)
	Bastion bastion.Admin // the bastion role; Warpgate is the reference adapter
	Clock   clock.Clock
	Log     *slog.Logger
	Tick    time.Duration // lease ends are enforced within one tick (default 15s)
	Pull    time.Duration // pull interval (default 60s), jittered 10%: the floor between pulls
	// Wait is the long-poll hold asked of the desk (KeyClerk decision 0026, at most 55 s); 0 pulls plainly. A held
	// answer is followed by the next long-poll at once; an immediate answer or a failure by the jittered interval.
	Wait  time.Duration
	Grace time.Duration // removals may finish this long after a shutdown signal (default 5s)
	// PullStall: no bundle for this long while the agent keeps asking is drift, sent to the fleet as
	// bundle_pulls_failing (default 30m; security review 2026-12).
	PullStall   time.Duration
	StatusEvery int // look at the status every N ticks (default 1)
	// StatusHeartbeat bounds how long the status files go unwritten while nothing in them changes (default 60 s). The
	// files are rewritten when their content changes, else at this heartbeat, so `updated` in status.json and
	// relikey_agent_status_updated_seconds are never older than it on a live agent; keep it well below the canary
	// gate's -max-age (2 minutes). Edge hardware often boots from flash: an idle tick writes nothing.
	StatusHeartbeat time.Duration
	// MetricsDir, when set, receives a copy of metrics.prom as relikey-agent.prom each time it is written, readable by
	// a site's collector while the state directory stays private (WriteMetricsDir). Empty writes no copy.
	MetricsDir string
	// The key exchange each role's link negotiated (decision 0022 A3); nil leaves it out of the status.
	ClerkTLS, BastionTLS *httpx.Group
	// Governed loads the bastion roles only leases grant, read every tick (apply.ParseGoverned); an unmanaged account
	// holding one is reported, never changed (full-stack run 2, finding 8). Nil leaves unmanaged accounts unchecked.
	Governed func() (map[string]bool, error)
	// UnlockDir and UnlockSetup turn on phoned unlock (decision 0030): the state directory the commands share, and
	// this node's unlock settings for a state. Nil: no phoned unlock.
	UnlockDir   string
	UnlockSetup func(st *unlock.State) (unlock.Params, error)
	// unlockJudge replaces unlock.CeilingJudge in tests: the ceiling denies kind unlock until edge protocol 1.7.
	unlockJudge func(ceiling string) func(person, target, role string, minutes int) error
	// Events receives the monitoring events (decision 0025: CloudEvents with OCSF data, the platform's alert-event
	// fields), one JSON line per Write, chained and sequenced (point 2; events.Chain); nil emits nothing.
	Events io.Writer
	// Fleet receives the edge's signed report every pull interval (decision 0026, ReliKey's own fleet service); nil
	// sends none. It returns only an error: the fleet service is read-only towards edges (0026 point 9).
	Fleet interface {
		Send(ctx context.Context, r fleetproto.Report) error
	}
	fleetSeq     int64
	fleetLast    time.Time // monotonic: when the last report went, so a clock set back cannot stall reports
	fleetSending atomic.Bool
	lastPullOK   atomic.Int64 // the boot clock at the last pull the desk answered (E-M7)

	statusKey []byte    // the status last written, without its per-tick fields (Status.content)
	statusAt  time.Time // monotonic: when the status files were last written

	chain *events.Chain // over Events, continuing from the head in the state directory

	rogue map[string]string // the unmanaged accounts holding governed roles last reported, and their roles
	// held are the roles each managed user held for a live lease at the end of the last tick (observed, or granted
	// in it): one missing now while its lease is still live was removed by someone other than the agent.
	held map[string]map[string]bool
	// The time anchor (edge protocol 1.5, section 1): the trusted time ratcheted at every tick, the boot reading it was
	// taken at and that boot's id, in memory; stored when an hour past the stored one.
	anchor       time.Time
	anchorBoot   time.Duration
	anchorBootID string
	// digest is the content digest of the last bundle pulled (kcedge.ContentDigest): an answer with the same content
	// that came at once means the desk did not hold the long-poll (over its cap, or older than KeyClerk 0026).
	digest string

	// emails are the verified addresses of live leases whose bundle carries none (edge protocol 1.3), fetched from
	// the desk and kept in memory only, for the lease's life: never in the state, the status or a log line.
	emails map[string]fetchedEmail

	st Status
}

// noAddressRetry is how long a lease the desk had no address for waits before it asks again (a variable for tests).
var noAddressRetry = time.Minute

// readAttempts bounds the reads of the bastion in one tick; readBackoff is the first wait between them, doubled after
// each (variables for tests).
var (
	readAttempts = 3
	readBackoff  = 250 * time.Millisecond
)

type fetchedEmail struct {
	person, email string
	has           bool      // false: the broker holds no verified address
	tried         time.Time // monotonic: a failed fetch waits before the next (the desk allows six a minute)
	ok            bool
}

// withEmails fills in the address of each live lease whose bundle carries none, from the desk (edge protocol 1.3).
// One fetch per lease while it is live; a failure is retried no sooner than 15 s later. A lease the desk does not
// know (404) or no verified address stays without one, and the drift report says so as before; "no address" is asked
// again no sooner than noAddressRetry later, because the desk may learn the address after the lease went live (run 8:
// the reconciler recorded it minutes after, and the lease never got its SSO credential).
func (a *Agent) withEmails(ctx context.Context, leases []kcedge.Lease) []kcedge.Lease {
	if a.emails == nil {
		a.emails = map[string]fetchedEmail{}
	}
	live := map[string]bool{}
	out := slices.Clone(leases)
	for i, l := range out {
		live[l.LeaseID] = true
		if l.Email != "" {
			continue
		}
		f, seen := a.emails[l.LeaseID]
		if seen && f.person != l.Person {
			seen = false // the id now names another person: never carry an address across
		}
		if !seen || (!f.ok && time.Since(f.tried) >= 15*time.Second) || (f.ok && !f.has && time.Since(f.tried) >= noAddressRetry) {
			f = a.fetchEmail(ctx, l)
			a.emails[l.LeaseID] = f
		}
		if f.ok && f.has {
			out[i].Email = f.email
		}
	}
	for id := range a.emails {
		if !live[id] {
			delete(a.emails, id)
		}
	}
	return out
}

func (a *Agent) fetchEmail(ctx context.Context, l kcedge.Lease) fetchedEmail {
	f := fetchedEmail{person: l.Person, tried: time.Now()}
	fctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	s, nonce, err := a.Clerk.Email(fctx, l.LeaseID)
	if err == nil {
		f.email, f.has, err = kcedge.VerifyEmail(*s, a.Pins, l.LeaseID, nonce)
	}
	if err != nil {
		a.Log.Warn("the lease's address could not be fetched", "lease", l.LeaseID, "err", err) // never the address
		return f
	}
	f.ok = true
	return f
}

// Clerk is the clerk role as the agent uses it (decision 0023): the transport of the edge protocol, published as an
// open specification (github.com/keyclerk/edge-protocol). What it returns is verified against pinned keys here, never
// trusted for arriving.
type Clerk interface {
	Pull(ctx context.Context, after int64, wait time.Duration) (keyclerk.Pulled, error)
	FetchModule(ctx context.Context, sha256hex string) ([]byte, error)
	SendReport(ctx context.Context, r keyclerk.Report) error
	// SendIncident posts an incident; a *keyclerk.StatusError of 4xx means the desk will never take it.
	SendIncident(ctx context.Context, in keyclerk.Incident) error
	// Time asks for the desk's time (edge protocol 1.5): the sealed answer and the request's nonce.
	Time(ctx context.Context) (*kcedge.Sealed, string, error)
	EnrolmentKey() ed25519.PublicKey
	// Email fetches a lease's verified address (edge protocol 1.3): the sealed answer and the request's nonce.
	Email(ctx context.Context, leaseID string) (*kcedge.Sealed, string, error)
}

// Status is the agent's own account of itself, in status.json for the operator, the
// canary gate and the soak harness.
type Status struct {
	Version string    `json:"version"`
	Mode    Mode      `json:"mode"`
	Edge    string    `json:"edge"`
	Started time.Time `json:"started"`
	// Standby is true while the stored bundle names another node active (edge protocol 1.9).
	Standby        bool        `json:"standby,omitempty"`
	Updated        time.Time   `json:"updated"`
	Ticks          int64       `json:"ticks"`
	PullsOK        int64       `json:"pulls_ok"`
	PullsFailed    int64       `json:"pulls_failed"`
	Refused        int64       `json:"bundles_refused"`
	LastRefusal    string      `json:"last_refusal,omitempty"`
	Serial         int64       `json:"serial"`
	AppliedSerial  int64       `json:"applied_serial"`
	LiveLeases     int         `json:"live_leases"`
	Leases         []LeaseView `json:"leases"`
	Plan           string      `json:"plan"`
	PlanActions    int         `json:"plan_actions"`
	NonEmptyStreak int         `json:"nonempty_streak"` // consecutive ticks with a plan left over
	MaxStreak      int         `json:"max_nonempty_streak"`
	Executed       int64       `json:"actions_executed"`
	Failures       int64       `json:"action_failures"`
	LastFailure    string      `json:"last_failure,omitempty"`
	ObserveErrors  int64       `json:"observe_errors"`
	ModuleFailures int64       `json:"module_failures"`
	RemovedOutside int64       `json:"roles_removed_outside"` // roles a live lease grants, removed by someone else
	ClockSkewed    bool        `json:"clock_skewed"`
	Ended          bool        `json:"ended"`
	// The key exchange group the last handshake to each peer negotiated (X25519MLKEM768 on a hybrid link).
	ClerkTLS   string   `json:"clerk_tls_group,omitempty"`
	BastionTLS string   `json:"bastion_tls_group,omitempty"`
	Drift      []string `json:"drift"`
	Goroutines int      `json:"goroutines"`
	HeapAlloc  uint64   `json:"heap_alloc"`
	HeapSys    uint64   `json:"heap_sys"`
	NumGC      uint32   `json:"num_gc"`
	OpenFDs    int      `json:"open_fds"`
	// EventChain is the head of the event chain: the last record's epoch, sequence and hash; a verifier holding the
	// events checks them against it (events.Verify).
	EventChain *events.Head `json:"event_chain,omitempty"`
	// Why the last metrics copy to metrics_dir failed (empty when it was written, or none is configured), and how
	// many copies failed. A failed copy never stops the loop.
	MetricsDirError    string `json:"metrics_dir_error,omitempty"`
	MetricsDirFailures int64  `json:"metrics_dir_failures"`
}

func (a *Agent) defaults() {
	if a.Tick <= 0 {
		a.Tick = 15 * time.Second
	}
	a.Wait = min(a.Wait, keyclerk.MaxWait) // the desk's longest hold; the pull's timeout is 30 s above it
	if a.Pull <= 0 {
		a.Pull = 60 * time.Second
	}
	if a.Grace <= 0 {
		a.Grace = 5 * time.Second
	}
	if a.System == "" {
		a.System = "warpgate"
	}
	if a.StatusEvery <= 0 {
		a.StatusEvery = 1
	}
	if a.StatusHeartbeat <= 0 {
		a.StatusHeartbeat = 60 * time.Second
	}
	if a.Mode == "" {
		a.Mode = Enforce
	}
}

// Run loops until ctx is done. It reconciles from the stored bundle first, so a
// restart re-applies what was verified before the first pull answers.
func (a *Agent) Run(ctx context.Context) error {
	a.defaults()
	now := a.Clock.Now()
	a.st = Status{Version: a.Version, Mode: a.Mode, Edge: a.Pins.Edge, Started: now, Drift: []string{}}
	if a.Events != nil {
		a.chain = events.NewChain(a.Events, a.Store.Chain(), a.Store.SaveChain)
	}
	a.Log.Info("agent started", "edge", a.Pins.Edge, "mode", a.Mode, "version", a.Version)
	a.emitStarted()
	a.lastPullOK.Store(int64(a.Clock.Boot()))
	a.reconcile(ctx)
	a.pull(ctx)
	tick := time.NewTicker(a.Tick)
	defer tick.Stop()
	pull := time.NewTimer(a.jitter())
	if a.Wait > 0 {
		pull.Reset(0) // long-poll from the start: the first answer waits for a change
	}
	defer pull.Stop()
	asks, answers := make(chan int64), make(chan answer)
	go a.fetcher(ctx, asks, answers)
	for {
		select {
		case <-ctx.Done():
			a.Log.Info("agent stopping")
			a.writeStatus(true)
			return nil
		case <-tick.C:
			a.reconcile(ctx)
			a.reportToFleet(ctx)
		case <-pull.C:
			// The fetcher is idle (it is asked again only after its answer was handled), unless shutdown already
			// stopped it: a select may pick the timer over ctx.Done, so the send watches ctx too.
			select {
			case asks <- a.Store.Get().Floors.Serial:
			case <-ctx.Done():
			}
		case r := <-answers:
			changed := a.handlePull(ctx, r.got, r.err)
			if r.err == nil && a.Wait > 0 && (r.held >= max(heldMin, a.Wait/2) || changed) {
				pull.Reset(0) // held, or a change: ask again at once, the next answer waits for the next change
			} else {
				pull.Reset(a.jitter()) // an immediate answer or a failure: the interval is the floor, never a tight loop
			}
		}
	}
}

// heldMin is the floor for telling a held answer from an immediate one; an answer counts as held only after at least
// half the wait, so a slow link to a desk that does not hold never looks held.
const heldMin = 2 * time.Second

type answer struct {
	got  keyclerk.Pulled
	err  error
	held time.Duration
}

// fetcher runs the pulls off the loop: one at a time, each after the loop asked with the serial it holds.
func (a *Agent) fetcher(ctx context.Context, asks <-chan int64, answers chan<- answer) {
	for {
		var after int64
		select {
		case <-ctx.Done():
			return
		case after = <-asks:
		}
		pctx, cancel := context.WithTimeout(ctx, 30*time.Second+a.Wait)
		start := time.Now()
		got, err := a.Clerk.Pull(pctx, after, a.Wait)
		cancel()
		select {
		case answers <- answer{got, err, time.Since(start)}:
		case <-ctx.Done():
			return
		}
	}
}

func (a *Agent) jitter() time.Duration {
	j := int64(a.Pull) / 10
	return a.Pull - time.Duration(j) + time.Duration(rand.Int64N(2*j+1))
}

// fetchModules keeps every policy module the verified bundle names, by hash, once per
// policy change. The ceiling decision runs in the Go port of ceiling.rego until the
// in-process module runtime lands, so a module that cannot be fetched is reported and
// retried at the next pull; it never blocks the bundle.
func (a *Agent) fetchModules(ctx context.Context, b *kcedge.Sealed) {
	refs, err := kcedge.ModuleRefs(*b, a.Pins)
	if err != nil {
		return
	}
	for name, sum := range refs {
		if a.Store.HasModule(sum) {
			continue
		}
		raw, err := a.Clerk.FetchModule(ctx, sum)
		if err == nil {
			err = a.Store.WriteModule(sum, raw)
		}
		if err != nil {
			a.st.ModuleFailures++
			a.Log.Warn("policy module not fetched: retried at the next pull", "module", name, "sha256", sum, "err", err)
			continue
		}
		a.Log.Info("policy module kept", "module", name, "sha256", sum, "bytes", len(raw))
	}
}

// pull asks the desk for the newest bundle and keeps it when it verifies.
func (a *Agent) pull(ctx context.Context) {
	pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	got, err := a.Clerk.Pull(pctx, 0, 0)
	a.handlePull(ctx, got, err)
}

// handlePull keeps a pulled bundle when it verifies, or acts on an ended notice. It reports whether the bundle's
// content differs from the last one pulled.
func (a *Agent) handlePull(ctx context.Context, got keyclerk.Pulled, err error) (changed bool) {
	pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err != nil {
		a.st.PullsFailed++
		a.Log.Warn("pull failed: the desk is unreachable or refused; leases already verified stay in force until they end",
			"err", err)
		return
	}
	a.st.PullsOK++
	a.lastPullOK.Store(int64(a.Clock.Boot()))
	rec := a.Store.Get()
	if got.Ended != nil {
		reason, err := kcedge.VerifyEnded(*got.Ended, a.Pins, hex.EncodeToString(a.Clerk.EnrolmentKey()))
		if err != nil {
			a.refused("an ended notice that does not verify: " + err.Error())
			return
		}
		if !rec.Ended {
			rec.Ended = true
			if err := a.Store.Save(rec); err != nil {
				a.Log.Error("cannot record the end of the edge", "err", err)
				return
			}
			a.Log.Warn("the desk ended this edge: removing all access", "reason", reason)
			a.emitEnded(reason)
		}
		a.reconcile(ctx)
		return
	}
	if rec.Ended {
		return // an ended edge never takes a bundle again (re-enrol to use it)
	}
	issued, serial, ierr := kcedge.Issued(*got.Bundle, a.Pins)
	same := ierr == nil && serial == rec.Floors.Serial
	if cur := a.Clock.BootID(); cur != "" && rec.BootID != cur {
		// no anchor in this boot (a reboot, or the first bundle): the desk's time first, never the edge's own clock, so a
		// held-back bundle delivered after a wall clock set back cannot re-anchor the edge in the past (edge protocol 1.5).
		// Asked before the same-bundle shortcut: a bundle stored without it must not wait for a new serial.
		at, boot, err := a.deskTime(ctx)
		if err == nil {
			err = notBeforeNewest(at, rec.Floors.Newest)
		}
		if err != nil {
			if same { // stored already, its reductions with it
				a.st.LastRefusal = "no bundle is live after a reboot until the desk's time verifies: " + err.Error()
			} else {
				a.storeReductions(rec, got, err)
			}
			a.report(ctx, a.Store.Get())
			return
		}
		rec.BootID, rec.BootAtVerify, rec.WallAtVerify = cur, int64(boot), formatWall(at)
		rec.StartAt, rec.StartBoot = formatWall(at), int64(a.Clock.Boot()) // verified time, at its arrival
		if same {                                                          // the stored bundle, now anchored on the desk's time: live from here
			if err := a.Store.Save(rec); err != nil {
				a.Log.Error("cannot store the time anchor", "err", err)
				return
			}
			a.reconcile(ctx)
			a.report(ctx, a.Store.Get())
			return
		}
	}
	if same {
		a.report(ctx, rec)
		return // the same bundle again: nothing new
	}
	now, _ := a.trustedNow(rec)
	applied, err := kcedge.VerifyBundle(*got.Bundle, a.Pins, rec.Floors, now, kcedge.CeilingPolicyGo)
	if err != nil {
		a.refused(err.Error())
		a.report(ctx, rec)
		return
	}
	rec.Floors, rec.Bundle = applied.State, got.Bundle
	rec.BootID, rec.BootAtVerify, rec.WallAtVerify = a.Clock.BootID(), int64(a.Clock.Boot()), formatWall(now)
	// the start anchor: the newest verified time, carried by the boot clock to now (a held-back bundle's old issue
	// time only delays starts)
	if boot := a.Clock.Boot(); rec.StartAt == "" ||
		issued.After(parseWall(rec.StartAt).Add(boot-time.Duration(rec.StartBoot))) {
		rec.StartAt, rec.StartBoot = formatWall(issued), int64(boot)
	}
	// Floors and the bundle are stored before anything is applied: a crash after this
	// re-applies from the stored bundle, never leaving a refused serial with stale state.
	// A new serial is stored even when its content equals the bundle held: the serial and the
	// newest signed time are the replay floors, so an older bundle issued in between (a lease
	// since revoked) must be refused, and the trusted clock re-anchors on this verification.
	if err := a.Store.Save(rec); err != nil {
		a.Log.Error("cannot store the verified bundle: not applied", "err", err)
		return
	}
	a.Log.Info("bundle verified", "serial", serial, "issued", issued, "live_leases", len(applied.Leases))
	// Only a verified, stored bundle can count as a change: a refused or replayed one never earns an immediate
	// re-poll (second Adversarial review of 0025: a desk alternating bad answers would otherwise drive a tight loop).
	if d, derr := kcedge.ContentDigest(*got.Bundle, a.Pins); derr == nil {
		changed, a.digest = d != a.digest, d
	}
	a.fetchModules(pctx, got.Bundle)
	a.reconcile(ctx)
	a.report(ctx, a.Store.Get())
	return changed
}

func (a *Agent) refused(why string) {
	a.st.Refused++
	a.st.LastRefusal = why
	a.Log.Warn("bundle refused; the edge keeps what it holds", "why", why)
	a.emitRefused(why)
}

// storeReductions keeps what a bundle takes away while the desk's time has not verified after a reboot (edge protocol
// 1.5): the bundle is verified against the wall clock and stored with its floors, so its revocations and ends count at
// once and an older bundle is refused from now on. Nothing is live until the time answer: the record keeps the
// previous boot id, so live() still holds every lease back.
func (a *Agent) storeReductions(rec state.Record, got keyclerk.Pulled, timeErr error) {
	why := "no bundle is live after a reboot until the desk's time verifies: " + timeErr.Error()
	applied, err := kcedge.VerifyBundle(*got.Bundle, a.Pins, rec.Floors, a.Clock.Now(), kcedge.CeilingPolicyGo)
	if err != nil {
		a.refused(why + "; the bundle itself is refused: " + err.Error())
		return
	}
	rec.Floors, rec.Bundle = applied.State, got.Bundle
	if err := a.Store.Save(rec); err != nil {
		a.Log.Error("cannot store the bundle's reductions", "err", err)
	}
	a.refused(why + "; its reductions are stored")
}

// deskTime asks the desk for its time and verifies it (edge protocol 1.5): this edge, this request's nonce, within
// kcedge.TimeMaxWait on the boot clock. It returns the desk's time and the boot reading taken at the request, so the
// anchor errs early (leases end early, never late).
func (a *Agent) deskTime(ctx context.Context) (time.Time, time.Duration, error) {
	boot := a.Clock.Boot()
	tctx, cancel := context.WithTimeout(ctx, kcedge.TimeMaxWait)
	defer cancel()
	s, nonce, err := a.Clerk.Time(tctx)
	if err != nil {
		return time.Time{}, 0, err
	}
	at, err := kcedge.VerifyTime(*s, a.Pins, nonce, a.Clock.Boot()-boot)
	return at, boot, err
}

// notBeforeNewest refuses a desk time answer earlier than the newest signed time this edge has seen (decision 0007 D3:
// the edge never believes a time earlier than that; security review 2026-12).
func notBeforeNewest(at time.Time, newest string) error {
	if newest == "" {
		return nil
	}
	n, err := kcedge.ParseTime(newest)
	if err != nil {
		return fmt.Errorf("the stored newest signed time: %w", err)
	}
	if at.Before(n.Add(-kcedge.Skew)) {
		return fmt.Errorf("the desk's time %s is before the newest signed time this edge has seen (%s): refused, time "+
			"never goes back", at.Format(time.RFC3339), newest)
	}
	return nil
}

// trustedNow is the moment the agent acts on. Within the boot of the last verified bundle it ratchets the anchor first
// (clock.Ratchet: the later of the wall clock and the anchor carried by the boot clock), so a boot clock frozen while
// the wall clock stays right, then a wall clock set back, cannot stretch a lease (edge protocol 1.5, relikeyhq/relikey
// #125). An anchor an hour or more past the stored one is stored, so a restart within the boot keeps it; ticks in
// between write nothing (flash).
func (a *Agent) trustedNow(rec state.Record) (time.Time, bool) {
	wallAt, bootAt := parseWall(rec.WallAtVerify), a.bootAtVerify(rec)
	if bootAt < 0 || wallAt.IsZero() {
		a.anchor = time.Time{}
		return clock.Trusted(a.Clock, wallAt, bootAt, kcedge.Skew)
	}
	// the later of the stored anchor and the one in memory, both carried to now: a save of an older record (another
	// part of the tick writing what it read before) can never pull the anchor back
	boot := a.Clock.Boot()
	carried := wallAt.Add(boot - bootAt)
	if !a.anchor.IsZero() && a.anchorBootID == rec.BootID {
		if mem := a.anchor.Add(boot - a.anchorBoot); mem.After(carried) {
			carried = mem
		}
	}
	a.anchor, a.anchorBoot = clock.Ratchet(carried, boot, boot, a.Clock.Now())
	a.anchorBootID = rec.BootID
	if a.anchor.Sub(wallAt) >= time.Hour {
		cur := a.Store.Get()
		if cur.BootID == rec.BootID && cur.WallAtVerify == rec.WallAtVerify {
			cur.WallAtVerify, cur.BootAtVerify = formatWall(a.anchor), int64(a.anchorBoot)
			if err := a.Store.Save(cur); err != nil {
				a.Log.Error("cannot store the time anchor; a restart falls back to the last stored one", "err", err)
			}
		}
	}
	return clock.Trusted(a.Clock, a.anchor, a.anchorBoot, kcedge.Skew)
}

func (a *Agent) bootAtVerify(rec state.Record) time.Duration {
	if rec.BootID == "" || rec.BootID != a.Clock.BootID() || rec.BootAtVerify <= 0 {
		return -1
	}
	return time.Duration(rec.BootAtVerify)
}

// live is what the stored bundle allows at the trusted moment, with the reasons when
// nothing is live.
func (a *Agent) live(rec state.Record) (live, time.Time, []string) {
	now, skewed := a.trustedNow(rec)
	switch {
	case rec.Ended:
		return live{}, now, []string{"the desk ended this edge: no access"}
	case rec.Bundle == nil:
		return live{}, now, []string{"no verified bundle yet: no access"}
	case a.Clock.BootID() != "" && rec.BootID != a.Clock.BootID():
		// Elapsed time across a reboot is unknown on a basic edge (no TPM clock).
		return live{}, now, []string{"rebooted since the last verified bundle: no lease is live until a fresh bundle verifies"}
	}
	a.st.ClockSkewed = skewed
	var drift []string
	if skewed {
		drift = append(drift, "the wall clock and the boot clock disagree by more than 5 minutes: "+
			"the later time is used, so leases end early rather than late")
	}
	start, ok := clock.StartTime(a.Clock.Now(), parseWall(rec.StartAt), time.Duration(rec.StartBoot), a.Clock.Boot(),
		rec.StartAt != "" && rec.BootID == a.Clock.BootID())
	if !ok { // no verified time in this boot: nothing starts (a lease that started before ends as usual)
		start = time.Time{}
	}
	applied, err := kcedge.LiveAt(*rec.Bundle, a.nodePins(), now, start, kcedge.CeilingPolicyGo)
	if err != nil {
		return live{}, now, append(drift, "the stored bundle no longer verifies: no access ("+err.Error()+")")
	}
	a.st.Standby = applied.Standby
	if applied.Standby {
		// Fenced (edge protocol 1.9): the desk records another node as active. This node takes no new lease or visit
		// lease; what it already applied runs to its own until, and revocations and ends still apply.
		drift = append(drift, "standby: the desk records node "+applied.Active.NodeKey+" as active since "+
			applied.Active.Since+"; this node takes no new lease, and what it applied runs to its end")
		if kept, kerr := kcedge.LiveAt(*rec.Bundle, a.Pins, now, start, kcedge.CeilingPolicyGo); kerr == nil {
			applied.Leases = slices.DeleteFunc(kept.Leases, func(l kcedge.Lease) bool { return !heldLease(rec, l.LeaseID) })
			applied.VisitLeases = slices.DeleteFunc(kept.VisitLeases, func(v kcedge.VisitLease) bool {
				return !heldLease(rec, v.LeaseID)
			})
		}
	}
	for _, id := range applied.RefusedByCeiling {
		drift = append(drift, "lease "+id+" is outside the edge's ceiling: not applied")
	}
	drift = append(drift, kcedge.CeilingNotes(applied.Ceiling)...)
	return live{applied.Leases, applied.VisitLeases, applied.GovernedRoles}, now, drift
}

// nodePins are the pins with this node's own enrolment key id, so a bundle naming another node active fences it
// (edge protocol 1.9). The key id follows a rotation: it is the key the desk knows this node by now.
func (a *Agent) nodePins() kcedge.Pins {
	p := a.Pins
	if a.Clerk != nil {
		if k := a.Clerk.EnrolmentKey(); len(k) > 0 {
			p.NodeKey = kcedge.KeyID(hex.EncodeToString(k))
		}
	}
	return p
}

// heldLease reports whether the bastion was seen holding the lease's assignment: what a fenced node already applied.
func heldLease(rec state.Record, leaseID string) bool {
	_, ok := rec.Held[leaseID]
	return ok
}

// live is what the stored bundle allows now: leases and visit leases, and the roles the clerk governs here.
type live struct {
	leases   []kcedge.Lease
	visits   []kcedge.VisitLease
	governed *[]string
}

// observe reads Warpgate, with the targets of the roles visit leases grant and the governed roles unmanaged accounts hold.
func (a *Agent) observe(ctx context.Context, desired apply.Desired) (*apply.Observed, error) {
	var owned map[string]bool
	if a.Store != nil {
		owned = a.Store.Get().Owned
	}
	observed, err := apply.ObserveOwned(ctx, a.Bastion, owned)
	if err == nil {
		err = observed.ReadRoleTargets(ctx, a.Bastion, desired)
	}
	if err != nil {
		return observed, err
	}
	a.recordOwned(observed)
	// The governed roles are the union of the edge's own file and the clerk's signed catalogue: neither source can be
	// assumed present, and each only adds roles to report (finding 8; KeyClerk decision 0025).
	governed, sources := map[string]bool{}, 0
	if a.Governed != nil {
		if g, gerr := a.Governed(); gerr != nil {
			observed.Notes = append(observed.Notes, gerr.Error()+": the edge's governed roles were not read this tick")
		} else {
			maps.Copy(governed, g)
			sources++
		}
	}
	if desired.Governed != nil {
		for _, r := range *desired.Governed {
			governed[r] = true
		}
		sources++
	}
	if sources > 0 {
		err = observed.ReadUnmanagedGrants(ctx, a.Bastion, governed, desired.Now)
		// The edge's file failed but the bundle carried a catalogue: the set is incomplete, so nothing is resolved.
		observed.RoguePartial = a.Governed != nil && sources == 1 && desired.Governed != nil
	}
	return observed, err
}

// pullStalled says when no bundle has arrived for PullStall although the agent keeps asking. The leases it holds stay
// in force (the edge works offline by design), but a revocation since then is not applied here, and while the fleet's
// reports get through the edge would look healthy: a filter that drops bundle pulls and nothing else looks like this
// (security review 2026-12). The fleet sees it as the drift code bundle_pulls_failing.
func (a *Agent) pullStalled() string {
	stall := a.PullStall
	if stall <= 0 {
		stall = 30 * time.Minute
	}
	last := a.lastPullOK.Load()
	if last == 0 {
		return ""
	}
	since := a.Clock.Boot() - time.Duration(last)
	if since < stall {
		return ""
	}
	return fmt.Sprintf("no bundle has arrived for %s although the edge keeps asking: a revocation made since then is "+
		"not applied here until one does. Check the path from this edge to the desk (the desk's address, a proxy or "+
		"a filter that lets other traffic through); the leases this edge holds stay in force until they end",
		since.Truncate(time.Minute))
}

// recordOwned keeps the ids of the agent's accounts in its state, written only when the set changes (flash): the
// accounts made since the last read join it, deleted ones leave it.
func (a *Agent) recordOwned(o *apply.Observed) {
	if a.Store == nil {
		return
	}
	ids := o.OwnedIDs()
	cur := a.Store.Get()
	if maps.Equal(ids, cur.Owned) || (len(ids) == 0 && len(cur.Owned) == 0) {
		return
	}
	if err := a.Store.SetOwned(ids); err != nil {
		a.Log.Error("cannot record the agent's accounts; an account whose description is changed may be missed",
			"err", err)
	}
}

// observeTick reads the bastion, asking again within the tick when a read fails transiently (bastion.Transient), so a
// short network or bastion hiccup does not cost the tick. The tries are bounded by readAttempts, by the tick (no wait
// starts that would end past it) and by ctx; the last error is returned when none succeeds, and the caller changes
// nothing on it (fail closed). Each try reads everything afresh: nothing from a failed read is kept.
func (a *Agent) observeTick(ctx context.Context, desired apply.Desired) (*apply.Observed, error) {
	budget := time.Now().Add(a.Tick)
	wait := readBackoff
	for attempt := 1; ; attempt++ {
		observed, err := a.observe(ctx, desired)
		if err == nil || attempt >= readAttempts || !bastion.Transient(err) || time.Now().Add(wait).After(budget) {
			return observed, err
		}
		a.Log.Info("cannot read the bastion; asking again this tick", "err", err, "attempt", attempt)
		select {
		case <-ctx.Done():
			return observed, errors.Join(err, ctx.Err())
		case <-time.After(wait):
		}
		wait *= 2
	}
}

// harden checks the bastion settings ReliKey depends on and, in enforce mode or on a spare in shadow mode
// (HardenInShadow), restores them; either way the drift report says what was found (stack attack 2026-10-25, E1 and
// E4). Hardening only takes powers away, so a spare doing it beside the active node grants nothing.
func (a *Agent) harden(ctx context.Context, o *apply.Observed) {
	h, ok := a.Bastion.(bastion.Hardener)
	if !ok {
		return
	}
	cur, err := h.Hardening(ctx)
	if err != nil {
		o.Notes = append(o.Notes, "the bastion's settings could not be read this tick: "+err.Error())
		return
	}
	weak := cur.Weaknesses()
	switch {
	case len(weak) == 0:
	case a.Mode != Enforce && !a.HardenInShadow:
		o.Notes = append(o.Notes, "the bastion allows "+strings.Join(weak, ", ")+": not changed in shadow mode")
	default:
		if err := h.Harden(ctx); err != nil {
			o.Notes = append(o.Notes, "the bastion allows "+strings.Join(weak, ", ")+" and could not be reset: "+err.Error())
		} else {
			o.Notes = append(o.Notes, "the bastion allowed "+strings.Join(weak, ", ")+": reset")
		}
	}
}

// reconcile makes Warpgate match the live leases (or, in shadow mode, says how).
func (a *Agent) reconcile(ctx context.Context) {
	a.st.Ticks++
	rec := a.Store.Get()
	l, now, why := a.live(rec)
	l.visits = append(l.visits, a.unlockVisits(rec)...)
	l.leases = a.withEmails(ctx, l.leases)
	leases := l.leases
	desired := apply.FromLive(l.leases, l.visits)
	desired.Now, desired.Governed = now, l.governed
	if a.Provider == "" { // a bastion without single sign-on: the lease's key is the way in (decision 0035)
		desired.AddLeaseKeys(l.leases)
	}
	octx, cancel := context.WithTimeout(ctx, 30*time.Second)
	observed, err := a.observeTick(octx, desired)
	cancel()
	if err != nil {
		a.st.ObserveErrors++
		a.Log.Warn("cannot read Warpgate; nothing changed this tick", "err", err)
		// Drift as well as a counter, so the fleet page shows a bastion the agent cannot read (the fleet code
		// bastion_unreadable): nothing is enforced on this edge until it answers again.
		a.finishTick(nil, append(why, "Warpgate cannot be read after retries, so nothing is enforced this tick: "+
			err.Error()))
		return
	}
	hctx, hcancel := context.WithTimeout(ctx, 10*time.Second)
	a.harden(hctx, observed)
	hcancel()
	plan := apply.Compute(desired, observed, a.Provider)
	outside, early := a.removedOutside(desired, observed, l)
	plan.Drift = append(plan.Drift, outside...)
	a.emitRogue(observed)
	a.st.LiveLeases, a.st.Leases = len(leases), leaseViews(leases)
	var granted []apply.Action
	if a.Mode == Enforce {
		failed := 0
		if len(plan.Actions) > 0 {
			// No grant starts after a shutdown signal or the plan's deadline (a hanging
			// Warpgate must not hold the loop, AG-15); removals finish within the grace.
			ectx, cancel := context.WithTimeout(ctx, 60*time.Second)
			res := apply.Execute(ectx, a.Bastion, a.Provider, plan, a.Grace)
			cancel()
			if len(res.Created) > 0 {
				// recorded before the next read: a description changed seconds after the account was made must not
				// take it out of the agent's hands (lab run 2026-12-01)
				if err := a.Store.AddOwned(slices.Collect(maps.Values(res.Created))...); err != nil {
					a.Log.Error("cannot record the accounts just made as the agent's", "err", err)
				}
			}
			a.st.Executed += int64(res.Done)
			a.st.Failures += int64(len(res.Failed))
			failed = len(res.Failed)
			if failed > 0 {
				a.st.LastFailure = res.Failed[0]
				a.Log.Warn("some actions failed; the next tick plans again", "failed", failed, "first", res.Failed[0])
			}
			a.Log.Info("applied", "plan", plan.Summary(), "done", res.Done)
			a.emitApplied(res.Applied)
			granted = res.Applied
		}
		if failed == 0 && rec.Bundle != nil && !rec.Ended {
			_, serial, _ := kcedge.Issued(*rec.Bundle, a.Pins)
			if serial > rec.AppliedSerial {
				head, _ := kcedge.RecordsHead(*rec.Bundle, a.Pins) // the bundle Issued just opened
				rec.AppliedSerial, rec.AppliedHead = serial, head
				if err := a.Store.Save(rec); err != nil {
					a.Log.Error("cannot record the applied serial", "err", err)
				}
			}
		}
	} else if len(plan.Actions) > 0 {
		a.Log.Info("shadow: would apply", "plan", plan.Summary())
	}
	held := heldRoles(desired, observed, granted)
	for name := range observed.Unreadable { // not read this tick: what it held still counts
		if held[name] == nil && a.held[name] != nil {
			held[name] = a.held[name]
		}
	}
	a.held = held
	r, changed := confirmRemovals(a.Store.Get(), l, held, observed, now, a.System)
	if len(early) > 0 {
		r.EndedEarly, changed = queueEndedEarly(r.EndedEarly, early, a.System, now), true
	}
	if changed {
		if err := a.Store.Save(r); err != nil {
			a.Log.Error("cannot record the removals", "err", err)
		}
	}
	a.finishTick(&plan, why)
}

// removedOutside names the roles a managed user held for a live lease at the last tick and no longer holds, though
// the lease still runs: someone other than the agent removed them, such as Warpgate's SSO role sync at a login whose
// roles claim lacks the role (warp-tech/warpgate#2785). An account that could not be read this tick is skipped. It
// also returns the live leases that granted each such role: the bastion ended their assignment early (edge protocol
// 1.4, lease_ended_early).
func (a *Agent) removedOutside(d apply.Desired, o *apply.Observed, l live) ([]string, []string) {
	var out, early []string
	for _, name := range slices.Sorted(maps.Keys(a.held)) {
		du := d.Users[name]
		if du == nil || o.Unreadable[name] {
			continue
		}
		ou := o.Managed[name]
		for _, role := range slices.Sorted(maps.Keys(a.held[name])) {
			end, live := du.Roles[role]
			if !live || (!d.Now.IsZero() && !end.After(d.Now)) {
				continue
			}
			if ou != nil {
				if g, ok := ou.Roles[role]; ok && g.Active {
					continue
				}
			}
			a.st.RemovedOutside++
			what := "the plan grants it again"
			if a.Mode != Enforce {
				what = "not restored in shadow mode"
			}
			out = append(out, fmt.Sprintf("user %s lost role %s before its lease ends (%s), not by the agent "+
				"(an SSO roles claim without role_mappings does this at login): %s", name, role,
				end.UTC().Format(time.RFC3339), what))
			early = append(early, leasesGranting(l, name, role)...)
		}
	}
	return out, early
}

// leasesGranting are the ids of the live leases and visit leases that grant role to user.
func leasesGranting(l live, user, role string) []string {
	var ids []string
	for _, x := range l.leases {
		if x.Username == user && x.Role == role {
			ids = append(ids, x.LeaseID)
		}
	}
	for _, x := range l.visits {
		if x.Username == user && x.Role == role {
			ids = append(ids, x.LeaseID)
		}
	}
	return ids
}

// heldRoles are the roles each managed user holds for a live lease after this tick: observed active, or granted now.
func heldRoles(d apply.Desired, o *apply.Observed, granted []apply.Action) map[string]map[string]bool {
	h := map[string]map[string]bool{}
	put := func(user, role string) {
		if du := d.Users[user]; du == nil {
			return
		} else if _, live := du.Roles[role]; !live {
			return
		}
		if h[user] == nil {
			h[user] = map[string]bool{}
		}
		h[user][role] = true
	}
	for name, ou := range o.Managed {
		for role, g := range ou.Roles {
			if g.Active {
				put(name, role)
			}
		}
	}
	for _, act := range granted {
		if act.Kind == apply.AddRole {
			put(act.Username, act.Role)
		}
	}
	return h
}

func (a *Agent) finishTick(plan *apply.Plan, why []string) {
	if plan != nil {
		a.st.Plan, a.st.PlanActions = plan.Summary(), len(plan.Actions)
		// Enforce: a plan left over after executing would show next tick. Shadow: the
		// plan is the disagreement with whoever enforces.
		if len(plan.Actions) > 0 {
			a.st.NonEmptyStreak++
		} else {
			a.st.NonEmptyStreak = 0
		}
		a.st.MaxStreak = max(a.st.MaxStreak, a.st.NonEmptyStreak)
		why = append(why, plan.Drift...)
	}
	if s := a.pullStalled(); s != "" {
		why = append(why, s)
	}
	if a.Lab {
		why = append(why, "lab mode is on (agent.json lab: true): the boot-id, time-namespace, state-directory and "+
			"loopback-bastion guards are waived; never on a production edge")
	}
	slices.Sort(why)
	a.st.Drift = slices.Compact(why)
	rec := a.Store.Get()
	a.st.Serial, a.st.AppliedSerial, a.st.Ended = rec.Floors.Serial, rec.AppliedSerial, rec.Ended
	a.st.ClerkTLS, a.st.BastionTLS = a.ClerkTLS.String(), a.BastionTLS.String()
	if a.st.Ticks%int64(a.StatusEvery) == 0 {
		a.writeStatus(false)
	}
}

// content is the status without what moves on every tick or pull of an idle agent (the time, the tick and pull
// counts, the runtime gauges): when it is unchanged, the status files are not rewritten before the heartbeat. Whether
// any pull has succeeded stays in, since the health reads it.
func (st Status) content() []byte {
	st.Updated, st.Ticks, st.PullsOK = time.Time{}, 0, min(st.PullsOK, 1)
	st.Goroutines, st.HeapAlloc, st.HeapSys, st.NumGC, st.OpenFDs = 0, 0, 0, 0, 0
	// The metrics copy is tried at each write, so its failure count rises with the writes: counting it would rewrite
	// the status every tick while the copy fails. A new cause (MetricsDirError) is still a change.
	st.MetricsDirFailures = 0
	b, _ := json.Marshal(st)
	return b
}

// writeStatus writes status.json, status.html and metrics.prom when the status changed or the heartbeat is due (or
// always, with force: the last status before the agent stops).
func (a *Agent) writeStatus(force bool) {
	if a.chain != nil {
		// Before the content key: a new event moves the head, and the status then reports it at once.
		h := a.chain.Head()
		a.st.EventChain = &h
	}
	key := a.st.content()
	unchanged := a.statusKey != nil && bytes.Equal(key, a.statusKey)
	if !force && unchanged && time.Since(a.statusAt) < a.StatusHeartbeat {
		return // nothing new and the heartbeat is not due: an idle tick writes nothing (flash)
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	a.st.Updated, a.st.Goroutines = a.Clock.Now(), runtime.NumGoroutine()
	a.st.HeapAlloc, a.st.HeapSys, a.st.NumGC, a.st.OpenFDs = ms.HeapAlloc, ms.HeapSys, ms.NumGC, openFDs()
	b, err := json.Marshal(a.st)
	if err == nil {
		err = a.Store.WriteStatus("status.json", b)
	}
	if err == nil {
		if b, err = RenderPage(a.st, a.st.Updated); err == nil {
			err = a.Store.WriteStatus("status.html", b)
		}
	}
	if err == nil {
		m := Metrics(a.st, a.st.Health(a.st.Updated, 2, 2*time.Minute))
		if err = a.Store.WriteStatus("metrics.prom", m); err == nil && a.MetricsDir != "" {
			a.copyMetrics(m)
		}
	}
	if err != nil {
		a.Log.Warn("cannot write the status files", "err", err)
		return // written again on the next tick
	}
	a.statusKey, a.statusAt = key, time.Now()
}

// copyMetrics writes the copy of metrics.prom for the site's collector. A failure is logged when it starts or its
// cause changes, counted, and kept in the status (the next status.json carries it); the return is logged once. It
// is not part of the health: the loop and the leases do not depend on it, and the collector already sees a copy
// that stops changing (node_textfile_mtime_seconds, relikey_agent_status_updated_seconds).
func (a *Agent) copyMetrics(m []byte) {
	err := WriteMetricsDir(a.MetricsDir, m)
	switch {
	case err != nil:
		a.st.MetricsDirFailures++
		if msg := err.Error(); msg != a.st.MetricsDirError {
			a.st.MetricsDirError = msg
			a.Log.Warn("cannot write the metrics copy; leases are still applied", "err", err)
		}
	case a.st.MetricsDirError != "":
		a.st.MetricsDirError = ""
		a.Log.Info("the metrics copy is written again", "dir", a.MetricsDir)
	}
}

func (a *Agent) report(ctx context.Context, rec state.Record) {
	drift := a.st.Drift
	if len(drift) > 50 {
		drift = drift[:50]
	}
	rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	removals := rec.Removals[:min(len(rec.Removals), kcedge.MaxRemovals)]
	unlocks := a.unlockReport()
	rep := keyclerk.Report{AppliedSerial: rec.AppliedSerial, RecordsHead: rec.AppliedHead, Drift: drift,
		Removals: removals, Bastion: a.declaration(rctx), Activation: a.activation(), Unlocks: unlocks,
		Standby:     a.st.Standby,
		Attestation: keyclerk.Attestation{Profile: kcedge.AttestedProfile, AgentVersion: a.Version, Mode: string(a.Mode)}}
	err := a.Clerk.SendReport(rctx, rep)
	// The desk refuses a whole report for one grant it cannot take (a granted_at ahead of its clock, when this node's
	// wall clock ran fast). The grants stay in the state for the next report; the rest of the report (the applied
	// serial, removals, the activation) must not wait behind them.
	var refused *keyclerk.StatusError
	if len(unlocks) > 0 && errors.As(err, &refused) && (refused.Status == 400 || refused.Status == 422) {
		a.Log.Error("the desk refused a report carrying phoned-unlock grants; it is sent without them, and they are "+
			"reported again later", "err", err, "grants", len(unlocks),
			"next", "check this node's clock against the desk's: a grant made while the clock ran ahead is refused "+
				"until the desk's clock passes it")
		rep.Unlocks, unlocks = nil, nil
		err = a.Clerk.SendReport(rctx, rep)
	}
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			a.Log.Warn("report not delivered; sent again after the next pull", "err", err)
		}
		return
	}
	a.sendEndedEarly(rctx, rec.EndedEarly)
	a.unlocksDelivered(unlocks)
	if len(removals) > 0 { // delivered: drop them, unless the record moved on meanwhile (sent again then; the desk keeps the first)
		cur := a.Store.Get()
		if len(cur.Removals) >= len(removals) && slices.Equal(cur.Removals[:len(removals)], removals) {
			cur.Removals = slices.Clone(cur.Removals[len(removals):])
			if err := a.Store.Save(cur); err != nil {
				a.Log.Error("cannot record the delivered removals", "err", err)
			}
		}
	}
}

// Once runs a single reconcile and returns the plan (the plan subcommand; shadow).
func (a *Agent) Once(ctx context.Context) (apply.Plan, error) {
	a.defaults()
	l, now, why := a.live(a.Store.Get())
	desired := apply.FromLive(l.leases, l.visits)
	desired.Now, desired.Governed = now, l.governed
	if a.Provider == "" { // a bastion without single sign-on: the lease's key is the way in (decision 0035)
		desired.AddLeaseKeys(l.leases)
	}
	observed, err := a.observeTick(ctx, desired)
	if err != nil {
		return apply.Plan{}, fmt.Errorf("reading the bastion: %w", err)
	}
	p := apply.Compute(desired, observed, a.Provider)
	p.Drift = append(why, p.Drift...)
	return p, nil
}

func parseWall(s string) time.Time {
	t, _ := kcedge.ParseTime(s)
	return t
}

func formatWall(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// reportToFleet sends the fleet service a signed report, at most once per pull interval and one at a time, off the
// loop so a slow or absent fleet service never holds a tick. The sequence comes from the trusted clock, so it still
// rises after a restart.
func (a *Agent) reportToFleet(ctx context.Context) {
	if a.Fleet == nil {
		return
	}
	// The interval is measured on the monotonic clock; the sequence only guards against replay (adversarial review of
	// 2026-10-25: gating on the clock-based sequence stalled reports for as long as the clock was set back).
	if !a.fleetLast.IsZero() && time.Since(a.fleetLast) < a.Pull {
		return
	}
	now := a.Clock.Now()
	seq := max(now.UnixMilli(), a.fleetSeq+1)
	if !a.fleetSending.CompareAndSwap(false, true) {
		return
	}
	a.fleetSeq, a.fleetLast = seq, time.Now()
	st := a.st
	r := fleetproto.Report{Edge: a.Pins.Edge, Seq: seq, At: now.UTC(), Release: a.Release, Mode: string(st.Mode),
		Profile: kcedge.AttestedProfile, Serial: st.Serial, AppliedSerial: st.AppliedSerial, LiveLeases: st.LiveLeases,
		DriftCodes: fleetproto.DriftCodes(st.Drift), ClerkTLS: st.ClerkTLS, BastionTLS: st.BastionTLS}
	go func() {
		defer a.fleetSending.Store(false)
		sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		err := a.Fleet.Send(sctx, r)
		var handover *fleetproto.HandoverError
		switch {
		case errors.As(err, &handover):
			a.Log.Warn("the fleet has not taken the enrolment-key rotation's handover; reports go on with the key it "+
				"holds, and the handover is sent again next interval", "err", err)
		case err != nil:
			a.Log.Warn("fleet report not delivered; sent again next interval", "err", err)
		}
	}()
}
