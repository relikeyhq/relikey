// SPDX-License-Identifier: EUPL-1.2

package unlock

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"relikey/agent/internal/clock"
	"relikey/agent/internal/kcedge"
)

// The two entries (decision 0030 point 3): the site admin in the agent's container, and the optional self-service
// account. Each has its own wrong-code count, so self-service attempts never lock out the admin.
const (
	EntryAdmin = "admin"
	EntrySelf  = "self"
)

// Params are one node's unlock settings. Zero values take the defaults; Check refuses anything looser than the
// floors (decision 0030 points 4 to 6).
type Params struct {
	Edge, Node        string            // the edge id and this node's enrolment key id
	Targets           map[string]string // targets an unlock may reach (the ceiling allows visits to them) -> role
	MaxMinutes        int               // the longest grant; default 60
	ChallengeLife     time.Duration     // default 15 min, 10 to 30
	WrongPerChallenge int               // default 3, at most 3
	WrongPerHour      int               // per entry; default 5, at most 10
	Lockout           time.Duration     // default 30 min, at least 10
	ChallengesPerHour int               // per node; default 10, at most 10
	GrantsPerHour     int               // per node; 0 = no cap but the challenges'; the bundle's unlock_limits.per_hour sets it
	RequirePIN        bool
	Secret            func() ([]byte, error) // the kc-unlock-v2 secret (kcedge.UnlockSecret)
	// Judge asks the officer's ceiling about one grant (kind unlock); nil refuses every grant (decision 0030 point 1).
	Judge func(person, target, role string, minutes int) error
}

func (p Params) withDefaults() Params {
	def := func(v *int, d int) {
		if *v == 0 {
			*v = d
		}
	}
	def(&p.MaxMinutes, 60)
	def(&p.WrongPerChallenge, 3)
	def(&p.WrongPerHour, 5)
	def(&p.ChallengesPerHour, 10)
	if p.ChallengeLife == 0 {
		p.ChallengeLife = 15 * time.Minute
	}
	if p.Lockout == 0 {
		p.Lockout = 30 * time.Minute
	}
	return p
}

func (p Params) judge(person, target, role string, minutes int) error {
	if p.Judge == nil {
		return fmt.Errorf("no ceiling to judge the unlock: the agent has not verified a bundle with a ceiling yet")
	}
	if err := p.Judge(person, target, role, minutes); err != nil {
		return fmt.Errorf("the edge's ceiling refuses this unlock: %w", err)
	}
	return nil
}

// Check refuses settings looser than the floors: a site may tighten them, never loosen them.
func (p Params) Check() error {
	p = p.withDefaults()
	switch {
	case p.Edge == "" || p.Node == "" || p.Secret == nil:
		return fmt.Errorf("unlock: the edge, the node and the unlock key are needed (unlock-keygen, the desk's pinned unlock key)")
	case p.MaxMinutes < 1 || p.MaxMinutes > 24*60:
		return fmt.Errorf("unlock.max_minutes: 1 to 1440")
	case p.ChallengeLife < 10*time.Minute || p.ChallengeLife > 30*time.Minute:
		return fmt.Errorf("unlock.challenge_minutes: 10 to 30")
	case p.WrongPerChallenge < 1 || p.WrongPerChallenge > 3:
		return fmt.Errorf("unlock.wrong_per_challenge: 1 to 3")
	case p.WrongPerHour < 1 || p.WrongPerHour > 10:
		return fmt.Errorf("unlock.wrong_per_hour: 1 to 10")
	case p.Lockout < 10*time.Minute:
		return fmt.Errorf("unlock.lockout_minutes: at least 10")
	case p.ChallengesPerHour < 1 || p.ChallengesPerHour > 10:
		return fmt.Errorf("unlock.challenges_per_hour: 1 to 10")
	case p.GrantsPerHour < 0 || p.GrantsPerHour > 60:
		return fmt.Errorf("unlock limits: 1 to 1440 minutes and 1 to 60 unlocks an hour, as a verified bundle carries them")
	}
	return nil
}

// Mark is a moment on one boot's clock. A mark from another boot has no known distance to now: the rules below treat
// it as made at this boot's start, so a reboot never shortens a count or a lock-out.
type Mark struct {
	Boot string        `json:"boot"`
	Up   time.Duration `json:"up_ns"`
}

func now(c clock.Clock) Mark { return Mark{Boot: c.BootID(), Up: c.Boot()} }

// since is how long ago m was on c, at least; a mark of another boot counts from this boot's start.
func since(c clock.Clock, m Mark) time.Duration {
	if m.Boot != c.BootID() {
		return c.Boot()
	}
	return c.Boot() - m.Up
}

// Challenge is one pending unlock.
type Challenge struct {
	Nonce       string    `json:"nonce"`
	Entry       string    `json:"entry"`
	Person      string    `json:"person"`
	Target      string    `json:"target"`
	Minutes     int       `json:"minutes"`
	Key         string    `json:"key"`
	Fingerprint string    `json:"fingerprint"`
	Proven      bool      `json:"proven"`
	Wrong       int       `json:"wrong"`
	Made        Mark      `json:"made"`
	MadeAt      time.Time `json:"made_at"`
}

// Grant is one unlock's local visit lease (decision 0030 point 1).
type Grant struct {
	Account     string    `json:"account"`
	Person      string    `json:"person"`
	Target      string    `json:"target"`
	Role        string    `json:"role"`
	Key         string    `json:"key"`
	Fingerprint string    `json:"fingerprint"`
	Nonce       string    `json:"nonce"`
	Minutes     int       `json:"minutes"`
	Receipt     string    `json:"receipt"`
	From        Mark      `json:"from"`
	GrantedAt   time.Time `json:"granted_at"`
}

// Event is a record for the agent's hash-chained log (decision 0030 point 7); the agent moves them into the chain at
// its next tick, the only writer of the chain. Never the code.
type Event struct {
	Kind        string    `json:"kind"` // challenged, cancelled, refused, locked_out, granted, ended
	Entry       string    `json:"entry,omitempty"`
	Node        string    `json:"node"`
	Person      string    `json:"person,omitempty"`
	Target      string    `json:"target,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	Nonce       string    `json:"nonce,omitempty"`
	Minutes     int       `json:"minutes,omitempty"`
	Receipt     string    `json:"receipt,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	At          time.Time `json:"at"`
}

// State is everything an unlock keeps, in one file the commands and the tick share (Store).
type State struct {
	Pending []Challenge `json:"pending"`
	Grants  []Grant     `json:"grants"`
	Made    []Mark      `json:"made"` // challenges made through the admin entry, for its hourly cap
	// MadeSelf: challenges made through the self-service entry, capped on their own so self-service can never use up
	// the admin's (security review 2026-12)
	MadeSelf []Mark            `json:"made_self,omitempty"`
	Granted  []Mark            `json:"granted,omitempty"` // grants made, for the policy's unlocks an hour
	Wrong    map[string][]Mark `json:"wrong"`             // entry -> wrong codes
	Lockout  map[string]Mark   `json:"lockout"`           // entry -> when the lock-out began
	Events   []Event           `json:"events"`
	// Ceiling is the officer's sealed ceiling of the last verified bundle as the tick saw it (canonical JSON), so the
	// commands judge a challenge as the tick judges a grant.
	Ceiling string `json:"ceiling,omitempty"`
	// LeaseRoles are, per person and target, the roles of the person's low-class leases in that same bundle: what the
	// ceiling's unlock rules judge by role (edge protocol 1.7).
	LeaseRoles map[string]map[string][]string `json:"lease_roles,omitempty"`
	// Limits are that same bundle's unlock_limits (edge protocol 1.7), nil when it carries none: they only tighten
	// this node's own limits (Tighten).
	Limits *Limits `json:"limits,omitempty"`
	// Reported are this node's grants for the desk's report (edge protocol 1.7), oldest first, each kept until a
	// delivered report carried it ended (Delivered).
	Reported []kcedge.UnlockGrant `json:"reported,omitempty"`
}

// maxReported bounds the grants kept for a desk that is long out of reach; the oldest ended ones go first, and the
// chain keeps every grant's events regardless.
const maxReported = 500

// ForReport returns the grants the next report carries: the oldest, at most kcedge.MaxUnlockGrants.
func ForReport(st *State) []kcedge.UnlockGrant {
	return slices.Clone(st.Reported[:min(len(st.Reported), kcedge.MaxUnlockGrants)])
}

// Delivered drops the grants a delivered report carried ended; a running one stays, to be reported again ended.
func Delivered(st *State, sent []kcedge.UnlockGrant) {
	done := map[string]bool{}
	for _, g := range sent {
		if g.EndedAt != nil {
			done[g.Nonce] = true
		}
	}
	st.Reported = slices.DeleteFunc(st.Reported, func(g kcedge.UnlockGrant) bool { return g.EndedAt != nil && done[g.Nonce] })
}

// reportEnded notes a grant's end for the report: when its minutes ran out on this boot, or now when a reboot or a
// stale grant ended it sooner.
func (st *State) reportEnded(c clock.Clock, g Grant) {
	end := c.Now()
	if g.From.Boot == c.BootID() {
		if due := g.GrantedAt.Add(time.Duration(g.Minutes) * time.Minute); due.Before(end) {
			end = due
		}
	}
	at := end.UTC().Format(time.RFC3339)
	for i := range st.Reported {
		if st.Reported[i].Nonce == g.Nonce && st.Reported[i].EndedAt == nil {
			st.Reported[i].EndedAt = &at
		}
	}
}

// Limits are the policy's phoned-unlock limits as the bundle carries them: the longest grant and unlocks an hour.
type Limits struct {
	MaxMinutes int `json:"max_minutes"`
	PerHour    int `json:"per_hour"`
}

// Tighten applies the policy's limits to a node's own: the longest grant is the shorter of the two, and the policy's
// unlocks an hour cap the grants. Challenges keep the node's own cap, so a cancelled or mistyped challenge never uses
// up an unlock. Nil changes nothing.
func (p Params) Tighten(l *Limits) Params {
	if l == nil {
		return p
	}
	if l.MaxMinutes < 1 || l.PerHour < 1 {
		// Limits no verified bundle carries (a damaged state file): min() would turn them into this node's defaults and
		// no cap at all. Check refuses the settings instead, so nothing is granted until a bundle is verified again.
		p.GrantsPerHour = -1
		return p
	}
	own := p.withDefaults()
	p.MaxMinutes = min(own.MaxMinutes, l.MaxMinutes)
	p.GrantsPerHour = l.PerHour
	return p
}

// grantsCapped says why no grant may be made now, or "" when one may.
func (st *State) grantsCapped(c clock.Clock, p Params) string {
	if p.GrantsPerHour == 0 {
		return ""
	}
	n := 0
	for _, m := range st.Granted {
		if since(c, m) < time.Hour {
			n++
		}
	}
	if n >= p.GrantsPerHour {
		return fmt.Sprintf("%d phoned unlocks in the last hour on this node, the most the policy allows (unlock_limits): "+
			"wait, or ask the desk's administrator about edge.rego's unlock_per_hour", n)
	}
	return ""
}

var anchor = regexp.MustCompile(`^[a-z][a-z0-9]{0,15}:[^|\x00-\x1f\x7f]{1,200}$`)

// NewChallenge starts an unlock: person (an anchor), target, minutes and the person's security key. A challenge for
// the same person and target through the same entry replaces the earlier one. The proof follows (Prove), then the code (Unlock).
func NewChallenge(st *State, c clock.Clock, p Params, rnd io.Reader, entry, person, target string, minutes int, keyLine string) (*Challenge, error) {
	if err := p.Check(); err != nil {
		return nil, err
	}
	p = p.withDefaults()
	st.prune(c, p)
	if entry != EntryAdmin && entry != EntrySelf {
		return nil, fmt.Errorf("unknown entry %q", entry)
	}
	if !anchor.MatchString(person) {
		return nil, fmt.Errorf("the person is their anchor as KeyClerk names them (scheme:value, for example op:...), not %q", person)
	}
	role, ok := p.Targets[target]
	if !ok {
		return nil, fmt.Errorf("%s is not one of this edge's targets (deploy/edge/targets.py records them)", target)
	}
	if minutes < 1 || minutes > p.MaxMinutes {
		return nil, fmt.Errorf("minutes: 1 to %d on this edge", p.MaxMinutes)
	}
	if err := p.judge(person, target, role, minutes); err != nil {
		return nil, err
	}
	k, err := ParseKey(keyLine)
	if err != nil {
		return nil, err
	}
	if err := st.capped(c, p, entry); err != nil {
		return nil, err
	}
	// A challenge counts toward the hourly cap once it is proved (Prove); until then it waits at most UnprovenLife, and
	// at most MaxUnproven wait per entry, so challenges nobody proved cannot fill the cap (security review 2026-12).
	waiting := 0
	for _, x := range st.Pending {
		if x.Entry == entry && !x.Proven && !(x.Person == person && x.Target == target) {
			waiting++
		}
	}
	if waiting >= MaxUnproven {
		return nil, fmt.Errorf("%d challenges wait for their presence proof through the %s entry on this node, the most "+
			"it allows: prove one (unlock-prove), cancel one, or wait %s for them to lapse", waiting, entry, UnprovenLife)
	}
	if why := st.grantsCapped(c, p); why != "" {
		return nil, errors.New(why)
	}
	nonce, err := newNonce(rnd, st)
	if err != nil {
		return nil, err
	}
	// only a challenge of the same entry is replaced: a self-service one never removes the admin's (E-M5)
	st.Pending = slices.DeleteFunc(st.Pending, func(x Challenge) bool {
		return x.Person == person && x.Target == target && x.Entry == entry
	})
	ch := Challenge{Nonce: nonce, Entry: entry, Person: person, Target: target, Minutes: minutes, Key: k.Line,
		Fingerprint: k.Fingerprint(), Made: now(c), MadeAt: c.Now()}
	st.Pending = append(st.Pending, ch)
	st.event(c, p, Event{Kind: "challenged", Entry: entry, Person: person, Target: target, Fingerprint: ch.Fingerprint,
		Nonce: nonce, Minutes: minutes})
	return &ch, nil
}

// Prove records the person's presence proof for a challenge: an SSH signature over ProofText by the challenge's key,
// touched, and with the PIN unless the site dropped it.
func Prove(st *State, c clock.Clock, p Params, nonce, armored string) error {
	p = p.withDefaults()
	st.prune(c, p)
	i := st.find(nonce)
	if i < 0 {
		return fmt.Errorf("no pending challenge %s: it expired, was used or cancelled; start a new one", nonce)
	}
	k, err := ParseKey(st.Pending[i].Key)
	if err != nil {
		return err
	}
	if err := VerifyPresence(armored, k, ProofText(p.Edge, p.Node, nonce), p.RequirePIN); err != nil {
		return err
	}
	if st.Pending[i].Proven {
		return nil // proved already: counted once
	}
	if err := st.capped(c, p, st.Pending[i].Entry); err != nil {
		return err
	}
	st.Pending[i].Proven = true
	st.Pending[i].Made = now(c) // the challenge's life runs from its proof
	if st.Pending[i].Entry == EntrySelf {
		st.MadeSelf = append(st.MadeSelf, st.Pending[i].Made)
	} else {
		st.Made = append(st.Made, st.Pending[i].Made)
	}
	return nil
}

// MaxUnproven challenges may wait for their presence proof per entry, each at most UnprovenLife (E-M5).
const (
	MaxUnproven  = 2
	UnprovenLife = 5 * time.Minute
)

// capped refuses when the entry's proved challenges of the last hour reach the cap.
func (st *State) capped(c clock.Clock, p Params, entry string) error {
	made := st.Made
	if entry == EntrySelf {
		made = st.MadeSelf
	}
	recent := 0
	for _, m := range made {
		if since(c, m) < time.Hour {
			recent++
		}
	}
	if recent >= p.ChallengesPerHour {
		return fmt.Errorf("%d proved challenges in the last hour through the %s entry on this node, the most it allows: "+
			"wait", recent, entry)
	}
	return nil
}

// Unlock checks the code read from KeyClerk for a proven challenge and, when it is right, consumes the challenge and
// grants. minutes is the approved duration: 0 for the challenge's, or less when the approver approved less (the code
// binds what the approver entered).
func Unlock(st *State, c clock.Clock, p Params, entry, nonce, code string, minutes int) (*Grant, error) {
	if err := p.Check(); err != nil {
		return nil, err
	}
	p = p.withDefaults()
	st.prune(c, p)
	if until, locked := st.locked(c, p, entry); locked {
		return nil, fmt.Errorf("unlock is locked out on this node until about %s from now, after too many wrong codes (if "+
			"right codes keep failing, the desk's unlock key may have been rotated: enrol the node's unlock key again)",
			until.Round(time.Minute))
	}
	i := st.find(nonce)
	if i < 0 { // never counted: a mistyped or stale nonce is not a guess at a code
		return nil, fmt.Errorf("no pending challenge %s: it expired, was used or cancelled; start a new one", nonce)
	}
	ch := st.Pending[i]
	if !ch.Proven {
		return nil, fmt.Errorf("challenge %s has no presence proof yet: sign it with the security key first", nonce)
	}
	if minutes == 0 {
		minutes = ch.Minutes
	}
	if minutes < 1 || minutes > ch.Minutes {
		return nil, fmt.Errorf("minutes: 1 to %d, what the challenge asked for", ch.Minutes)
	}
	if minutes > p.MaxMinutes { // the limits may have tightened since the challenge was made
		return nil, fmt.Errorf("minutes: 1 to %d on this edge now: the limits tightened since the challenge was made; "+
			"start a new one", p.MaxMinutes)
	}
	if err := p.judge(ch.Person, ch.Target, p.Targets[ch.Target], minutes); err != nil {
		return nil, err
	}
	if why := st.grantsCapped(c, p); why != "" {
		return nil, errors.New(why)
	}
	secret, err := p.Secret()
	if err != nil {
		return nil, fmt.Errorf("the node's unlock key: %w", err)
	}
	want, err := kcedge.UnlockCode(secret, p.Edge, p.Node, ch.Person, ch.Fingerprint, ch.Target, nonce, minutes)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(normaliseCode(code)), []byte(want)) != 1 {
		st.Wrong[entry] = append(st.Wrong[entry], now(c))
		st.Pending[i].Wrong++
		reason := "a wrong code"
		if st.Pending[i].Wrong >= p.WrongPerChallenge {
			st.Pending = slices.Delete(st.Pending, i, i+1)
			reason += fmt.Sprintf(", the %d%s for this challenge: it is dropped", ch.Wrong+1, ordinal(ch.Wrong+1))
		}
		st.event(c, p, Event{Kind: "refused", Entry: entry, Person: ch.Person, Target: ch.Target, Nonce: nonce, Reason: reason})
		if st.countWrong(c, entry) >= p.WrongPerHour {
			st.Lockout[entry] = now(c)
			st.event(c, p, Event{Kind: "locked_out", Entry: entry, Reason: fmt.Sprintf("%d wrong codes within an hour", p.WrongPerHour)})
		}
		return nil, fmt.Errorf("%s (the code binds edge, node, person, key, target, nonce and minutes: check the approver entered "+
			"the same minutes)", reason)
	}
	receipt, err := Receipt(secret, p.Edge, p.Node, ch.Person, ch.Fingerprint, ch.Target, nonce, minutes, want)
	if err != nil {
		return nil, err
	}
	st.Pending = slices.Delete(st.Pending, i, i+1)
	g := Grant{Account: "unlock-" + strings.ToLower(nonce[:8]), Person: ch.Person, Target: ch.Target,
		Role: p.Targets[ch.Target], Key: ch.Key, Fingerprint: ch.Fingerprint, Nonce: nonce, Minutes: minutes,
		Receipt: receipt,
		From:    now(c), GrantedAt: c.Now()}
	st.Grants = append(st.Grants, g)
	st.Granted = append(st.Granted, g.From)
	st.Reported = append(st.Reported, kcedge.UnlockGrant{Node: p.Node, Nonce: nonce, Person: g.Person, Target: g.Target,
		Fingerprint: g.Fingerprint, Minutes: minutes, Receipt: g.Receipt, GrantedAt: g.GrantedAt.UTC().Format(time.RFC3339)})
	for len(st.Reported) > maxReported {
		i := slices.IndexFunc(st.Reported, func(r kcedge.UnlockGrant) bool { return r.EndedAt != nil })
		if i < 0 {
			break
		}
		st.Reported = slices.Delete(st.Reported, i, i+1)
	}
	st.event(c, p, Event{Kind: "granted", Entry: entry, Person: g.Person, Target: g.Target, Fingerprint: g.Fingerprint,
		Nonce: nonce, Minutes: minutes, Receipt: g.Receipt})
	return &g, nil
}

// Cancel drops a pending challenge.
func Cancel(st *State, c clock.Clock, p Params, nonce string) error {
	i := st.find(nonce)
	if i < 0 {
		return fmt.Errorf("no pending challenge %s", nonce)
	}
	ch := st.Pending[i]
	st.Pending = slices.Delete(st.Pending, i, i+1)
	st.event(c, p, Event{Kind: "cancelled", Entry: ch.Entry, Person: ch.Person, Target: ch.Target, Nonce: nonce})
	return nil
}

// Receipt is what the person reads back to the approver after a right code (decision 0030 point 5); KeyClerk
// computes it the same way from the same secret.
func Receipt(secret []byte, edge, node, person, fingerprint, target, nonce string, minutes int, code string) (string, error) {
	fields := []string{UnlockReceiptContext, edge, node, person, fingerprint, target, nonce, strconv.Itoa(minutes), code}
	for _, f := range fields {
		if f == "" || strings.ContainsAny(f, "|\r\n") {
			return "", errors.New("a receipt field is non-empty text without | or a line break")
		}
	}
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(strings.Join(fields, "|")))
	return base32.StdEncoding.EncodeToString(m.Sum(nil))[:6], nil
}

// UnlockReceiptContext labels the receipt's HMAC.
const UnlockReceiptContext = "kc-unlock-v2-receipt"

// Live returns the grants in force: made on this boot and inside their minutes. A reboot ends every grant (decision
// 0030 point 1).
func Live(st *State, c clock.Clock) []Grant {
	var out []Grant
	for _, g := range st.Grants {
		if g.From.Boot == c.BootID() && c.Boot()-g.From.Up < time.Duration(g.Minutes)*time.Minute {
			out = append(out, g)
		}
	}
	return out
}

// VisitLeases turns live grants into visit leases for the apply layer, each on its own account and narrowed to its
// one target, ending when its minutes run out on the boot clock.
func VisitLeases(gs []Grant, c clock.Clock) []kcedge.VisitLease {
	out := make([]kcedge.VisitLease, 0, len(gs))
	for _, g := range gs {
		left := time.Duration(g.Minutes)*time.Minute - (c.Boot() - g.From.Up)
		ends := c.Now().Add(left)
		out = append(out, kcedge.VisitLease{LeaseID: "unlock:" + g.Nonce, Person: g.Person, Username: g.Account,
			SSHKey: g.Key, Targets: []string{g.Target}, Role: g.Role, From: g.GrantedAt.Format(time.RFC3339),
			Until: ends.Format(time.RFC3339), Ends: ends})
	}
	return out
}

// Prune drops what has run out: challenges past their life, used nonces past theirs, ended grants (with an event),
// and everything of another boot.
func Prune(st *State, c clock.Clock, p Params) { st.prune(c, p.withDefaults()) }

func (st *State) prune(c clock.Clock, p Params) {
	if st.Wrong == nil {
		st.Wrong = map[string][]Mark{}
	}
	if st.Lockout == nil {
		st.Lockout = map[string]Mark{}
	}
	alive := func(m Mark, life time.Duration) bool { return m.Boot == c.BootID() && c.Boot()-m.Up < life }
	st.Pending = slices.DeleteFunc(st.Pending, func(x Challenge) bool {
		if !x.Proven {
			return !alive(x.Made, min(UnprovenLife, p.ChallengeLife))
		}
		return !alive(x.Made, p.ChallengeLife)
	})
	live := Live(st, c)
	st.Grants = slices.DeleteFunc(st.Grants, func(g Grant) bool {
		if slices.ContainsFunc(live, func(l Grant) bool { return l.Nonce == g.Nonce }) {
			return false
		}
		st.event(c, p, Event{Kind: "ended", Person: g.Person, Target: g.Target, Nonce: g.Nonce, Minutes: g.Minutes})
		st.reportEnded(c, g)
		return true
	})
	st.Made = slices.DeleteFunc(st.Made, func(m Mark) bool { return since(c, m) >= time.Hour })
	st.MadeSelf = slices.DeleteFunc(st.MadeSelf, func(m Mark) bool { return since(c, m) >= time.Hour })
	st.Granted = slices.DeleteFunc(st.Granted, func(m Mark) bool { return since(c, m) >= time.Hour })
	for e, ms := range st.Wrong {
		st.Wrong[e] = slices.DeleteFunc(ms, func(m Mark) bool { return since(c, m) >= time.Hour })
	}
	for e, m := range st.Lockout {
		if since(c, m) >= p.Lockout {
			delete(st.Lockout, e)
		}
	}
}

func (st *State) locked(c clock.Clock, p Params, entry string) (time.Duration, bool) {
	m, ok := st.Lockout[entry]
	if !ok {
		return 0, false
	}
	return p.Lockout - since(c, m), true
}

func (st *State) countWrong(c clock.Clock, entry string) int {
	n := 0
	for _, m := range st.Wrong[entry] {
		if since(c, m) < time.Hour {
			n++
		}
	}
	return n
}

// Challenge returns the pending challenge for a nonce (spaces and case ignored), or nil.
func (st *State) Challenge(nonce string) *Challenge {
	if i := st.find(nonce); i >= 0 {
		return &st.Pending[i]
	}
	return nil
}

func (st *State) find(nonce string) int {
	nonce = normaliseCode(nonce)
	return slices.IndexFunc(st.Pending, func(x Challenge) bool { return x.Nonce == nonce })
}

func (st *State) event(c clock.Clock, p Params, e Event) {
	e.Node, e.At = p.Node, c.Now()
	st.Events = append(st.Events, e)
}

// newNonce makes 80 random bits as 16 base32 characters, never one pending. A consumed challenge is removed, so its
// nonce can never be accepted again; a repeat of a past nonce is a 2^-80 draw.
func newNonce(rnd io.Reader, st *State) (string, error) {
	for range 8 {
		b := make([]byte, 10)
		if _, err := io.ReadFull(rnd, b); err != nil {
			return "", fmt.Errorf("no randomness for the nonce: %w", err)
		}
		n := base32.StdEncoding.EncodeToString(b)
		if st.find(n) < 0 {
			return n, nil
		}
	}
	return "", fmt.Errorf("no fresh nonce after 8 draws: the randomness source is broken")
}

// normaliseCode ignores spaces, dashes and case, as a code or a nonce is read over a phone.
func normaliseCode(s string) string {
	return strings.ToUpper(strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' || r == '\t' {
			return -1
		}
		return r
	}, s))
}

// Group shows a nonce or fingerprint in groups of four, easier to read aloud.
func Group(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func ordinal(n int) string {
	switch n {
	case 1:
		return "st"
	case 2:
		return "nd"
	case 3:
		return "rd"
	}
	return "th"
}
