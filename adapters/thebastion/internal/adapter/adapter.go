// SPDX-License-Identifier: EUPL-1.2

// Package adapter maps the bastion seam (relikey-bastion-v1, decision 0035) onto The Bastion's --osh commands.
//
// The mapping (decision 0035, chosen 2026-12-03; every answer shape recorded from The Bastion 3.24.01):
//   - an account is a bastion account; its id is its name. Its description is the comment given at creation (it
//     cannot change afterwards), so hello says describes_accounts false and the agent writes only its marker.
//   - a role is a group; its targets are the group's servers, each named ip:port ("*" for any port).
//   - a grant is a guest access to each of the group's servers with a TTL: the bastion ends it by itself, through the
//     group's one egress key. A changed end is a delete and an add (re-adding never moves the end). A group membership
//     or a personal access found on an account is reported as a grant without an end, so the agent removes it.
//   - keys: with self-service keys off (the hardening), only accountCreate can place a key, so an account holds at
//     most one and a key change recreates the account with the same name and comment (its grants come back on the
//     agent's next tick, its open sessions end).
//   - no single sign-on: identities is always empty.
//   - sessions: each account's open ssh sessions through adminSudo selfListSessions; closing one freezes and unfreezes
//     its account, which ends every session of that account.
package adapter

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"relikey/adapters/thebastion/internal/osh"
)

// Product is the name this adapter gives The Bastion in hello and the declaration.
const Product = "the-bastion"

// Error is a refusal of a kind the agent acts on (not_found, transient, unsupported, refused).
type Error struct {
	Kind string
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func refused(format string, a ...any) error  { return &Error{"refused", fmt.Sprintf(format, a...)} }
func notFound(format string, a ...any) error { return &Error{"not_found", fmt.Sprintf(format, a...)} }
func unsupported(msg string) error           { return &Error{"unsupported", msg} }

// Kind says what kind of refusal err is.
func Kind(err error) string {
	var e *Error
	var t osh.TransportError
	switch {
	case errors.As(err, &e):
		return e.Kind
	case errors.As(err, &t), errors.Is(err, context.DeadlineExceeded):
		return "transient"
	}
	return "refused"
}

// Adapter answers the seam's operations through R, acting as an administrator account.
type Adapter struct {
	R   osh.Runner
	Now func() time.Time // the clock TTLs are counted from; time.Now when nil

	mu       sync.Mutex
	sessions map[string]string // session id -> account, from the last active_sessions
}

func (a *Adapter) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// call runs one command and turns a failed answer into the seam's refusal; notFound lists the codes that mean the
// thing does not exist.
func (a *Adapter) call(ctx context.Context, cmd string, args ...any) (osh.Answer, error) {
	ans, err := osh.Call(ctx, a.R, cmd, cmd, args...)
	if err != nil {
		return ans, err
	}
	return ans, verdict(cmd, ans)
}

func (a *Adapter) sudo(ctx context.Context, account, inner string, args ...any) (osh.Answer, error) {
	ans, err := osh.Sudo(ctx, a.R, account, inner, args...)
	if err != nil {
		return ans, err
	}
	return ans, verdict(inner+" as "+account, ans)
}

func verdict(what string, ans osh.Answer) error {
	if ans.OK() {
		return nil
	}
	msg := fmt.Sprintf("%s: %s: %s", what, ans.Code, strings.TrimSpace(ans.Message))
	switch ans.Code {
	case "KO_NOT_FOUND", "KO_GROUP_NOT_FOUND":
		return notFound("%s", msg)
	}
	return refused("%s", msg)
}

// decode reads v from an answer's value; a null value (OK_EMPTY) leaves v as it is.
func decode(what string, ans osh.Answer, v any) error {
	if string(ans.Value) == "null" {
		return nil
	}
	if err := json.Unmarshal(ans.Value, v); err != nil {
		return refused("%s: the answer's shape is not the recorded one: %v", what, err)
	}
	return nil
}

// The wire shapes of relikey-bastion-v1 (docs/bastion-adapter-protocol.md).

type Hello struct {
	Protocol          string `json:"protocol"`
	Product           string `json:"product"`
	DescribesAccounts bool   `json:"describes_accounts"`
}

type Account struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type Named struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Grant struct {
	RoleID  string     `json:"role_id"`
	Role    string     `json:"role"`
	Expires *time.Time `json:"expires"`
	Active  bool       `json:"active"`
}

type Key struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	OpenSSH string `json:"openssh"`
}

type Credential struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
}

type TargetSession struct {
	TargetID string     `json:"target_id"`
	Started  time.Time  `json:"started"`
	Ended    *time.Time `json:"ended"`
}

type Session struct {
	ID        string          `json:"id"`
	Account   string          `json:"account"`
	AccountID string          `json:"account_id"`
	Targets   []TargetSession `json:"targets"`
}

type Declaration struct {
	Product      string   `json:"product"`
	Version      string   `json:"version"`
	Capabilities []string `json:"capabilities"`
	Adapter      []string `json:"adapter"`
}

// Accounts lists every account with the comment it was created with.
func (a *Adapter) Accounts(ctx context.Context) ([]Account, error) {
	ans, err := a.call(ctx, "accountInfo", "--all")
	if err != nil {
		return nil, err
	}
	var all map[string]struct {
		Created *struct {
			Comment *string `json:"comment"`
		} `json:"creation_information"`
	}
	if err := decode("accountInfo --all", ans, &all); err != nil {
		return nil, err
	}
	out := []Account{}
	for name, info := range all {
		acc := Account{ID: name, Name: name}
		if info.Created != nil && info.Created.Comment != nil {
			acc.Description = *info.Created.Comment
		}
		out = append(out, acc)
	}
	slices.SortFunc(out, func(x, y Account) int { return strings.Compare(x.ID, y.ID) })
	return out, nil
}

var accountName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,27}$`)

func checkName(name string) error {
	if !accountName.MatchString(name) {
		return refused("account name %q: The Bastion takes lowercase letters, digits, '.', '_' and '-', at most 28", name)
	}
	return nil
}

// CreateAccount makes an account without a key; its description is its comment and never changes.
func (a *Adapter) CreateAccount(ctx context.Context, name, description string) (Account, error) {
	if err := checkName(name); err != nil {
		return Account{}, err
	}
	if err := a.create(ctx, name, description, ""); err != nil {
		return Account{}, err
	}
	return Account{ID: name, Name: name, Description: description}, nil
}

func (a *Adapter) create(ctx context.Context, name, comment, key string) error {
	args := []any{"--account", name, "--uid-auto"}
	if comment != "" {
		args = append(args, "--comment", osh.Text(comment))
	}
	if key == "" {
		args = append(args, "--no-key")
	} else {
		args = append(args, "--public-key", osh.Text(key))
	}
	_, err := a.call(ctx, "accountCreate", args...)
	return err
}

// DeleteAccount deletes the account; its open sessions end with it.
func (a *Adapter) DeleteAccount(ctx context.Context, id string) error {
	if err := checkName(id); err != nil {
		return err
	}
	_, err := a.call(ctx, "accountDelete", "--account", id, "--no-confirm")
	return err
}

// Roles lists every group.
func (a *Adapter) Roles(ctx context.Context) ([]Named, error) {
	ans, err := a.call(ctx, "groupList", "--all")
	if err != nil {
		return nil, err
	}
	var groups map[string]jsontext.Value
	if err := decode("groupList --all", ans, &groups); err != nil {
		return nil, err
	}
	out := []Named{}
	for g := range groups {
		out = append(out, Named{ID: g, Name: g})
	}
	slices.SortFunc(out, func(x, y Named) int { return strings.Compare(x.ID, y.ID) })
	return out, nil
}

// acl is one access entry as groupListServers, groupListGuestAccesses and accountListAccesses give it; a null user or
// port means any.
type acl struct {
	IP     *string  `json:"ip"`
	User   *string  `json:"user"`
	Port   *string  `json:"port"`
	Expiry *float64 `json:"expiry"`
}

func (x acl) host() (string, error) {
	if x.IP == nil || *x.IP == "" {
		return "", refused("an access entry without an ip")
	}
	return *x.IP, nil
}

func wild(p *string) string {
	if p == nil || *p == "" {
		return "*"
	}
	return *p
}

func (x acl) target() (string, error) {
	h, err := x.host()
	if err != nil {
		return "", err
	}
	return h + ":" + wild(x.Port), nil
}

func (x acl) tuple() ([]any, error) {
	h, err := x.host()
	if err != nil {
		return nil, err
	}
	return []any{"--host", h, "--user", wild(x.User), "--port", wild(x.Port)}, nil
}

var groupName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func (a *Adapter) servers(ctx context.Context, group string) ([]acl, error) {
	if !groupName.MatchString(group) {
		return nil, notFound("group %q: not a group name", group)
	}
	ans, err := a.call(ctx, "groupListServers", "--group", group)
	if err != nil {
		return nil, err
	}
	var s []acl
	return s, decode("groupListServers", ans, &s)
}

// RoleTargets lists the group's servers as targets.
func (a *Adapter) RoleTargets(ctx context.Context, roleID string) ([]Named, error) {
	s, err := a.servers(ctx, roleID)
	if err != nil {
		return nil, err
	}
	out := []Named{}
	for _, x := range s {
		t, err := x.target()
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(out, func(n Named) bool { return n.ID == t }) {
			out = append(out, Named{ID: t, Name: t})
		}
	}
	slices.SortFunc(out, func(x, y Named) int { return strings.Compare(x.ID, y.ID) })
	return out, nil
}

// TargetRoles lists the groups that hold the target among their servers.
func (a *Adapter) TargetRoles(ctx context.Context, targetID string) ([]Named, error) {
	roles, err := a.Roles(ctx)
	if err != nil {
		return nil, err
	}
	out := []Named{}
	for _, r := range roles {
		ts, err := a.RoleTargets(ctx, r.ID)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(ts, func(n Named) bool { return n.ID == targetID }) {
			out = append(out, r)
		}
	}
	return out, nil
}

// access is one entry of accountListAccesses.
type access struct {
	Type  string  `json:"type"`
	Group *string `json:"group"`
	ACL   []acl   `json:"acl"`
}

func (a *Adapter) accesses(ctx context.Context, account string) ([]access, error) {
	if err := checkName(account); err != nil {
		return nil, err
	}
	ans, err := a.call(ctx, "accountListAccesses", "--account", account)
	if err != nil {
		return nil, err
	}
	var v []access
	return v, decode("accountListAccesses", ans, &v)
}

// personal is the role id under which a personal access is reported: "personal:user@ip:port".
const personal = "personal:"

func epoch(f float64) time.Time {
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)).UTC()
}

// Grants reports each group the account reaches: by guest accesses (the earliest end among them), by membership
// (no end), and each personal access (no end, role id personal:...), so the agent removes what no lease holds.
func (a *Adapter) Grants(ctx context.Context, accountID string) ([]Grant, error) {
	acc, err := a.accesses(ctx, accountID)
	if err != nil {
		return nil, err
	}
	byRole := map[string]*Grant{}
	never := map[string]bool{}
	for _, x := range acc {
		switch x.Type {
		case "group-guest", "group-member":
			if x.Group == nil || *x.Group == "" {
				return nil, refused("accountListAccesses: a %s entry without a group", x.Type)
			}
			g := byRole[*x.Group]
			if g == nil {
				g = &Grant{RoleID: *x.Group, Role: *x.Group, Active: true}
				byRole[*x.Group] = g
			}
			if x.Type == "group-member" {
				never[*x.Group] = true
			}
			for _, e := range x.ACL {
				if e.Expiry == nil {
					never[*x.Group] = true
					continue
				}
				if t := epoch(*e.Expiry); g.Expires == nil || t.Before(*g.Expires) {
					g.Expires = &t
				}
			}
		case "personal":
			for _, e := range x.ACL {
				h, err := e.host()
				if err != nil {
					return nil, err
				}
				id := personal + wild(e.User) + "@" + h + ":" + wild(e.Port)
				byRole[id] = &Grant{RoleID: id, Role: id, Active: true}
				never[id] = true
			}
		default:
			return nil, refused("accountListAccesses: an access of type %q, not a recorded one", x.Type)
		}
	}
	out := []Grant{}
	for id, g := range byRole {
		if never[id] {
			g.Expires = nil
		}
		out = append(out, *g)
	}
	slices.SortFunc(out, func(x, y Grant) int { return strings.Compare(x.RoleID, y.RoleID) })
	return out, nil
}

// Grant gives the account a guest access to each of the group's servers until expires.
func (a *Adapter) Grant(ctx context.Context, accountID, roleID string, expires time.Time) error {
	if err := checkName(accountID); err != nil {
		return err
	}
	if strings.HasPrefix(roleID, personal) {
		return unsupported("a personal access is never granted, only removed")
	}
	ttl := int64(math.Ceil(expires.Sub(a.now()).Seconds()))
	if ttl < 1 {
		return refused("grant of %s to %s: its end %s has passed", roleID, accountID, expires.UTC().Format(time.RFC3339))
	}
	s, err := a.servers(ctx, roleID)
	if err != nil {
		return err
	}
	if len(s) == 0 {
		return refused("group %s has no servers: nothing to grant", roleID)
	}
	for _, x := range s {
		tuple, err := x.tuple()
		if err != nil {
			return err
		}
		args := append([]any{"--group", roleID, "--account", accountID}, tuple...)
		if _, err := a.call(ctx, "groupAddGuestAccess", append(args, "--ttl", strconv.FormatInt(ttl, 10))...); err != nil {
			return err
		}
	}
	return nil
}

// SetGrantExpiry removes the grant and gives it again with the new end: The Bastion never moves the end of an access
// (re-adding answers OK_NO_CHANGE). Open sessions are not ended by the removal (measured on 3.24.01); a new
// connection in between is refused.
func (a *Adapter) SetGrantExpiry(ctx context.Context, accountID, roleID string, expires time.Time) error {
	if err := a.Revoke(ctx, accountID, roleID); err != nil && Kind(err) != "not_found" {
		return err
	}
	return a.Grant(ctx, accountID, roleID, expires)
}

// Revoke removes the account's guest accesses to the group and its membership of it, or the personal access.
func (a *Adapter) Revoke(ctx context.Context, accountID, roleID string) error {
	acc, err := a.accesses(ctx, accountID)
	if err != nil {
		return err
	}
	found := false
	for _, x := range acc {
		switch {
		case x.Type == "personal" && strings.HasPrefix(roleID, personal):
			for _, e := range x.ACL {
				h, err := e.host()
				if err != nil {
					return err
				}
				if roleID != personal+wild(e.User)+"@"+h+":"+wild(e.Port) {
					continue
				}
				found = true
				tuple, _ := e.tuple()
				if _, err := a.call(ctx, "accountDelPersonalAccess", append([]any{"--account", accountID}, tuple...)...); err != nil {
					return err
				}
			}
		case x.Group != nil && *x.Group == roleID && x.Type == "group-guest":
			for _, e := range x.ACL {
				tuple, err := e.tuple()
				if err != nil {
					return err
				}
				found = true
				args := append([]any{"--group", roleID, "--account", accountID}, tuple...)
				if _, err := a.call(ctx, "groupDelGuestAccess", args...); err != nil {
					return err
				}
			}
		case x.Group != nil && *x.Group == roleID && x.Type == "group-member":
			found = true
			if _, err := a.call(ctx, "groupDelMember", "--group", roleID, "--account", accountID); err != nil {
				return err
			}
		}
	}
	if !found {
		return notFound("%s holds no access through %s", accountID, roleID)
	}
	return nil
}

// Identities is always empty: The Bastion has no single sign-on.
func (a *Adapter) Identities(ctx context.Context, accountID string) ([]Named, error) {
	return []Named{}, checkName(accountID)
}

// Keys lists the account's ingress keys; a key's id is its fingerprint.
func (a *Adapter) Keys(ctx context.Context, accountID string) ([]Key, error) {
	if err := checkName(accountID); err != nil {
		return nil, err
	}
	ans, err := a.call(ctx, "accountListIngressKeys", "--account", accountID)
	if err != nil {
		return nil, err
	}
	var v struct {
		Keys []struct {
			Fingerprint string `json:"fingerprint"`
			Comment     string `json:"comment"`
			Line        string `json:"line"`
		} `json:"keys"`
	}
	if err := decode("accountListIngressKeys", ans, &v); err != nil {
		return nil, err
	}
	out := []Key{}
	for _, k := range v.Keys {
		if k.Fingerprint == "" || k.Line == "" {
			return nil, refused("accountListIngressKeys: a key without a fingerprint or line")
		}
		out = append(out, Key{ID: k.Fingerprint, Label: k.Comment, OpenSSH: k.Line})
	}
	return out, nil
}

// sameKey compares two OpenSSH key lines by type and key, not comment.
func sameKey(x, y string) bool {
	fx, fy := strings.Fields(x), strings.Fields(y)
	return len(fx) >= 2 && len(fy) >= 2 && fx[0] == fy[0] && fx[1] == fy[1]
}

// AddKey places the key by recreating the account with it (self-service keys are off, so accountCreate is the only
// way a key arrives). An account already holding another key is refused: it can hold one.
func (a *Adapter) AddKey(ctx context.Context, accountID, label, openssh string) error {
	f := strings.Fields(openssh)
	if len(f) < 2 {
		return refused("add_key: %q is not an OpenSSH public key line", openssh)
	}
	line := f[0] + " " + f[1]
	if label != "" {
		line += " " + label
	}
	keys, err := a.Keys(ctx, accountID)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(keys, func(k Key) bool { return sameKey(k.OpenSSH, line) }) {
		return nil
	}
	if len(keys) > 0 {
		return refused("add_key: %s already holds a key; with self-service keys off The Bastion keeps one key per "+
			"account (decision 0035)", accountID)
	}
	if _, err := osh.Command("accountCreate", "--public-key", osh.Text(line)); err != nil {
		return refused("add_key: %v", err)
	}
	return a.recreate(ctx, accountID, line)
}

// RemoveKey recreates the account without the key.
func (a *Adapter) RemoveKey(ctx context.Context, accountID, id string) error {
	keys, err := a.Keys(ctx, accountID)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(keys, func(k Key) bool { return k.ID == id }) {
		return notFound("%s holds no key %s", accountID, id)
	}
	return a.recreate(ctx, accountID, "")
}

// recreate deletes the account and makes it again under the same name and comment with key (none when empty).
func (a *Adapter) recreate(ctx context.Context, accountID, key string) error {
	ans, err := a.call(ctx, "accountInfo", "--account", accountID)
	if err != nil {
		return err
	}
	var info struct {
		Created *struct {
			Comment *string `json:"comment"`
		} `json:"creation_information"`
	}
	if err := decode("accountInfo", ans, &info); err != nil {
		return err
	}
	comment := ""
	if info.Created != nil && info.Created.Comment != nil {
		comment = *info.Created.Comment
	}
	if err := a.DeleteAccount(ctx, accountID); err != nil {
		return err
	}
	if err := a.create(ctx, accountID, comment, key); err != nil {
		return refused("%s was deleted to change its key and could not be made again (the agent makes it on its "+
			"next tick): %v", accountID, err)
	}
	return nil
}

// Credentials lists the account's TOTP and password second factors: every credential that is neither a key nor an
// identity on The Bastion.
func (a *Adapter) Credentials(ctx context.Context, accountID string) ([]Credential, error) {
	if err := checkName(accountID); err != nil {
		return nil, err
	}
	ans, err := a.call(ctx, "accountInfo", "--account", accountID)
	if err != nil {
		return nil, err
	}
	var info struct {
		TOTP     *int `json:"mfa_totp_configured"`
		Password *int `json:"mfa_password_configured"`
	}
	if err := decode("accountInfo", ans, &info); err != nil {
		return nil, err
	}
	if info.TOTP == nil || info.Password == nil {
		return nil, refused("accountInfo: %s's second factors are not in the answer: its credentials are unreadable", accountID)
	}
	out := []Credential{}
	if *info.Password != 0 {
		out = append(out, Credential{ID: "password", Kind: "password"})
	}
	if *info.TOTP != 0 {
		out = append(out, Credential{ID: "totp", Kind: "totp"})
	}
	return out, nil
}

// RemoveCredential resets the second factor.
func (a *Adapter) RemoveCredential(ctx context.Context, accountID string, c Credential) error {
	if err := checkName(accountID); err != nil {
		return err
	}
	cmd := map[string]string{"totp": "accountMFAResetTOTP", "password": "accountMFAResetPassword"}[c.ID]
	if cmd == "" {
		return notFound("%s holds no credential %q", accountID, c.ID)
	}
	_, err := a.call(ctx, cmd, "--account", accountID)
	return err
}

type pastSession struct {
	ID      string   `json:"id"`
	Type    string   `json:"type"`
	Started *float64 `json:"timestamp_started"`
	Ended   *float64 `json:"timestamp_ended"`
	To      *struct {
		IP   *string `json:"ip"`
		Port *string `json:"port"`
	} `json:"to"`
}

// ActiveSessions lists every account's open ssh sessions (timestamp_ended 0), one adminSudo call per account.
func (a *Adapter) ActiveSessions(ctx context.Context) ([]Session, error) {
	accounts, err := a.Accounts(ctx)
	if err != nil {
		return nil, err
	}
	type result struct {
		s   []Session
		err error
	}
	results := make([]result, len(accounts))
	var wg sync.WaitGroup
	for i, acc := range accounts {
		wg.Go(func() {
			s, err := a.sessionsOf(ctx, acc.ID)
			results[i] = result{s, err}
		})
	}
	wg.Wait()
	out := []Session{}
	index := map[string]string{}
	for _, r := range results {
		if r.err != nil {
			return nil, r.err
		}
		for _, s := range r.s {
			index[s.ID] = s.AccountID
		}
		out = append(out, r.s...)
	}
	a.mu.Lock()
	a.sessions = index
	a.mu.Unlock()
	return out, nil
}

func (a *Adapter) sessionsOf(ctx context.Context, account string) ([]Session, error) {
	if err := checkName(account); err != nil {
		return nil, err
	}
	ans, err := a.sudo(ctx, account, "selfListSessions", "--type", "ssh")
	if err != nil {
		return nil, err
	}
	var past []pastSession
	if err := decode("selfListSessions", ans, &past); err != nil {
		return nil, err
	}
	out := []Session{}
	for _, p := range past {
		if p.Ended == nil || p.Started == nil {
			return nil, refused("selfListSessions as %s: a session without its start or end", account)
		}
		if *p.Ended != 0 || p.Type != "ssh" {
			continue
		}
		target := ""
		if p.To != nil && p.To.IP != nil {
			target = *p.To.IP + ":" + wild(p.To.Port)
		}
		out = append(out, Session{ID: p.ID, Account: account, AccountID: account,
			Targets: []TargetSession{{TargetID: target, Started: epoch(*p.Started)}}})
	}
	return out, nil
}

// CloseSession ends the session by freezing its account (which ends every session of the account) and unfreezing it.
func (a *Adapter) CloseSession(ctx context.Context, id string) error {
	a.mu.Lock()
	account, ok := a.sessions[id]
	a.mu.Unlock()
	if !ok {
		if _, err := a.ActiveSessions(ctx); err != nil {
			return err
		}
		a.mu.Lock()
		account, ok = a.sessions[id]
		a.mu.Unlock()
		if !ok {
			return notFound("no open session %s", id)
		}
	}
	if _, err := a.call(ctx, "accountFreeze", "--account", account,
		"--reason", osh.Text("session "+id+" closed by the edge agent")); err != nil {
		return err
	}
	if _, err := a.call(ctx, "accountUnfreeze", "--account", account); err != nil {
		return refused("session %s ended, but %s stays frozen: %v", id, account, err)
	}
	return nil
}

var versionLine = regexp.MustCompile(`the-bastion-(\d+\.\d+\.\d+)`)

// Declare reads the version from info's header and states what the bastion enforces by itself: guest accesses end
// at their TTL (expires_grants) and the group's egress key reaches the targets (injects_credentials). Not declared:
// ends_sessions_on_revoke (a removed access leaves an open session running, measured on 3.24.01), records_sessions
// (not checked to be always on), extends_grants (a changed end is a removal and a new grant).
func (a *Adapter) Declare(ctx context.Context) (Declaration, error) {
	ans, err := a.call(ctx, "info")
	if err != nil {
		return Declaration{}, err
	}
	m := versionLine.FindSubmatch(ans.Raw)
	if m == nil {
		return Declaration{}, refused("info: no version in its header")
	}
	return Declaration{Product: Product, Version: string(m[1]),
		Capabilities: []string{"expires_grants", "injects_credentials"}, Adapter: []string{}}, nil
}
