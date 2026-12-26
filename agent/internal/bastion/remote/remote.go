// Package remote is the bastion seam over a local socket (decision 0035, amended 2026-12-03): the agent drives a
// bastion whose adapter runs as its own process, in its own Go module, so the agent's dependencies never grow (decision
// 0026). The wire is relikey-bastion-v1 (docs/reference/bastion-adapter-protocol.md): one JSON request line and one
// JSON answer line per connection on a Unix socket only the agent and the adapter share.
package remote

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"time"

	"relikey/agent/internal/bastion"
)

// Protocol is the wire's name and version; an adapter that answers another is refused.
const Protocol = "relikey-bastion-v1"

// MaxAnswer bounds one answer line: a bastion's whole account list fits, a runaway adapter does not.
const MaxAnswer = 8 << 20

// Request is one call: the operation and its arguments.
type Request struct {
	Protocol string `json:"protocol"`
	Op       string `json:"op"`
	Args     any    `json:"args,omitzero"`
}

// Answer is the adapter's reply: the result, or an error of a kind the agent acts on.
type Answer struct {
	OK     bool           `json:"ok"`
	Result jsontext.Value `json:"result,omitzero"`
	Error  *Error         `json:"error,omitempty"`
}

// Error kinds: not_found (the thing does not exist: a removal of it is done), transient (ask again later),
// unsupported (the bastion cannot do this: the adapter states the gap), refused (any other failure).
type Error struct {
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

// Hello is the adapter's answer to hello: the protocol, the product it drives and what it can do beyond the
// required operations.
type Hello struct {
	Protocol          string `json:"protocol"`
	Product           string `json:"product"`
	DescribesAccounts bool   `json:"describes_accounts"`
}

// Bastion is the agent's side: every operation of bastion.Admin, with Declarer, Hardener and Describer, sent to the
// adapter at Socket.
type Bastion struct {
	Socket  string
	Timeout time.Duration // per call; 20 s when zero
	hello   Hello
}

var (
	_ bastion.Admin     = (*Bastion)(nil)
	_ bastion.Declarer  = (*Bastion)(nil)
	_ bastion.Hardener  = (*Bastion)(nil)
	_ bastion.Describer = (*Bastion)(nil)
)

// Dial asks the adapter at socket who it is and refuses one that speaks another protocol.
func Dial(ctx context.Context, socket string) (*Bastion, error) {
	b := &Bastion{Socket: socket}
	if err := b.call(ctx, "hello", nil, &b.hello); err != nil {
		return nil, fmt.Errorf("the bastion adapter at %s: %w", socket, err)
	}
	if b.hello.Protocol != Protocol {
		return nil, fmt.Errorf("the bastion adapter at %s speaks %q, not %s: install the adapter release that "+
			"matches this agent", socket, b.hello.Protocol, Protocol)
	}
	if b.hello.Product == "" {
		return nil, fmt.Errorf("the bastion adapter at %s names no product", socket)
	}
	return b, nil
}

// Product is the bastion product the adapter drives, as its hello said.
func (b *Bastion) Product() string { return b.hello.Product }

type transient struct{ msg string }

func (t transient) Error() string   { return t.msg }
func (t transient) Transient() bool { return true }

type permanent struct{ msg string }

func (p permanent) Error() string   { return p.msg }
func (p permanent) Transient() bool { return false }

func (b *Bastion) call(ctx context.Context, op string, args, out any) error {
	timeout := b.Timeout
	if timeout == 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", b.Socket)
	if err != nil {
		return transient{fmt.Sprintf("%s: cannot reach the adapter: %v", op, err)} // a restarting adapter
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	line, err := json.Marshal(Request{Protocol: Protocol, Op: op, Args: args})
	if err != nil {
		return err
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return transient{fmt.Sprintf("%s: %v", op, err)}
	}
	r := bufio.NewReaderSize(conn, 64<<10)
	var buf bytes.Buffer
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			return transient{fmt.Sprintf("%s: no answer from the adapter: %v", op, err)}
		}
		if buf.Len()+len(chunk) > MaxAnswer {
			return permanent{fmt.Sprintf("%s: the adapter's answer is longer than %d bytes", op, MaxAnswer)}
		}
		buf.Write(chunk)
		if !isPrefix {
			break
		}
	}
	var a Answer
	if err := json.Unmarshal(buf.Bytes(), &a); err != nil {
		return permanent{fmt.Sprintf("%s: the adapter's answer is not %s: %v", op, Protocol, err)}
	}
	if !a.OK {
		if a.Error == nil {
			return permanent{op + ": the adapter refused without saying why"}
		}
		msg := fmt.Sprintf("%s: %s", op, a.Error.Message)
		switch a.Error.Kind {
		case "not_found":
			return fmt.Errorf("%s: %w", msg, bastion.ErrNotFound)
		case "transient":
			return transient{msg}
		case "unsupported":
			return permanent{msg + " (the bastion cannot do this; its adapter states the gap)"}
		default:
			return permanent{msg}
		}
	}
	if out == nil {
		return nil
	}
	if len(a.Result) == 0 {
		return permanent{op + ": the adapter answered without a result"}
	}
	if err := json.Unmarshal(a.Result, out); err != nil {
		return permanent{fmt.Sprintf("%s: the adapter's result: %v", op, err)}
	}
	return nil
}

// The wire shapes (docs/reference/bastion-adapter-protocol.md); times are RFC 3339 in UTC.

type wireAccount struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type wireRole struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type wireTarget struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type wireGrant struct {
	RoleID  string     `json:"role_id"`
	Role    string     `json:"role"`
	Expires *time.Time `json:"expires"`
	Active  bool       `json:"active"`
}

type wireIdentity struct {
	ID       string `json:"id"`
	Provider string `json:"provider"`
	Email    string `json:"email"`
}

type wireKey struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	OpenSSH string `json:"openssh"`
}

type wireTargetSession struct {
	TargetID string     `json:"target_id"`
	Started  time.Time  `json:"started"`
	Ended    *time.Time `json:"ended"`
}

type wireSession struct {
	ID        string              `json:"id"`
	Account   string              `json:"account"`
	AccountID string              `json:"account_id"`
	Targets   []wireTargetSession `json:"targets"`
}

type wireHardening struct {
	SelfServiceCredentials bool  `json:"self_service_credentials"`
	PasswordSSH            bool  `json:"password_ssh"`
	APITokenMaxSeconds     int64 `json:"api_token_max_seconds"`
}

type wireDeclaration struct {
	Product      string   `json:"product"`
	Version      string   `json:"version"`
	Capabilities []string `json:"capabilities"`
	Adapter      []string `json:"adapter"`
}

type acct struct {
	AccountID string `json:"account_id"`
}

func (b *Bastion) Accounts(ctx context.Context) ([]bastion.Account, error) {
	var w []wireAccount
	if err := b.call(ctx, "accounts", nil, &w); err != nil {
		return nil, err
	}
	out := make([]bastion.Account, 0, len(w))
	for _, x := range w {
		out = append(out, bastion.Account(x))
	}
	return out, nil
}

func (b *Bastion) CreateAccount(ctx context.Context, name, description string) (bastion.Account, error) {
	var w wireAccount
	err := b.call(ctx, "create_account", map[string]string{"name": name, "description": description}, &w)
	return bastion.Account(w), err
}

func (b *Bastion) DeleteAccount(ctx context.Context, id string) error {
	return b.call(ctx, "delete_account", map[string]string{"id": id}, nil)
}

func (b *Bastion) Roles(ctx context.Context) ([]bastion.Role, error) {
	var w []wireRole
	if err := b.call(ctx, "roles", nil, &w); err != nil {
		return nil, err
	}
	out := make([]bastion.Role, 0, len(w))
	for _, x := range w {
		out = append(out, bastion.Role(x))
	}
	return out, nil
}

func (b *Bastion) RoleTargets(ctx context.Context, roleID string) ([]bastion.Target, error) {
	return b.targets(ctx, "role_targets", map[string]string{"role_id": roleID})
}

func (b *Bastion) targets(ctx context.Context, op string, args any) ([]bastion.Target, error) {
	var w []wireTarget
	if err := b.call(ctx, op, args, &w); err != nil {
		return nil, err
	}
	out := make([]bastion.Target, 0, len(w))
	for _, x := range w {
		out = append(out, bastion.Target(x))
	}
	return out, nil
}

func (b *Bastion) TargetRoles(ctx context.Context, targetID string) ([]bastion.Role, error) {
	var w []wireRole
	if err := b.call(ctx, "target_roles", map[string]string{"target_id": targetID}, &w); err != nil {
		return nil, err
	}
	out := make([]bastion.Role, 0, len(w))
	for _, x := range w {
		out = append(out, bastion.Role(x))
	}
	return out, nil
}

func (b *Bastion) Grants(ctx context.Context, accountID string) ([]bastion.Grant, error) {
	var w []wireGrant
	if err := b.call(ctx, "grants", acct{accountID}, &w); err != nil {
		return nil, err
	}
	out := make([]bastion.Grant, 0, len(w))
	for _, x := range w {
		out = append(out, bastion.Grant(x))
	}
	return out, nil
}

type grantArgs struct {
	AccountID string    `json:"account_id"`
	RoleID    string    `json:"role_id"`
	Expires   time.Time `json:"expires"`
}

func (b *Bastion) Grant(ctx context.Context, accountID, roleID string, expires time.Time) error {
	return b.call(ctx, "grant", grantArgs{accountID, roleID, expires.UTC()}, nil)
}

func (b *Bastion) SetGrantExpiry(ctx context.Context, accountID, roleID string, expires time.Time) error {
	return b.call(ctx, "set_grant_expiry", grantArgs{accountID, roleID, expires.UTC()}, nil)
}

func (b *Bastion) Revoke(ctx context.Context, accountID, roleID string) error {
	return b.call(ctx, "revoke", map[string]string{"account_id": accountID, "role_id": roleID}, nil)
}

func (b *Bastion) Identities(ctx context.Context, accountID string) ([]bastion.Identity, error) {
	var w []wireIdentity
	if err := b.call(ctx, "identities", acct{accountID}, &w); err != nil {
		return nil, err
	}
	out := make([]bastion.Identity, 0, len(w))
	for _, x := range w {
		out = append(out, bastion.Identity(x))
	}
	return out, nil
}

func (b *Bastion) AddIdentity(ctx context.Context, accountID, provider, email string) error {
	return b.call(ctx, "add_identity", map[string]string{"account_id": accountID, "provider": provider, "email": email}, nil)
}

func (b *Bastion) RemoveIdentity(ctx context.Context, accountID, id string) error {
	return b.call(ctx, "remove_identity", map[string]string{"account_id": accountID, "id": id}, nil)
}

func (b *Bastion) Keys(ctx context.Context, accountID string) ([]bastion.Key, error) {
	var w []wireKey
	if err := b.call(ctx, "keys", acct{accountID}, &w); err != nil {
		return nil, err
	}
	out := make([]bastion.Key, 0, len(w))
	for _, x := range w {
		out = append(out, bastion.Key(x))
	}
	return out, nil
}

func (b *Bastion) AddKey(ctx context.Context, accountID, label, openssh string) error {
	return b.call(ctx, "add_key", map[string]string{"account_id": accountID, "label": label, "openssh": openssh}, nil)
}

func (b *Bastion) RemoveKey(ctx context.Context, accountID, id string) error {
	return b.call(ctx, "remove_key", map[string]string{"account_id": accountID, "id": id}, nil)
}

func (b *Bastion) Credentials(ctx context.Context, accountID string) ([]bastion.Credential, error) {
	var w []bastion.Credential
	if err := b.call(ctx, "credentials", acct{accountID}, &w); err != nil {
		return nil, err
	}
	return w, nil
}

func (b *Bastion) RemoveCredential(ctx context.Context, accountID string, c bastion.Credential) error {
	return b.call(ctx, "remove_credential", map[string]any{"account_id": accountID, "credential": c}, nil)
}

func (b *Bastion) ActiveSessions(ctx context.Context) ([]bastion.Session, error) {
	var w []wireSession
	if err := b.call(ctx, "active_sessions", nil, &w); err != nil {
		return nil, err
	}
	out := make([]bastion.Session, 0, len(w))
	for _, x := range w {
		s := bastion.Session{ID: x.ID, Account: x.Account, AccountID: x.AccountID}
		for _, t := range x.Targets {
			s.Targets = append(s.Targets, bastion.TargetSession(t))
		}
		out = append(out, s)
	}
	return out, nil
}

func (b *Bastion) CloseSession(ctx context.Context, id string) error {
	return b.call(ctx, "close_session", map[string]string{"id": id}, nil)
}

func (b *Bastion) Declare(ctx context.Context) (bastion.Declaration, error) {
	var w wireDeclaration
	if err := b.call(ctx, "declare", nil, &w); err != nil {
		return bastion.Declaration{}, err
	}
	if w.Product != b.hello.Product {
		return bastion.Declaration{}, errors.New("declare: the adapter declares another product than its hello named")
	}
	return bastion.Declaration(w), nil
}

func (b *Bastion) Hardening(ctx context.Context) (bastion.Hardening, error) {
	var w wireHardening
	err := b.call(ctx, "hardening", nil, &w)
	return bastion.Hardening(w), err
}

func (b *Bastion) Harden(ctx context.Context) error { return b.call(ctx, "harden", nil, nil) }

// DescribesAccounts is what the adapter's hello said.
func (b *Bastion) DescribesAccounts() bool { return b.hello.DescribesAccounts }

// Wire is a bastion value, or a list of them, in its wire shape: what an adapter written in Go answers. Values of other
// types are returned as they are.
func Wire(v any) any {
	switch x := v.(type) {
	case bastion.Account:
		return wireAccount(x)
	case []bastion.Account:
		return each(x, func(a bastion.Account) wireAccount { return wireAccount(a) })
	case []bastion.Role:
		return each(x, func(a bastion.Role) wireRole { return wireRole(a) })
	case []bastion.Target:
		return each(x, func(a bastion.Target) wireTarget { return wireTarget(a) })
	case []bastion.Grant:
		return each(x, func(a bastion.Grant) wireGrant { return wireGrant(a) })
	case []bastion.Identity:
		return each(x, func(a bastion.Identity) wireIdentity { return wireIdentity(a) })
	case []bastion.Key:
		return each(x, func(a bastion.Key) wireKey { return wireKey(a) })
	case []bastion.Session:
		return each(x, func(s bastion.Session) wireSession {
			w := wireSession{ID: s.ID, Account: s.Account, AccountID: s.AccountID, Targets: []wireTargetSession{}}
			for _, t := range s.Targets {
				w.Targets = append(w.Targets, wireTargetSession(t))
			}
			return w
		})
	case bastion.Declaration:
		return wireDeclaration(x)
	case bastion.Hardening:
		return wireHardening(x)
	}
	return v
}

func each[T, W any](in []T, f func(T) W) []W {
	out := make([]W, 0, len(in))
	for _, x := range in {
		out = append(out, f(x))
	}
	return out
}
