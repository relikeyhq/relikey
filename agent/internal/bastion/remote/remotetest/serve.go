// Package remotetest serves relikey-bastion-v1 in front of any bastion.Admin: the reference for an adapter process and
// the tests' way to run the agent through the socket against a fake bastion.
package remotetest

import (
	"bufio"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"net"
	"time"

	"relikey/agent/internal/bastion"
	"relikey/agent/internal/bastion/remote"
)

// Serve answers each connection on l with b until l is closed. product names the bastion in hello and must match
// b's declaration when b declares one.
func Serve(l net.Listener, b bastion.Admin, product string) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(30 * time.Second))
			line, err := bufio.NewReaderSize(c, 1<<20).ReadBytes('\n')
			if err != nil {
				return
			}
			out, _ := json.Marshal(answer(context.Background(), b, product, line))
			_, _ = c.Write(append(out, '\n'))
		}()
	}
}

type request struct {
	Protocol string         `json:"protocol"`
	Op       string         `json:"op"`
	Args     jsontext.Value `json:"args"`
}

type args struct {
	ID         string             `json:"id"`
	Name       string             `json:"name"`
	Desc       string             `json:"description"`
	AccountID  string             `json:"account_id"`
	RoleID     string             `json:"role_id"`
	TargetID   string             `json:"target_id"`
	Expires    time.Time          `json:"expires"`
	Provider   string             `json:"provider"`
	Email      string             `json:"email"`
	Label      string             `json:"label"`
	OpenSSH    string             `json:"openssh"`
	Credential bastion.Credential `json:"credential"`
}

func fail(err error) remote.Answer {
	kind := "refused"
	switch {
	case bastion.NotFound(err):
		kind = "not_found"
	case bastion.Transient(err):
		kind = "transient"
	}
	return remote.Answer{Error: &remote.Error{Kind: kind, Message: err.Error()}}
}

func ok(v any) remote.Answer {
	if v == nil {
		return remote.Answer{OK: true}
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return fail(err)
	}
	return remote.Answer{OK: true, Result: raw}
}

func answer(ctx context.Context, b bastion.Admin, product string, line []byte) remote.Answer {
	var r request
	if err := json.Unmarshal(line, &r); err != nil || r.Protocol != remote.Protocol {
		return remote.Answer{Error: &remote.Error{Kind: "refused", Message: "not a " + remote.Protocol + " request"}}
	}
	var a args
	if len(r.Args) > 0 {
		if err := json.Unmarshal(r.Args, &a); err != nil {
			return remote.Answer{Error: &remote.Error{Kind: "refused", Message: "args: " + err.Error()}}
		}
	}
	res := func(v any, err error) remote.Answer {
		if err != nil {
			return fail(err)
		}
		return ok(v)
	}
	done := func(err error) remote.Answer { return res(nil, err) }
	switch r.Op {
	case "hello":
		d, _ := b.(bastion.Describer)
		return ok(remote.Hello{Protocol: remote.Protocol, Product: product, DescribesAccounts: d != nil && d.DescribesAccounts()})
	case "accounts":
		v, err := b.Accounts(ctx)
		return res(remote.Wire(v), err)
	case "create_account":
		v, err := b.CreateAccount(ctx, a.Name, a.Desc)
		return res(remote.Wire(v), err)
	case "delete_account":
		return done(b.DeleteAccount(ctx, a.ID))
	case "roles":
		v, err := b.Roles(ctx)
		return res(remote.Wire(v), err)
	case "role_targets":
		v, err := b.RoleTargets(ctx, a.RoleID)
		return res(remote.Wire(v), err)
	case "target_roles":
		v, err := b.TargetRoles(ctx, a.TargetID)
		return res(remote.Wire(v), err)
	case "grants":
		v, err := b.Grants(ctx, a.AccountID)
		return res(remote.Wire(v), err)
	case "grant":
		return done(b.Grant(ctx, a.AccountID, a.RoleID, a.Expires))
	case "set_grant_expiry":
		return done(b.SetGrantExpiry(ctx, a.AccountID, a.RoleID, a.Expires))
	case "revoke":
		return done(b.Revoke(ctx, a.AccountID, a.RoleID))
	case "identities":
		v, err := b.Identities(ctx, a.AccountID)
		return res(remote.Wire(v), err)
	case "add_identity":
		return done(b.AddIdentity(ctx, a.AccountID, a.Provider, a.Email))
	case "remove_identity":
		return done(b.RemoveIdentity(ctx, a.AccountID, a.ID))
	case "keys":
		v, err := b.Keys(ctx, a.AccountID)
		return res(remote.Wire(v), err)
	case "add_key":
		return done(b.AddKey(ctx, a.AccountID, a.Label, a.OpenSSH))
	case "remove_key":
		return done(b.RemoveKey(ctx, a.AccountID, a.ID))
	case "credentials":
		v, err := b.Credentials(ctx, a.AccountID)
		if v == nil {
			v = []bastion.Credential{}
		}
		return res(v, err)
	case "remove_credential":
		return done(b.RemoveCredential(ctx, a.AccountID, a.Credential))
	case "active_sessions":
		v, err := b.ActiveSessions(ctx)
		return res(remote.Wire(v), err)
	case "close_session":
		return done(b.CloseSession(ctx, a.ID))
	case "declare":
		d, isD := b.(bastion.Declarer)
		if !isD {
			return remote.Answer{Error: &remote.Error{Kind: "unsupported", Message: "no declaration"}}
		}
		v, err := d.Declare(ctx)
		return res(remote.Wire(v), err)
	case "hardening":
		h, isH := b.(bastion.Hardener)
		if !isH {
			return remote.Answer{Error: &remote.Error{Kind: "unsupported", Message: "hardening is not read"}}
		}
		v, err := h.Hardening(ctx)
		return res(remote.Wire(v), err)
	case "harden":
		h, isH := b.(bastion.Hardener)
		if !isH {
			return remote.Answer{Error: &remote.Error{Kind: "unsupported", Message: "hardening is not set"}}
		}
		return done(h.Harden(ctx))
	}
	return remote.Answer{Error: &remote.Error{Kind: "unsupported", Message: errors.New("unknown op " + r.Op).Error()}}
}
