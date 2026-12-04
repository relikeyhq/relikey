// SPDX-License-Identifier: EUPL-1.2

package adapter

import (
	"bufio"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net"
	"time"
)

// Protocol is the wire this adapter answers (docs/bastion-adapter-protocol.md).
const Protocol = "relikey-bastion-v1"

type request struct {
	Protocol string         `json:"protocol"`
	Op       string         `json:"op"`
	Args     jsontext.Value `json:"args"`
}

type args struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Desc       string     `json:"description"`
	AccountID  string     `json:"account_id"`
	RoleID     string     `json:"role_id"`
	TargetID   string     `json:"target_id"`
	Expires    time.Time  `json:"expires"`
	Label      string     `json:"label"`
	OpenSSH    string     `json:"openssh"`
	Credential Credential `json:"credential"`
}

type wireError struct {
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

type answer struct {
	OK     bool           `json:"ok"`
	Result jsontext.Value `json:"result,omitzero"`
	Error  *wireError     `json:"error,omitempty"`
}

// Serve answers each connection on l until l is closed: one request line, one answer line. Each call gets at most
// callTimeout (the agent waits 20 s).
func Serve(l net.Listener, a *Adapter, callTimeout time.Duration) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(callTimeout + 5*time.Second))
			line, err := bufio.NewReaderSize(c, 1<<20).ReadBytes('\n')
			if err != nil {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
			defer cancel()
			out, _ := json.Marshal(Handle(ctx, a, line))
			_, _ = c.Write(append(out, '\n'))
		}()
	}
}

func fail(err error) answer {
	return answer{Error: &wireError{Kind: Kind(err), Message: err.Error()}}
}

func result(v any, err error) answer {
	if err != nil {
		return fail(err)
	}
	if v == nil {
		return answer{OK: true}
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return fail(err)
	}
	return answer{OK: true, Result: raw}
}

// Handle answers one request line.
func Handle(ctx context.Context, a *Adapter, line []byte) answer {
	var r request
	if err := json.Unmarshal(line, &r); err != nil || r.Protocol != Protocol {
		return answer{Error: &wireError{Kind: "refused", Message: "not a " + Protocol + " request"}}
	}
	var x args
	if len(r.Args) > 0 && string(r.Args) != "null" {
		if err := json.Unmarshal(r.Args, &x); err != nil {
			return answer{Error: &wireError{Kind: "refused", Message: "args: " + err.Error()}}
		}
	}
	done := func(err error) answer { return result(nil, err) }
	switch r.Op {
	case "hello":
		return result(Hello{Protocol: Protocol, Product: Product, DescribesAccounts: false}, nil)
	case "accounts":
		return result(a.Accounts(ctx))
	case "create_account":
		return result(a.CreateAccount(ctx, x.Name, x.Desc))
	case "delete_account":
		return done(a.DeleteAccount(ctx, x.ID))
	case "roles":
		return result(a.Roles(ctx))
	case "role_targets":
		return result(a.RoleTargets(ctx, x.RoleID))
	case "target_roles":
		return result(a.TargetRoles(ctx, x.TargetID))
	case "grants":
		return result(a.Grants(ctx, x.AccountID))
	case "grant":
		return done(a.Grant(ctx, x.AccountID, x.RoleID, x.Expires))
	case "set_grant_expiry":
		return done(a.SetGrantExpiry(ctx, x.AccountID, x.RoleID, x.Expires))
	case "revoke":
		return done(a.Revoke(ctx, x.AccountID, x.RoleID))
	case "identities":
		return result(a.Identities(ctx, x.AccountID))
	case "add_identity":
		return fail(unsupported("The Bastion has no single sign-on: people sign in with their lease's key"))
	case "remove_identity":
		return fail(notFound("The Bastion has no single sign-on identities"))
	case "keys":
		return result(a.Keys(ctx, x.AccountID))
	case "add_key":
		return done(a.AddKey(ctx, x.AccountID, x.Label, x.OpenSSH))
	case "remove_key":
		return done(a.RemoveKey(ctx, x.AccountID, x.ID))
	case "credentials":
		return result(a.Credentials(ctx, x.AccountID))
	case "remove_credential":
		return done(a.RemoveCredential(ctx, x.AccountID, x.Credential))
	case "active_sessions":
		return result(a.ActiveSessions(ctx))
	case "close_session":
		return done(a.CloseSession(ctx, x.ID))
	case "declare":
		return result(a.Declare(ctx))
	case "hardening":
		return fail(unsupported("The Bastion's plugin settings (plugin.<name>.conf) cannot be read over --osh: " +
			"the operator disables the self-service key and MFA plugins (adapters/thebastion/README.md)"))
	case "harden":
		return fail(unsupported("The Bastion's plugin settings cannot be set over --osh"))
	}
	return fail(unsupported("unknown op " + r.Op))
}
