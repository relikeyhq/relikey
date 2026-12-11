// SPDX-License-Identifier: EUPL-1.2

package warpgate

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"relikey/agent/internal/bastion"
)

// Bastion adapts Warpgate's admin API to the bastion role (decision 0023): Warpgate's users are accounts, its role
// assignments with expires_at are grants (removed ones stay listed as inactive: Warpgate's soft delete), its SSO
// credentials are identities, its public-key credentials are keys, and its passwords, one-time-password seeds and
// client certificates are the other credentials.
type Bastion struct{ C *Client }

var _ bastion.Admin = Bastion{}
var _ bastion.Declarer = Bastion{}
var _ bastion.LeaseCredentials = Bastion{}

// nf maps Warpgate's 404 to the role's not-found, keeping Warpgate's message.
func nf(err error) error {
	if NotFound(err) {
		return fmt.Errorf("%w: %v", bastion.ErrNotFound, err)
	}
	return err
}

func (b Bastion) Accounts(ctx context.Context) ([]bastion.Account, error) {
	us, err := b.C.Users(ctx)
	out := make([]bastion.Account, 0, len(us))
	for _, u := range us {
		out = append(out, bastion.Account{ID: u.ID, Name: u.Username, Description: u.Description})
	}
	return out, nf(err)
}

// DescribesAccounts: Warpgate keeps a description on each user (bastion.Describer).
func (b Bastion) DescribesAccounts() bool { return true }

func (b Bastion) CreateAccount(ctx context.Context, name, description string) (bastion.Account, error) {
	u, err := b.C.CreateUser(ctx, name, description)
	return bastion.Account{ID: u.ID, Name: u.Username, Description: u.Description}, nf(err)
}

func (b Bastion) DeleteAccount(ctx context.Context, id string) error {
	return nf(b.C.DeleteUser(ctx, id))
}

func roles(rs []Role) []bastion.Role {
	out := make([]bastion.Role, 0, len(rs))
	for _, r := range rs {
		out = append(out, bastion.Role{ID: r.ID, Name: r.Name})
	}
	return out
}

func (b Bastion) Roles(ctx context.Context) ([]bastion.Role, error) {
	rs, err := b.C.Roles(ctx)
	return roles(rs), nf(err)
}

func (b Bastion) RoleTargets(ctx context.Context, roleID string) ([]bastion.Target, error) {
	ts, err := b.C.RoleTargets(ctx, roleID)
	out := make([]bastion.Target, 0, len(ts))
	for _, t := range ts {
		out = append(out, bastion.Target{ID: t.ID, Name: t.Name})
	}
	return out, nf(err)
}

func (b Bastion) TargetRoles(ctx context.Context, targetID string) ([]bastion.Role, error) {
	rs, err := b.C.TargetRoles(ctx, targetID)
	return roles(rs), nf(err)
}

func (b Bastion) Grants(ctx context.Context, accountID string) ([]bastion.Grant, error) {
	ras, err := b.C.UserRoles(ctx, accountID)
	out := make([]bastion.Grant, 0, len(ras))
	for _, ra := range ras {
		out = append(out, bastion.Grant{RoleID: ra.ID, Role: ra.Name, Expires: ra.ExpiresAt, Active: ra.IsActive})
	}
	return out, nf(err)
}

func (b Bastion) Grant(ctx context.Context, accountID, roleID string, expires time.Time) error {
	return nf(b.C.AddUserRole(ctx, accountID, roleID, expires))
}

func (b Bastion) SetGrantExpiry(ctx context.Context, accountID, roleID string, expires time.Time) error {
	return nf(b.C.SetUserRoleExpiry(ctx, accountID, roleID, expires))
}

func (b Bastion) Revoke(ctx context.Context, accountID, roleID string) error {
	return nf(b.C.RemoveUserRole(ctx, accountID, roleID))
}

func (b Bastion) Identities(ctx context.Context, accountID string) ([]bastion.Identity, error) {
	cs, err := b.C.SSOCredentials(ctx, accountID)
	out := make([]bastion.Identity, 0, len(cs))
	for _, c := range cs {
		out = append(out, bastion.Identity{ID: c.ID, Provider: c.Provider, Email: c.Email})
	}
	return out, nf(err)
}

func (b Bastion) AddIdentity(ctx context.Context, accountID, provider, email string) error {
	return nf(b.C.AddSSOCredential(ctx, accountID, provider, email))
}

// MintLeasePassword adds a random password to the account and makes it the credential the account presents for the
// named protocols (decision 0037: a lease credential for RDP and web). It returns the credential, which the agent
// records as its own and removes at the lease's end, and the password, which only the person receives.
func (b Bastion) MintLeasePassword(ctx context.Context, accountID string, protocols []string) (bastion.Credential, string, error) {
	raw := make([]byte, 24) // 192 bits
	if _, err := rand.Read(raw); err != nil {
		return bastion.Credential{}, "", err
	}
	pw := base64.RawURLEncoding.EncodeToString(raw)
	c, err := b.C.AddPasswordCredential(ctx, accountID, pw)
	if err != nil {
		return bastion.Credential{}, "", nf(err)
	}
	cred := bastion.Credential{ID: c.ID, Kind: "passwords"}
	policy := map[string][]string{}
	for _, p := range protocols {
		policy[p] = []string{"Password"}
	}
	if err := b.C.SetCredentialPolicy(ctx, accountID, policy); err != nil {
		_ = b.C.DeleteOtherCredential(ctx, accountID, cred.Kind, cred.ID) // never leave a password without its policy
		return bastion.Credential{}, "", nf(err)
	}
	return cred, pw, nil
}

func (b Bastion) RemoveIdentity(ctx context.Context, accountID, id string) error {
	return nf(b.C.DeleteSSOCredential(ctx, accountID, id))
}

func (b Bastion) Keys(ctx context.Context, accountID string) ([]bastion.Key, error) {
	ks, err := b.C.PublicKeys(ctx, accountID)
	out := make([]bastion.Key, 0, len(ks))
	for _, k := range ks {
		out = append(out, bastion.Key{ID: k.ID, Label: k.Label, OpenSSH: k.OpenSSHPublicKey})
	}
	return out, nf(err)
}

func (b Bastion) AddKey(ctx context.Context, accountID, label, openssh string) error {
	return nf(b.C.AddPublicKey(ctx, accountID, label, openssh))
}

func (b Bastion) RemoveKey(ctx context.Context, accountID, id string) error {
	return nf(b.C.DeletePublicKey(ctx, accountID, id))
}

// Credentials lists the user's passwords, one-time-password seeds and client certificates; one list that cannot be
// read fails the whole read.
func (b Bastion) Credentials(ctx context.Context, accountID string) ([]bastion.Credential, error) {
	var out []bastion.Credential
	for _, kind := range OtherCredentialKinds {
		cs, err := b.C.OtherCredentials(ctx, accountID, kind)
		if err != nil {
			return nil, nf(err)
		}
		for _, c := range cs {
			out = append(out, bastion.Credential{ID: c.ID, Kind: kind})
		}
	}
	return out, nil
}

func (b Bastion) RemoveCredential(ctx context.Context, accountID string, c bastion.Credential) error {
	if !slices.Contains(OtherCredentialKinds, c.Kind) {
		return fmt.Errorf("credential kind %q is not one Warpgate has", c.Kind)
	}
	return nf(b.C.DeleteOtherCredential(ctx, accountID, c.Kind, c.ID))
}

func (b Bastion) ActiveSessions(ctx context.Context) ([]bastion.Session, error) {
	ss, err := b.C.ActiveSessions(ctx)
	out := make([]bastion.Session, 0, len(ss))
	for _, s := range ss {
		ts := make([]bastion.TargetSession, 0, len(s.TargetSessions))
		for _, t := range s.TargetSessions {
			ts = append(ts, bastion.TargetSession{TargetID: t.TargetID, Started: t.Started, Ended: t.Ended})
		}
		out = append(out, bastion.Session{ID: s.ID, Account: s.Username, AccountID: s.UserID, Targets: ts})
	}
	return out, nf(err)
}

func (b Bastion) CloseSession(ctx context.Context, id string) error {
	return nf(b.C.CloseSession(ctx, id))
}

func (b Bastion) Hardening(ctx context.Context) (bastion.Hardening, error) {
	p, err := b.C.Parameters(ctx)
	h := bastion.Hardening{SelfServiceCredentials: p.AllowOwnCredentialManagement, PasswordSSH: p.SSHClientAuthPassword}
	if p.MaxAPITokenDurationSeconds != nil {
		h.APITokenMaxSeconds = *p.MaxAPITokenDurationSeconds
	}
	return h, nf(err)
}

func (b Bastion) Harden(ctx context.Context) error {
	return nf(b.C.SetParameters(ctx, map[string]any{"allow_own_credential_management": false,
		"ssh_client_auth_password": false, "max_api_token_duration_seconds": bastion.APITokenMax}))
}

// Declare says what Warpgate enforces by itself at the version it reports (edge protocol 1.4, section 7.1):
// expires_grants (a role assignment carries its expiry, which Warpgate enforces) and injects_credentials (Warpgate holds
// the target's credential) in every version the agent supports; ends_sessions_on_revoke from 0.30.2, where removing a
// role ends its live sessions (warp-tech/warpgate#2789). Not declared: records_sessions, since recording is a setting
// in Warpgate's own configuration file that the admin API does not show, so the agent cannot vouch for it;
// matches_subject, until Warpgate matches single sign-on by subject; second_key and caps_session_hours, which Warpgate
// does not do itself. The adapter reads and restores the hardening (reads_hardening).
func (b Bastion) Declare(ctx context.Context) (bastion.Declaration, error) {
	v, err := b.C.Version(ctx)
	if err != nil {
		return bastion.Declaration{}, err
	}
	caps := []string{"expires_grants", "injects_credentials"}
	if atLeast(v, 0, 30, 2) {
		caps = append(caps, "ends_sessions_on_revoke")
	}
	slices.Sort(caps)
	return bastion.Declaration{Product: "warpgate", Version: v, Capabilities: caps, Adapter: []string{"reads_hardening"}}, nil
}

// atLeast reports whether a version "major.minor.patch" (a suffix such as -rc.1 ignored) is at least the one given; an
// unreadable version is not, so nothing is declared on a guess.
func atLeast(v string, major, minor, patch int) bool {
	core, _, _ := strings.Cut(v, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return false
	}
	var n [3]int
	for i, s := range parts {
		x, err := strconv.Atoi(s)
		if err != nil || x < 0 {
			return false
		}
		n[i] = x
	}
	want := [3]int{major, minor, patch}
	for i := range n {
		if n[i] != want[i] {
			return n[i] > want[i]
		}
	}
	return true
}
