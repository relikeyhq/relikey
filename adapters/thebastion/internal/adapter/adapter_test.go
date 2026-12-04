// SPDX-License-Identifier: EUPL-1.2

package adapter

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fake replays recorded answers (testdata/3.24.01) by exact command line; an unexpected line fails the test.
type fake struct {
	t     *testing.T
	lines map[string]string // command line (without "--json-greppable --osh ") -> fixture
	calls []string
}

func (f *fake) Run(_ context.Context, line string) ([]byte, error) {
	cmd := strings.TrimPrefix(line, "--json-greppable --osh ")
	f.calls = append(f.calls, cmd)
	name, ok := f.lines[cmd]
	if !ok {
		f.t.Fatalf("unexpected command: %s", cmd)
	}
	b, err := os.ReadFile(filepath.Join("../../testdata/3.24.01", name+".txt"))
	if err != nil {
		f.t.Fatal(err)
	}
	return b, nil
}

var now = time.Unix(1796330000, 0).UTC()

func newAdapter(t *testing.T, lines map[string]string) (*Adapter, *fake) {
	f := &fake{t: t, lines: lines}
	return &Adapter{R: f, Now: func() time.Time { return now }}, f
}

func kind(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || Kind(err) != want {
		t.Fatalf("got %v (%s), want a %s", err, Kind(err), want)
	}
}

const marker = "relikey-managed: do not edit, the edge agent owns this user"

func TestAccounts(t *testing.T) {
	a, _ := newAdapter(t, map[string]string{"accountInfo --all": "accountInfo-all"})
	got, err := a.Accounts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []Account{{"healthcheck", "healthcheck", ""}, {"rkadmin", "rkadmin", ""},
		{"rktest8", "rktest8", "relikey:managed probe"}, {"rktest9", "rktest9", ""}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestCreateAndDeleteAccount(t *testing.T) {
	a, f := newAdapter(t, map[string]string{
		`accountCreate --account rk-lease-1 --uid-auto --comment "` + marker + `" --no-key`: "accountCreate-ok",
		`accountCreate --account taken --uid-auto --comment "` + marker + `" --no-key`:      "accountCreate-exists",
		"accountDelete --account rk-lease-1 --no-confirm":                                   "accountDelete-ok",
		"accountDelete --account gone --no-confirm":                                         "accountDelete-missing",
	})
	ctx := context.Background()
	acc, err := a.CreateAccount(ctx, "rk-lease-1", marker)
	if err != nil || acc != (Account{"rk-lease-1", "rk-lease-1", marker}) {
		t.Fatalf("got %+v %v", acc, err)
	}
	_, err = a.CreateAccount(ctx, "taken", marker)
	kind(t, err, "refused")
	if err := a.DeleteAccount(ctx, "rk-lease-1"); err != nil {
		t.Fatal(err)
	}
	kind(t, a.DeleteAccount(ctx, "gone"), "not_found")
	// refused before anything is sent
	n := len(f.calls)
	_, err = a.CreateAccount(ctx, "Bob Smith", marker)
	kind(t, err, "refused")
	_, err = a.CreateAccount(ctx, "bob", marker+" | person: mail:o'brien@x")
	kind(t, err, "refused")
	kind(t, a.DeleteAccount(ctx, "a;b"), "refused")
	if len(f.calls) != n {
		t.Fatalf("a refused value reached the bastion: %v", f.calls[n:])
	}
}

func TestRolesAndTargets(t *testing.T) {
	a, _ := newAdapter(t, map[string]string{
		"groupList --all":                 "groupList-all",
		"groupListServers --group rkgrp":  "groupListServers",
		"groupListServers --group nosuch": "groupListServers-missing",
	})
	ctx := context.Background()
	roles, err := a.Roles(ctx)
	if err != nil || !slices.Equal(roles, []Named{{"rkgrp", "rkgrp"}}) {
		t.Fatalf("got %+v %v", roles, err)
	}
	ts, err := a.RoleTargets(ctx, "rkgrp")
	if err != nil || !slices.Equal(ts, []Named{{"10.9.8.8:22", "10.9.8.8:22"}, {"10.9.8.9:*", "10.9.8.9:*"}}) {
		t.Fatalf("got %+v %v", ts, err)
	}
	_, err = a.RoleTargets(ctx, "nosuch")
	kind(t, err, "not_found")
	rs, err := a.TargetRoles(ctx, "10.9.8.9:*")
	if err != nil || !slices.Equal(rs, []Named{{"rkgrp", "rkgrp"}}) {
		t.Fatalf("got %+v %v", rs, err)
	}
	rs, err = a.TargetRoles(ctx, "10.0.0.1:22")
	if err != nil || len(rs) != 0 || rs == nil {
		t.Fatalf("got %#v %v", rs, err)
	}
}

func TestGrants(t *testing.T) {
	a, _ := newAdapter(t, map[string]string{
		"accountListAccesses --account guest":    "accountListAccesses-guest",
		"accountListAccesses --account member":   "accountListAccesses-member",
		"accountListAccesses --account personal": "accountListAccesses-personal",
		"accountListAccesses --account empty":    "accountListAccesses-empty",
	})
	ctx := context.Background()
	g, err := a.Grants(ctx, "guest")
	end := time.Unix(1796333010, 0).UTC() // the earlier of the two guest accesses' ends
	if err != nil || len(g) != 1 || g[0].RoleID != "rkgrp2" || g[0].Expires == nil || !g[0].Expires.Equal(end) || !g[0].Active {
		t.Fatalf("guest: got %+v %v", g, err)
	}
	g, err = a.Grants(ctx, "member")
	if err != nil || len(g) != 1 || g[0].RoleID != "rkgrp" || g[0].Expires != nil {
		t.Fatalf("member: got %+v %v", g, err)
	}
	g, err = a.Grants(ctx, "personal")
	if err != nil || len(g) != 2 || g[0].RoleID != "personal:root@10.9.9.10:22" || g[1].RoleID != "personal:root@10.9.9.9:22" ||
		g[0].Expires != nil || g[1].Expires != nil {
		t.Fatalf("personal: got %+v %v", g, err)
	}
	g, err = a.Grants(ctx, "empty")
	if err != nil || g == nil || len(g) != 0 {
		t.Fatalf("empty: got %#v %v", g, err)
	}
}

func TestGrantAndRevoke(t *testing.T) {
	a, f := newAdapter(t, map[string]string{
		"groupListServers --group rkgrp": "groupListServers",
		"groupAddGuestAccess --group rkgrp --account bob --host 10.9.8.8 --user root --port 22 --ttl 3600": "groupAddGuestAccess-ok",
		"groupAddGuestAccess --group rkgrp --account bob --host 10.9.8.9 --user * --port * --ttl 3600":     "groupAddGuestAccess-nochange",
		"groupAddGuestAccess --group rkgrp --account eve --host 10.9.8.8 --user root --port 22 --ttl 3600": "groupAddGuestAccess-nogroupaccess",
		"accountListAccesses --account bob": "accountListAccesses-guest",
		"groupDelGuestAccess --group rkgrp2 --account bob --host 10.9.7.7 --user root --port 22": "groupDelGuestAccess-ok",
		"groupDelGuestAccess --group rkgrp2 --account bob --host 10.9.7.8 --user * --port *":     "groupDelGuestAccess-ok",
		"accountListAccesses --account mem":                                                      "accountListAccesses-member",
		"groupDelMember --group rkgrp --account mem":                                             "groupDelMember-ok",
		"accountListAccesses --account pa":                                                       "accountListAccesses-personal",
		"accountDelPersonalAccess --account pa --host 10.9.9.9 --user root --port 22":            "accountDelPersonalAccess-ok",
		"accountListAccesses --account none":                                                     "accountListAccesses-empty",
	})
	ctx := context.Background()
	if err := a.Grant(ctx, "bob", "rkgrp", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	kind(t, a.Grant(ctx, "eve", "rkgrp", now.Add(time.Hour)), "refused")
	n := len(f.calls)
	kind(t, a.Grant(ctx, "bob", "rkgrp", now.Add(-time.Second)), "refused")
	kind(t, a.Grant(ctx, "bob", "personal:root@10.9.9.9:22", now.Add(time.Hour)), "unsupported")
	if len(f.calls) != n {
		t.Fatalf("a refused grant reached the bastion: %v", f.calls[n:])
	}
	if err := a.Revoke(ctx, "bob", "rkgrp2"); err != nil {
		t.Fatal(err)
	}
	if err := a.Revoke(ctx, "mem", "rkgrp"); err != nil {
		t.Fatal(err)
	}
	if err := a.Revoke(ctx, "pa", "personal:root@10.9.9.9:22"); err != nil {
		t.Fatal(err)
	}
	kind(t, a.Revoke(ctx, "none", "rkgrp"), "not_found")
	kind(t, a.Revoke(ctx, "bob", "rkgrp"), "not_found")
}

func TestSetGrantExpiry(t *testing.T) {
	a, f := newAdapter(t, map[string]string{
		"accountListAccesses --account bob": "accountListAccesses-guest",
		"groupDelGuestAccess --group rkgrp2 --account bob --host 10.9.7.7 --user root --port 22": "groupDelGuestAccess-ok",
		"groupDelGuestAccess --group rkgrp2 --account bob --host 10.9.7.8 --user * --port *":     "groupDelGuestAccess-ok",
		"groupListServers --group rkgrp2": "groupListServers",
		"groupAddGuestAccess --group rkgrp2 --account bob --host 10.9.8.8 --user root --port 22 --ttl 90": "groupAddGuestAccess-ok",
		"groupAddGuestAccess --group rkgrp2 --account bob --host 10.9.8.9 --user * --port * --ttl 90":     "groupAddGuestAccess-ok",
	})
	if err := a.SetGrantExpiry(context.Background(), "bob", "rkgrp2", now.Add(89500*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 6 || !strings.HasPrefix(f.calls[1], "groupDelGuestAccess") || !strings.HasPrefix(f.calls[5], "groupAddGuestAccess") {
		t.Fatalf("calls %v", f.calls)
	}
}

const key4 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILK2gsWj5C7u7U3nwSKbYgVoY/P2sE/LLeSTncwiA0Ws"
const keyNew = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOo1mrpUaTRi1arOYGYAA8rW0pUDniQ/p0JRfIZHHPmU"

func TestKeys(t *testing.T) {
	a, f := newAdapter(t, map[string]string{
		"accountListIngressKeys --account one":       "accountListIngressKeys-one",
		"accountListIngressKeys --account empty":     "accountListIngressKeys-empty",
		"accountInfo --account empty":                "accountInfo-one",
		"accountDelete --account empty --no-confirm": "accountDelete-ok",
		`accountCreate --account empty --uid-auto --comment "relikey adapter probe" --public-key "` + keyNew + ` visit"`: "accountCreate-withkey",
		"accountInfo --account one":                "accountInfo-one",
		"accountDelete --account one --no-confirm": "accountDelete-ok",
		`accountCreate --account one --uid-auto --comment "relikey adapter probe" --no-key`: "accountCreate-ok",
	})
	ctx := context.Background()
	ks, err := a.Keys(ctx, "one")
	if err != nil || len(ks) != 1 || ks[0].ID != "SHA256:ksyUQ2dsRRltWoKgjGDnXmmLqyaxCDowl0Y8kkes77Q" || ks[0].Label != "rktest1" ||
		ks[0].OpenSSH != key4+" rktest1" {
		t.Fatalf("got %+v %v", ks, err)
	}
	ks, err = a.Keys(ctx, "empty")
	if err != nil || ks == nil || len(ks) != 0 {
		t.Fatalf("got %#v %v", ks, err)
	}
	// a key on an account without one: the account is made again with it, same name and comment
	if err := a.AddKey(ctx, "empty", "visit", keyNew+" ignored-comment"); err != nil {
		t.Fatal(err)
	}
	// the same key again (another comment): nothing to do
	n := len(f.calls)
	if err := a.AddKey(ctx, "one", "other", key4); err != nil || len(f.calls) != n+1 {
		t.Fatalf("got %v, calls %v", err, f.calls[n:])
	}
	// a second key: refused, one key per account
	kind(t, a.AddKey(ctx, "one", "x", keyNew), "refused")
	kind(t, a.AddKey(ctx, "one", "x", "not-a-key"), "refused")
	kind(t, a.RemoveKey(ctx, "one", "SHA256:nope"), "not_found")
	if err := a.RemoveKey(ctx, "one", "SHA256:ksyUQ2dsRRltWoKgjGDnXmmLqyaxCDowl0Y8kkes77Q"); err != nil {
		t.Fatal(err)
	}
}

func TestIdentitiesAndCredentials(t *testing.T) {
	a, _ := newAdapter(t, map[string]string{
		"accountInfo --account one":         "accountInfo-one",
		"accountInfo --account req":         "accountInfo-totp-required",
		"accountInfo --account gone":        "accountInfo-missing",
		"accountMFAResetTOTP --account one": "accountMFAResetTOTP-ok",
	})
	ctx := context.Background()
	ids, err := a.Identities(ctx, "one")
	if err != nil || ids == nil || len(ids) != 0 {
		t.Fatalf("got %#v %v", ids, err)
	}
	for _, acc := range []string{"one", "req"} { // TOTP required but not configured: no credential yet
		cs, err := a.Credentials(ctx, acc)
		if err != nil || cs == nil || len(cs) != 0 {
			t.Fatalf("%s: got %#v %v", acc, cs, err)
		}
	}
	_, err = a.Credentials(ctx, "gone")
	kind(t, err, "not_found")
	if err := a.RemoveCredential(ctx, "one", Credential{ID: "totp", Kind: "totp"}); err != nil {
		t.Fatal(err)
	}
	kind(t, a.RemoveCredential(ctx, "one", Credential{ID: "x509", Kind: "certificate"}), "not_found")
}

func TestSessions(t *testing.T) {
	lines := map[string]string{"accountInfo --all": "accountInfo-all"}
	for _, acc := range []string{"healthcheck", "rkadmin", "rktest8", "rktest9"} {
		lines["adminSudo -- --sudo-as "+acc+" --sudo-cmd selfListSessions -- --json-greppable --type ssh"] = "adminSudo-selfListSessions-open"
	}
	lines[`accountFreeze --account rktest9 --reason "session fb06521b703d closed by the edge agent"`] = "accountFreeze-ok"
	lines["accountUnfreeze --account rktest9"] = "accountUnfreeze-ok"
	a, _ := newAdapter(t, lines)
	ctx := context.Background()
	ss, err := a.ActiveSessions(ctx)
	if err != nil || len(ss) != 4 {
		t.Fatalf("got %+v %v", ss, err)
	}
	s := ss[3]
	started := time.Unix(1796328922, 55880000).UTC()
	if s.ID != "fb06521b703d" || s.AccountID != "rktest9" || s.Account != "rktest9" || len(s.Targets) != 1 ||
		s.Targets[0].TargetID != "172.17.0.3:22" || s.Targets[0].Ended != nil ||
		s.Targets[0].Started.Sub(started).Abs() > time.Millisecond {
		t.Fatalf("got %+v", s)
	}
	// the index keeps the last account listed for an id; closing freezes and unfreezes it
	if err := a.CloseSession(ctx, "fb06521b703d"); err != nil {
		t.Fatal(err)
	}
	kind(t, a.CloseSession(ctx, "nosuchsession"), "not_found")
}

func TestDeclare(t *testing.T) {
	a, _ := newAdapter(t, map[string]string{"info": "info"})
	d, err := a.Declare(context.Background())
	if err != nil || d.Product != "the-bastion" || d.Version != "3.24.01" ||
		!slices.Equal(d.Capabilities, []string{"expires_grants", "injects_credentials"}) || d.Adapter == nil {
		t.Fatalf("got %+v %v", d, err)
	}
}
