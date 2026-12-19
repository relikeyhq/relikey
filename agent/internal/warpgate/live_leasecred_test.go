// SPDX-License-Identifier: EUPL-1.2

package warpgate

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"relikey/agent/internal/bastion"
)

// TestLiveWarpgateLeaseCredential checks decision 0037 against a real Warpgate: a minted lease password signs in to
// the web with a password-only HTTP policy, a wrong one is refused, and once the agent removes the credential the
// password no longer signs in. On Warpgate 0.31.1 or later it also checks that an SSO credential keeps the subject it
// was given (#2814, decision 0036). Skipped unless TestLiveWarpgate's settings are set (tools/warpgate_live.py).
func TestLiveWarpgateLeaseCredential(t *testing.T) {
	url, token := os.Getenv("RELIKEY_LIVE_WARPGATE_URL"), os.Getenv("RELIKEY_LIVE_WARPGATE_TOKEN")
	if url == "" || token == "" {
		t.Skip("RELIKEY_LIVE_WARPGATE_URL and RELIKEY_LIVE_WARPGATE_TOKEN not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // local throwaway
	c := &Client{Base: url, Token: token, HTTP: hc}
	b := Bastion{C: c}

	u, err := c.CreateUser(ctx, "relikey-live-lease-cred", "relikey-managed: live test")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	t.Cleanup(func() { _ = c.DeleteUser(context.Background(), u.ID) })
	cred, pw, err := b.MintLeasePassword(ctx, u.ID, []string{"http", "rdp"})
	if err != nil || cred.ID == "" || len(pw) < 32 {
		t.Fatalf("mint: %+v, %d chars, %v", cred, len(pw), err)
	}
	login := func(password string) int {
		body, _ := json.Marshal(map[string]string{"username": "relikey-live-lease-cred", "password": password})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(url, "/admin/api")+"/api/auth/login",
			bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("login: %v", err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := login(pw); got != http.StatusCreated {
		t.Fatalf("the minted password: %d, want 201", got)
	}
	if got := login("wrong-" + pw); got != http.StatusUnauthorized {
		t.Fatalf("a wrong password: %d, want 401", got)
	}
	creds, err := b.Credentials(ctx, u.ID)
	if err != nil || len(creds) != 1 || creds[0].ID != cred.ID {
		t.Fatalf("the account's credentials %+v (%v): the minted one only", creds, err)
	}
	if err := b.RemoveCredential(ctx, u.ID, bastion.Credential{ID: cred.ID, Kind: cred.Kind}); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if got := login(pw); got != http.StatusUnauthorized {
		t.Fatalf("the removed password: %d, want 401", got)
	}

	v, err := c.Version(ctx)
	if err != nil || !atLeast(v, 0, 31, 1) {
		t.Logf("Warpgate %q: SSO subject binding needs 0.31.1, not checked", v)
		return
	}
	if err := c.AddSSOCredentialSubject(ctx, u.ID, "relikey", "ann@example.org", "kc-user-1234"); err != nil {
		t.Fatalf("SSO credential with a subject: %v", err)
	}
	sso, err := c.SSOCredentials(ctx, u.ID)
	if err != nil || len(sso) != 1 || sso[0].Subject != "kc-user-1234" {
		t.Fatalf("SSO credentials %+v (%v): the subject is not kept", sso, err)
	}
}
