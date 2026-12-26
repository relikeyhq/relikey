package agent

import (
	"context"
	"encoding/json/v2"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"relikey/agent/internal/bastion/remote"
	"relikey/agent/internal/bastion/remote/remotetest"
	"relikey/agent/internal/fakes"
	"relikey/agent/internal/keyclerk"
)

// The agent drives a bastion through an adapter process (relikey-bastion-v1 on a Unix socket, decision 0035): here the
// reference server in front of the Warpgate adapter and the fake Warpgate. A lease is applied and reported, with the
// bastion's declaration, an open session is closed when the lease is revoked, and the role goes.
func TestTheAgentDrivesABastionThroughTheAdapterSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "rb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Skipf("no Unix sockets here: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	r := newRigTuned(t, func(a *Agent) {
		go remotetest.Serve(l, a.Bastion, "warpgate")
		b, err := remote.Dial(context.Background(), path)
		if err != nil {
			t.Fatal(err)
		}
		a.Bastion = b
	})
	r.kc.SetLeases([]fakes.FakeLease{lease("L-1", time.Now().Add(time.Hour))}, nil)
	r.eventually("ann gets the role through the adapter", func() bool { _, ok := r.roles("ann")["plc-operator"]; return ok })
	r.eventually("the report carries the applied serial and the declaration", func() bool {
		var rep keyclerk.Report
		return json.Unmarshal(r.kc.LastReport(), &rep) == nil && rep.AppliedSerial == r.kc.Serial() &&
			rep.Bastion != nil && rep.Bastion.Product == "warpgate" && slices.Contains(rep.Bastion.Adapter, "extends_grants")
	})
	sid, err := r.wg.OpenSession("ann", "plc")
	if err != nil {
		t.Fatal(err)
	}
	r.kc.SetLeases(nil, []string{"L-1"})
	r.eventually("the revoke closes the session and removes the role through the adapter", func() bool {
		_, has := r.roles("ann")["plc-operator"]
		return !has && !r.wg.SessionOpen(sid)
	})
}

// On a bastion without single sign-on (sso_provider empty, decision 0035), a lease's SSH key is installed on its
// account and no address is bound; on one with single sign-on, the key is not installed.
func TestALeaseKeyIsInstalledOnlyWithoutSingleSignOn(t *testing.T) {
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGSwJyjm6RNZ3t3yPEhbXJYI5U1yo7f9RWD1D5dhtoQ3"
	for _, provider := range []string{"", "keycloak"} {
		r := newRigTuned(t, func(a *Agent) { a.Provider = provider })
		l := lease("L-1", time.Now().Add(time.Hour))
		l.SSHKey = key + " ann@laptop"
		r.kc.SetLeases([]fakes.FakeLease{l}, nil)
		r.eventually("ann gets the role", func() bool { _, ok := r.roles("ann")["plc-operator"]; return ok })
		r.eventually("the applied serial", func() bool { return r.status().AppliedSerial == r.kc.Serial() })
		keys := r.wg.Keys("ann")
		if installed := slices.Contains(keys, key); installed != (provider == "") {
			t.Errorf("provider %q: keys %v", provider, keys)
		}
	}
}
