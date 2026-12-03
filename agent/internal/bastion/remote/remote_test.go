package remote_test

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"relikey/agent/internal/bastion"
	"relikey/agent/internal/bastion/remote"
)

// socket listens on a short path (a Unix socket path is limited to about 100 bytes) and answers every line with reply.
func socket(t *testing.T, reply func(req string) string) string {
	t.Helper()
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
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('\n')
			_, _ = c.Write([]byte(reply(line) + "\n"))
			_ = c.Close()
		}
	}()
	return path
}

const hello = `{"ok":true,"result":{"protocol":"relikey-bastion-v1","product":"thebastion","describes_accounts":true}}`

func TestDialRefusesAnotherProtocol(t *testing.T) {
	path := socket(t, func(string) string {
		return `{"ok":true,"result":{"protocol":"relikey-bastion-v0","product":"x"}}`
	})
	if _, err := remote.Dial(context.Background(), path); err == nil || !strings.Contains(err.Error(), "relikey-bastion-v1") {
		t.Fatalf("got %v", err)
	}
}

// Each error kind reaches the agent as the error it acts on: a removal of what is gone is done, a transient error is
// asked again, an unsupported operation is neither.
func TestErrorKinds(t *testing.T) {
	kind := ""
	path := socket(t, func(req string) string {
		if strings.Contains(req, `"op":"hello"`) {
			return hello
		}
		return `{"ok":false,"error":{"kind":"` + kind + `","message":"m"}}`
	})
	b, err := remote.Dial(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if !b.DescribesAccounts() || b.Product() != "thebastion" {
		t.Fatalf("hello not kept: %v %q", b.DescribesAccounts(), b.Product())
	}
	for _, c := range []struct {
		kind                string
		notFound, transient bool
	}{{"not_found", true, false}, {"transient", false, true}, {"unsupported", false, false}, {"refused", false, false}} {
		kind = c.kind
		err := b.DeleteAccount(context.Background(), "u1")
		if err == nil || bastion.NotFound(err) != c.notFound || bastion.Transient(err) != c.transient {
			t.Errorf("%s: %v (not found %v, transient %v)", c.kind, err, bastion.NotFound(err), bastion.Transient(err))
		}
	}
}

func TestAnUnreachableAdapterIsTransient(t *testing.T) {
	b := &remote.Bastion{Socket: filepath.Join(t.TempDir(), "none")}
	if err := b.DeleteAccount(context.Background(), "u1"); err == nil || !bastion.Transient(err) {
		t.Fatalf("got %v", err)
	}
}

func TestAnAnswerTooLongIsRefused(t *testing.T) {
	path := socket(t, func(req string) string {
		if strings.Contains(req, `"op":"hello"`) {
			return hello
		}
		return `{"ok":true,"result":"` + strings.Repeat("a", remote.MaxAnswer) + `"}`
	})
	b, err := remote.Dial(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = b.Accounts(context.Background())
	if err == nil || bastion.Transient(err) || !strings.Contains(err.Error(), "longer than") {
		t.Fatalf("got %v", err)
	}
}

func TestADeclarationForAnotherProductIsRefused(t *testing.T) {
	path := socket(t, func(req string) string {
		if strings.Contains(req, `"op":"hello"`) {
			return hello
		}
		return `{"ok":true,"result":{"product":"warpgate","version":"1","capabilities":[],"adapter":[]}}`
	})
	b, err := remote.Dial(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Declare(context.Background()); err == nil || errors.Is(err, bastion.ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}
