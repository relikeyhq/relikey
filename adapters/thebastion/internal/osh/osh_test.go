// SPDX-License-Identifier: EUPL-1.2

package osh

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixtures = "../../testdata/3.24.01"

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixtures, name+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Every recorded answer parses for the command it answers (adminSudo files: the inner command).
func TestParseEveryFixture(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(fixtures, "*.txt"))
	if len(files) < 30 {
		t.Fatalf("only %d fixtures", len(files))
	}
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".txt")
		parts := strings.Split(name, "-")
		want := parts[0]
		if want == "adminSudo" {
			want = parts[1]
		}
		if name == "adminSudo-badoptions" {
			continue
		}
		a, err := Parse(fixture(t, name), want)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if a.Code == "" || len(a.Value) == 0 {
			t.Errorf("%s: code %q value %q", name, a.Code, a.Value)
		}
	}
}

func TestParseCodes(t *testing.T) {
	for name, code := range map[string]string{
		"accountCreate-exists":                 "KO_ALREADY_EXISTING",
		"accountDelete-missing":                "KO_NOT_FOUND",
		"groupListServers-missing":             "KO_GROUP_NOT_FOUND",
		"groupAddGuestAccess-nochange":         "OK_NO_CHANGE",
		"accountListAccesses-empty":            "OK_EMPTY",
		"adminSudo-selfAddIngressKey-disabled": "KO_PLUGIN_DISABLED",
	} {
		want := strings.Split(name, "-")[0]
		if want == "adminSudo" {
			want = "selfAddIngressKey"
		}
		a, err := Parse(fixture(t, name), want)
		if err != nil || a.Code != code {
			t.Errorf("%s: %q %v, want %s", name, a.Code, err, code)
		}
		if a.OK() != strings.HasPrefix(code, "OK") {
			t.Errorf("%s: OK() %v", name, a.OK())
		}
	}
	if a, _ := Parse(fixture(t, "accountListAccesses-empty"), "accountListAccesses"); string(a.Value) != "null" {
		t.Errorf("OK_EMPTY value %q, want null", a.Value)
	}
}

// Another command's line is skipped; no answer at all is ErrNoAnswer.
func TestParseWrongCommand(t *testing.T) {
	if _, err := Parse(fixture(t, "groupList-all"), "accountList"); !errors.Is(err, ErrNoAnswer) {
		t.Fatalf("got %v, want ErrNoAnswer", err)
	}
	if _, err := Parse([]byte("JSON_OUTPUT={not json\n"), "x"); err == nil || errors.Is(err, ErrNoAnswer) {
		t.Fatalf("got %v, want a parse error", err)
	}
	if _, err := Parse([]byte(`JSON_OUTPUT={"command":"x","value":1}`+"\n"), "x"); err == nil {
		t.Fatal("an answer without error_code was accepted")
	}
}

func TestCommandQuoting(t *testing.T) {
	got, err := Command("accountCreate", "--account", "bob", "--uid-auto", "--comment", Text("relikey-managed: do not edit, the edge agent owns this user"))
	want := `--json-greppable --osh accountCreate --account bob --uid-auto --comment "relikey-managed: do not edit, the edge agent owns this user"`
	if err != nil || got != want {
		t.Fatalf("got %q %v\nwant %q", got, err, want)
	}
	for _, bad := range []string{"a b", `a"b`, "a;b", "$(x)", "a`b", "a\nb", "a'b", `a\b`, ""} {
		if _, err := Command("accountList", "--account", bad); err == nil {
			t.Errorf("bare value %q accepted", bad)
		}
	}
	for _, bad := range []string{`a"b`, "$x", "a`b", "a\nb", `a\b`, "a'b", "", "a | person: x", "a*"} {
		if _, err := Command("accountList", "--comment", Text(bad)); err == nil {
			t.Errorf("text %q accepted", bad)
		}
	}
	for _, bad := range []string{"--osh", "a b", ""} {
		if _, err := Command(bad); err == nil {
			t.Errorf("command %q accepted", bad)
		}
	}
	if _, err := Command("x", 3); err == nil {
		t.Error("a non-string argument was accepted")
	}
}

type replay struct {
	out  []byte
	err  error
	line string
}

func (r *replay) Run(_ context.Context, line string) ([]byte, error) {
	r.line = line
	return r.out, r.err
}

func TestSudo(t *testing.T) {
	r := &replay{out: fixture(t, "adminSudo-selfListSessions-open")}
	a, err := Sudo(context.Background(), r, "rktest7", "selfListSessions", "--type", "ssh")
	if err != nil || a.Code != "OK" || a.Command != "selfListSessions" {
		t.Fatalf("got %+v %v", a, err)
	}
	if want := "--json-greppable --osh adminSudo -- --sudo-as rktest7 --sudo-cmd selfListSessions -- --json-greppable --type ssh"; r.line != want {
		t.Fatalf("line %q", r.line)
	}
	// adminSudo refused before the inner command ran: its own answer says why
	r.out = fixture(t, "adminSudo-badoptions")
	if a, err := Sudo(context.Background(), r, "rktest4", "selfListSessions"); err != nil || a.Code != "ERR_BAD_OPTIONS" {
		t.Fatalf("got %+v %v", a, err)
	}
	// a disabled plugin answers with a null command, which is the inner answer
	r.out = fixture(t, "adminSudo-selfAddIngressKey-disabled")
	if a, err := Sudo(context.Background(), r, "rktest10", "selfAddIngressKey"); err != nil || a.Code != "KO_PLUGIN_DISABLED" {
		t.Fatalf("got %+v %v", a, err)
	}
	r.out, r.err = nil, errors.New("connection reset")
	var te TransportError
	if _, err := Sudo(context.Background(), r, "rktest10", "selfAddIngressKey"); !errors.As(err, &te) {
		t.Fatalf("got %v, want a TransportError", err)
	}
}

// The live run of 2026-12-03 met it: known_hosts held the bastion's ed25519 key only, the bastion showed another type,
// and every call failed as a changed key. The adapter asks for the types known_hosts holds.
func TestHostKeyAlgorithmsFollowKnownHosts(t *testing.T) {
	kh := []byte("[10.0.0.5]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n" +
		"10.0.0.9 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n" +
		"10.0.0.5 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=\n")
	if got := HostKeyAlgorithms(kh, "10.0.0.5:2222"); len(got) != 1 || got[0] != "ssh-ed25519" {
		t.Fatalf("port 2222: %v", got)
	}
	if got := HostKeyAlgorithms(kh, "10.0.0.5:22"); len(got) != 1 || got[0] != "ecdsa-sha2-nistp256" {
		t.Fatalf("port 22: %v", got)
	}
	if got := HostKeyAlgorithms(kh, "10.0.0.7:22"); len(got) != 0 {
		t.Fatalf("unknown host: %v", got)
	}
}
