// SPDX-License-Identifier: EUPL-1.2

package adapter

import (
	"bufio"
	"context"
	"encoding/json/v2"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func ask(t *testing.T, sock, line string) answer {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte(line + "\n")); err != nil {
		t.Fatal(err)
	}
	out, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var a answer
	if err := json.Unmarshal(out, &a); err != nil {
		t.Fatalf("%s: %v", out, err)
	}
	return a
}

// One request line, one answer line, over a real Unix socket.
func TestServe(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "a.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("no Unix sockets here: ", err)
	}
	a, _ := newAdapter(t, map[string]string{
		"groupList --all": "groupList-all",
		"accountDelete --account gone --no-confirm": "accountDelete-missing",
	})
	go Serve(l, a, 5*time.Second)
	defer l.Close()

	h := ask(t, sock, `{"protocol":"relikey-bastion-v1","op":"hello"}`)
	if !h.OK || string(h.Result) != `{"protocol":"relikey-bastion-v1","product":"the-bastion","describes_accounts":false}` {
		t.Fatalf("hello: %+v %s", h, h.Result)
	}
	r := ask(t, sock, `{"protocol":"relikey-bastion-v1","op":"roles","args":{}}`)
	if !r.OK || string(r.Result) != `[{"id":"rkgrp","name":"rkgrp"}]` {
		t.Fatalf("roles: %+v %s", r, r.Result)
	}
	d := ask(t, sock, `{"protocol":"relikey-bastion-v1","op":"delete_account","args":{"id":"gone"}}`)
	if d.OK || d.Error == nil || d.Error.Kind != "not_found" {
		t.Fatalf("delete: %+v", d)
	}
	for line, want := range map[string]string{
		`{"protocol":"relikey-bastion-v2","op":"hello"}`: "refused",
		`not json`: "refused",
		`{"protocol":"relikey-bastion-v1","op":"hardening"}`:                                          "unsupported",
		`{"protocol":"relikey-bastion-v1","op":"harden"}`:                                             "unsupported",
		`{"protocol":"relikey-bastion-v1","op":"add_identity"}`:                                       "unsupported",
		`{"protocol":"relikey-bastion-v1","op":"remove_identity","args":{"account_id":"a","id":"x"}}`: "not_found",
		`{"protocol":"relikey-bastion-v1","op":"nope"}`:                                               "unsupported",
	} {
		if got := ask(t, sock, line); got.OK || got.Error == nil || got.Error.Kind != want {
			t.Errorf("%s: %+v, want %s", line, got, want)
		}
	}
}

func TestHandleIdentitiesEmptyList(t *testing.T) {
	a, _ := newAdapter(t, nil)
	got := Handle(context.Background(), a, []byte(`{"protocol":"relikey-bastion-v1","op":"identities","args":{"account_id":"bob"}}`))
	if !got.OK || string(got.Result) != "[]" {
		t.Fatalf("got %+v %s", got, got.Result)
	}
}
