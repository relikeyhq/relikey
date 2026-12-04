// SPDX-License-Identifier: EUPL-1.2

package state

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// bumpSchema rewrites one slot as a newer agent would: the same body with a field this agent does not know, under a
// newer schema and a higher generation.
func bumpSchema(t *testing.T, dir, name string, gen int64) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	var sl slot
	if err := json.Unmarshal(b, &sl); err != nil {
		t.Fatal(err)
	}
	body := jsontext.Value(strings.Replace(string(sl.Body), "{", `{"a_field_from_later":true,`, 1))
	sum := sha256.Sum256(body)
	out, _ := json.Marshal(slot{Gen: gen, SHA256: hex.EncodeToString(sum[:]), Body: body, Schema: Schema + 1})
	if err := os.WriteFile(filepath.Join(dir, name), out, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSlotsCarryTheSchema(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, true)
	_ = s.Save(rec(1, 1, ""))
	s.Close()
	b, _ := os.ReadFile(filepath.Join(dir, "state-a.json"))
	var sl slot
	if err := json.Unmarshal(b, &sl); err != nil || sl.Schema != Schema {
		t.Fatalf("schema %d (%v), want %d", sl.Schema, err, Schema)
	}
}

// A rollback after a newer agent wrote the state must not read it without what it does not know and save it again
// without it (security review 2026-12, RT-6): the older agent refuses to start and says why.
func TestStateFromANewerAgentIsRefusedNotTruncated(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, true)
	_ = s.Save(rec(1, 1, "")) // slot A, gen 1
	_ = s.Save(rec(2, 1, "")) // slot B, gen 2
	s.Close()
	bumpSchema(t, dir, "state-b.json", 3)
	before, _ := os.ReadFile(filepath.Join(dir, "state-b.json"))
	_, err := Open(dir, true)
	if err == nil || !strings.Contains(err.Error(), "newer agent") || !strings.Contains(err.Error(), "relikey-update resume") {
		t.Fatalf("got %v, want a refusal naming the newer agent and what to do", err)
	}
	if _, err := Peek(dir); err == nil {
		t.Fatal("Peek read a newer agent's state")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "state-b.json"))
	if string(before) != string(after) {
		t.Fatal("the newer agent's slot was changed")
	}
}

func TestAChainHeadFromANewerAgentIsRefused(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, true)
	_ = s.Save(rec(1, 1, ""))
	if err := s.SaveChain(head(1, 1)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	bumpSchema(t, dir, "chain-a.json", 2)
	if _, err := Open(dir, true); err == nil || !strings.Contains(err.Error(), "newer agent") {
		t.Fatalf("got %v, want a refusal", err)
	}
}

// State written before the schema number (0.4.0 and earlier) reads as schema 1.
func TestStateWithoutASchemaReads(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, true)
	_ = s.Save(rec(4, 1, ""))
	s.Close()
	p := filepath.Join(dir, "state-a.json")
	b, _ := os.ReadFile(p)
	var m map[string]jsontext.Value
	_ = json.Unmarshal(b, &m)
	delete(m, "schema")
	out, _ := json.Marshal(m)
	_ = os.WriteFile(p, out, 0o600)
	s2, err := Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if got := s2.Get().Floors.Serial; got != 4 {
		t.Fatalf("serial %d, want 4", got)
	}
}
