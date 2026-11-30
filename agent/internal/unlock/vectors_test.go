// SPDX-License-Identifier: EUPL-1.2

package unlock

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"relikey/agent/internal/kcedge"
)

// KeyClerk's ssh_fingerprint family (KeyClerk 0.29.1, tests/conformance/edge.json): the fingerprint the desk checks
// a phoned unlock's key against (decision 0030 point 2) is the one the edge computes, for both security-key types
// and a plain key; a broken line has none. The agent takes only security keys, so a plain key is refused at parse
// although its fingerprint agrees. Skipped until the vectors come from a KeyClerk tag that has the family.
func TestTheFingerprintIsKeyClerks(t *testing.T) {
	raw, err := os.ReadFile("../kcedge/testdata/edge.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Family *struct {
			Cases []struct {
				Name     string `json:"name"`
				SSHKey   string `json:"ssh_key"`
				Expected struct {
					Fingerprint *string `json:"fingerprint"`
				} `json:"expected"`
			} `json:"cases"`
		} `json:"ssh_fingerprint"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Family == nil {
		t.Skip("the vendored vectors predate KeyClerk 0.29.1's ssh_fingerprint family")
	}
	if len(doc.Family.Cases) < 4 {
		t.Fatalf("only %d ssh_fingerprint cases", len(doc.Family.Cases))
	}
	for _, c := range doc.Family.Cases {
		f := strings.Fields(c.SSHKey)
		var blob []byte
		if len(f) >= 2 {
			blob, _ = base64.StdEncoding.DecodeString(f[1])
		}
		k, perr := ParseKey(c.SSHKey)
		switch want := c.Expected.Fingerprint; {
		case want == nil:
			if perr == nil {
				t.Errorf("%s: a line KeyClerk finds no key in was taken", c.Name)
			}
		case len(f) > 0 && f[0] == TypeSKEd25519, len(f) > 0 && f[0] == TypeSKECDSA:
			if perr != nil || k.Fingerprint() != *want {
				t.Errorf("%s: %v, fingerprint %v, KeyClerk's %s", c.Name, perr, k, *want)
			}
		default: // a plain key: refused by the agent, its fingerprint still agrees
			if perr == nil || fingerprint(blob) != *want {
				t.Errorf("%s: parse error %v, fingerprint %s, KeyClerk's %s", c.Name, perr, fingerprint(blob), *want)
			}
		}
	}
}

// KeyClerk's unlock_receipt family (edge protocol 1.7): the receipt the person reads back, computed from both the
// edge's and the desk's key, and refused for a field with a separator.
func TestTheReceiptIsKeyClerks(t *testing.T) {
	raw, err := os.ReadFile("../kcedge/testdata/edge.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Family struct {
			Cases []struct {
				Name        string `json:"name"`
				Code        string `json:"code"`
				DeskPrivate string `json:"desk_private"`
				DeskPublic  string `json:"desk_public"`
				Edge        string `json:"edge"`
				EdgePrivate string `json:"edge_private"`
				EdgePublic  string `json:"edge_public"`
				Fingerprint string `json:"fingerprint"`
				Node        string `json:"node"`
				Nonce       string `json:"nonce"`
				Person      string `json:"person"`
				Target      string `json:"target"`
				Minutes     int    `json:"minutes"`
				Expected    struct {
					Receipt *string `json:"receipt"`
				} `json:"expected"`
			} `json:"cases"`
		} `json:"unlock_receipt"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Family.Cases) < 4 {
		t.Fatalf("only %d unlock_receipt cases", len(doc.Family.Cases))
	}
	for _, c := range doc.Family.Cases {
		for _, own := range []string{c.EdgePrivate, c.DeskPrivate} {
			k, err := kcedge.UnlockPrivate(own)
			if err != nil {
				t.Fatal(err)
			}
			secret, err := kcedge.UnlockSecret(k, c.DeskPublic, c.EdgePublic, c.Edge, c.Node)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Receipt(secret, c.Edge, c.Node, c.Person, c.Fingerprint, c.Target, c.Nonce, c.Minutes, c.Code)
			switch {
			case c.Expected.Receipt == nil && err == nil:
				t.Errorf("%s: receipt %s, want a refusal", c.Name, got)
			case c.Expected.Receipt != nil && (err != nil || got != *c.Expected.Receipt):
				t.Errorf("%s: receipt %q (%v), want %s", c.Name, got, err, *c.Expected.Receipt)
			}
		}
	}
}
