// SPDX-License-Identifier: EUPL-1.2

package unlock

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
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
