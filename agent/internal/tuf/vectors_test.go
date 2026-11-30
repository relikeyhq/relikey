// SPDX-License-Identifier: EUPL-1.2

package tuf

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// testdata/vectors.json: repositories made with python-tuf's metadata API, each with the verdict python-tuf's own
// client gives (testdata/gen_vectors.py). The stdlib verifier must agree on every one: an independent implementation
// that can falsify this one.
func TestTheVerdictsArePythonTUFs(t *testing.T) {
	var set struct {
		Generator string `json:"generator"`
		Now       string `json:"now"`
		Cases     []struct {
			Name        string   `json:"name"`
			TrustedRoot string   `json:"trusted_root"`
			Roots       []string `json:"roots"`
			Timestamp   string   `json:"timestamp"`
			Snapshot    string   `json:"snapshot"`
			Targets     string   `json:"targets"`
			Prior       State    `json:"prior_state"`
			Accepts     bool     `json:"python_tuf_accepts"`
			Error       *string  `json:"python_tuf_error"`
		} `json:"cases"`
	}
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &set); err != nil {
		t.Fatal(err)
	}
	now, err := time.Parse(time.RFC3339, set.Now)
	if err != nil || len(set.Cases) < 13 {
		t.Fatalf("vectors: now %q, %d cases (%v)", set.Now, len(set.Cases), err)
	}
	for _, c := range set.Cases {
		t.Run(c.Name, func(t *testing.T) {
			s := Set{Timestamp: []byte(c.Timestamp), Snapshot: []byte(c.Snapshot), Targets: []byte(c.Targets)}
			for _, r := range c.Roots {
				s.Roots = append(s.Roots, []byte(r))
			}
			v, err := Verify([]byte(c.TrustedRoot), c.Prior, s, now)
			if (err == nil) != c.Accepts {
				why := ""
				if c.Error != nil {
					why = *c.Error
				}
				t.Fatalf("this verifier: %v; python-tuf accepts %v (%s)", err, c.Accepts, why)
			}
			if err == nil {
				tg, ok := v.Targets["relikey-0.5.0-compose.json"]
				if !ok || tg.Check([]byte("relikey 0.5.0 compose manifest")) != nil || tg.Custom["profile"] != "compose" {
					t.Fatalf("the target as python-tuf wrote it: %+v", v.Targets)
				}
			}
		})
	}
}
