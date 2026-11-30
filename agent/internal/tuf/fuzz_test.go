// SPDX-License-Identifier: EUPL-1.2

package tuf

import (
	"testing"
	"time"
)

// FuzzVerify: arbitrary bytes in any role never panic the verifier, and nothing unsigned verifies.
func FuzzVerify(f *testing.F) {
	f.Add([]byte(`{"signed":{"_type":"root","spec_version":"1.0","version":1,"expires":"2030-01-01T00:00:00Z","keys":{},"roles":{}},"signatures":[]}`),
		[]byte(`{"signed":{},"signatures":[]}`), []byte(`{"a":1}`))
	f.Fuzz(func(t *testing.T, root, ts, other []byte) {
		v, err := Verify(root, State{}, Set{Roots: [][]byte{other}, Timestamp: ts, Snapshot: other, Targets: other},
			time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC))
		if err == nil && v != nil && len(v.Targets) > 0 {
			t.Fatalf("fuzzed bytes verified with targets: %+v", v.Targets)
		}
	})
}
