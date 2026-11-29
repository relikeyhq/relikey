// SPDX-License-Identifier: EUPL-1.2

package unlock

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// TargetsName is the snapshot of the edge's targets and their roles that `relikey-agent targets` writes beside the
// unlock state: a challenge names a target, the grant carries its role.
const TargetsName = "unlock-targets.json"

// SaveTargets writes the target -> role snapshot atomically.
func SaveTargets(dir string, roles map[string]string) error {
	b, err := json.Marshal(roles)
	if err != nil {
		return err
	}
	return atomicWrite(dir, TargetsName, b)
}

// LoadTargets reads the snapshot; without one no target can be unlocked, and the message says how to make it.
func LoadTargets(dir string) (map[string]string, error) {
	b, err := os.ReadFile(filepath.Join(dir, TargetsName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("no targets known to unlock: run deploy/edge/targets.py once (it records the targets and their roles)")
	}
	if err != nil {
		return nil, err
	}
	var roles map[string]string
	if err := json.Unmarshal(b, &roles); err != nil {
		return nil, fmt.Errorf("%s is not a target -> role map: run deploy/edge/targets.py again", TargetsName)
	}
	return roles, nil
}
