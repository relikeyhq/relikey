// SPDX-License-Identifier: EUPL-1.2

package unlock

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
)

// FileName is the unlock state in the agent's state directory; LockName serialises the commands with the tick.
const (
	FileName = "unlock.json"
	LockName = "unlock.lock"
	maxState = 1 << 20
)

// Update loads the unlock state under the lock, lets fn change it, and writes it back atomically (temp file, fsync,
// rename, fsync of the directory) only when fn succeeds. A missing file is an empty state.
func Update(dir string, fn func(*State) error) error {
	unlockFn, err := lockDir(filepath.Join(dir, LockName))
	if err != nil {
		return fmt.Errorf("the unlock lock in %s: %w", dir, err)
	}
	defer unlockFn()
	st, err := load(dir)
	if err != nil {
		return err
	}
	if err := fn(st); err != nil {
		return err
	}
	return save(dir, st)
}

// Read loads the state under the lock without changing it.
func Read(dir string) (*State, error) {
	var out *State
	err := Update(dir, func(st *State) error { out = st; return errNoWrite })
	if errors.Is(err, errNoWrite) {
		return out, nil
	}
	return nil, err
}

var errNoWrite = errors.New("read only")

func load(dir string) (*State, error) {
	f, err := os.Open(filepath.Join(dir, FileName))
	if errors.Is(err, fs.ErrNotExist) {
		return &State{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxState+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxState {
		return nil, fmt.Errorf("%s is larger than %d bytes: not an unlock state", FileName, maxState)
	}
	var st State
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return nil, fmt.Errorf("%s is not a valid unlock state (%v): move it aside to start empty; pending unlocks are lost", FileName, err)
	}
	return &st, nil
}

func save(dir string, st *State) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return atomicWrite(dir, FileName, b)
}

// atomicWrite writes name in dir: a temp file, fsync, rename, fsync of the directory.
func atomicWrite(dir, name string, b []byte) error {
	tmp := filepath.Join(dir, name+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	if runtime.GOOS == "windows" { // directories cannot be fsynced there (development only)
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
