// SPDX-License-Identifier: EUPL-1.2

// Package flock is an exclusive advisory lock on a file, shared by the updater's two halves (decision 0029 point 7):
// the fetcher holds the spool's lock while it swaps a refresh in, the privileged unit while it reads one, so the unit
// never finds the spool half swapped (between the two renames there is no spool at all). The fetcher also takes a
// run lock of its own, so a second fetcher started while one runs leaves at once.
package flock

import (
	"errors"
	"time"
)

// ErrHeld is TryLock's answer when another process holds the lock.
var ErrHeld = errors.New("held by another process")

// Lock takes an exclusive lock on path, creating the file, and waits for another holder; the returned function
// releases it.
func Lock(path string) (func(), error) { return lock(path, true) }

// TryLock takes the lock only when nobody holds it, and returns ErrHeld otherwise.
func TryLock(path string) (func(), error) { return lock(path, false) }

// LockWithin waits at most d for the lock, then returns ErrHeld (security review 2026-12: a holder that never lets
// go hung the waiter for ever).
func LockWithin(path string, d time.Duration) (func(), error) {
	end := time.Now().Add(d)
	for {
		release, err := TryLock(path)
		if !errors.Is(err, ErrHeld) || time.Now().After(end) {
			return release, err
		}
		time.Sleep(100 * time.Millisecond)
	}
}
