// SPDX-License-Identifier: EUPL-1.2

// Package flock is an exclusive advisory lock on a file, shared by the updater's two halves (decision 0029 point 7):
// the fetcher holds the spool's lock while it swaps a refresh in, the privileged unit while it reads one, so the unit
// never finds the spool half swapped (between the two renames there is no spool at all). The fetcher also takes a
// run lock of its own, so a second fetcher started while one runs leaves at once.
package flock

import "errors"

// ErrHeld is TryLock's answer when another process holds the lock.
var ErrHeld = errors.New("held by another process")

// Lock takes an exclusive lock on path, creating the file, and waits for another holder; the returned function
// releases it.
func Lock(path string) (func(), error) { return lock(path, true) }

// TryLock takes the lock only when nobody holds it, and returns ErrHeld otherwise.
func TryLock(path string) (func(), error) { return lock(path, false) }
