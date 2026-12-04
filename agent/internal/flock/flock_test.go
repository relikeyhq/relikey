// SPDX-License-Identifier: EUPL-1.2

package flock

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestTryLockWhileHeld(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.lock")
	release, err := Lock(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TryLock(p); !errors.Is(err, ErrHeld) {
		t.Fatalf("a second holder got the lock: %v", err)
	}
	release()
	again, err := TryLock(p)
	if err != nil {
		t.Fatalf("the lock stayed held after release: %v", err)
	}
	again()
}

func TestLockWaits(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.lock")
	release, err := Lock(p)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan struct{})
	go func() {
		r, err := Lock(p)
		if err == nil {
			r()
		}
		close(got)
	}()
	select {
	case <-got:
		t.Fatal("Lock did not wait for the holder")
	case <-time.After(100 * time.Millisecond):
	}
	release()
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("Lock never got the lock after release")
	}
}

// security review 2026-12: a holder that never lets go no longer hangs the waiter.
func TestLockWithinGivesUp(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.lock")
	release, err := Lock(p)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, err := LockWithin(p, 300*time.Millisecond); !errors.Is(err, ErrHeld) {
		t.Fatalf("err %v, want ErrHeld", err)
	}
}
