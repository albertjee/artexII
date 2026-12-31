//go:build windows

package main

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestWindowsDataLeaseSingleOwnerAndStop(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "owned")
	first, err := acquireDataLease(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if first != nil {
			first.close()
		}
	}()
	if _, err := acquireDataLease(dir); !errors.Is(err, errDataInUse) {
		t.Fatalf("second instance did not observe the existing owner: %v", err)
	}
	other, err := acquireDataLease(filepath.Join(t.TempDir(), "other"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.close()
	requested := first.stopRequests(t.Context())
	confirmed := make(chan error, 1)
	go func() { confirmed <- requestDataShutdown(dir, 3*time.Second) }()
	select {
	case <-requested:
	case <-time.After(2 * time.Second):
		t.Fatal("owner did not receive its stop request")
	}
	select {
	case err := <-confirmed:
		t.Fatalf("shutdown was acknowledged before the owner released the directory: %v", err)
	default:
	}
	first.close()
	first = nil
	if err := <-confirmed; err != nil {
		t.Fatal(err)
	}
	next, err := acquireDataLease(dir)
	if err != nil {
		t.Fatal(err)
	}
	next.close()
}

func TestWindowsDataLeaseStopDuringRestartGap(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "restart")
	first, err := acquireDataLease(dir)
	if err != nil {
		t.Fatal(err)
	}
	first.close()
	if err := requestDataShutdown(dir, time.Second); err != nil {
		t.Fatal(err)
	}
	next, err := acquireDataLease(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer next.close()
	if stopped, err := launcherStopped(dir, true); err != nil || !stopped {
		t.Fatalf("relaunch did not honor a stop request from the restart gap: %t (%v)", stopped, err)
	}
	if stopped, err := launcherStopped(dir, false); err != nil || stopped {
		t.Fatalf("explicit start did not clear the previous stop request: %t (%v)", stopped, err)
	}
}
