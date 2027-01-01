//go:build windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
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

// A junction above the data directory, or as the data directory itself, must
// start, reach the same lease as the real path and stop.
func TestWindowsDataLeaseThroughJunction(t *testing.T) {
	for _, tc := range []struct {
		name, target, data string // junction target and data directory, under the root
	}{
		{"above", "real", "link/data"},
		{"as data directory", "real/data", "link"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			real, link := filepath.Join(root, "real", "data"), filepath.Join(root, "link")
			target := filepath.Join(root, filepath.FromSlash(tc.target))
			if err := os.MkdirAll(target, 0700); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("cmd", "/d", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
				t.Fatalf("create junction: %v: %s", err, out)
			}
			defer os.Remove(link)
			dir := filepath.Join(root, filepath.FromSlash(tc.data))
			lease, err := acquireDataLease(dir)
			if err != nil {
				t.Fatalf("start through a junction: %v", err)
			}
			defer func() {
				if lease != nil {
					lease.close()
				}
			}()
			if _, err := acquireDataLease(real); !errors.Is(err, errDataInUse) {
				t.Fatalf("the real path did not reach the same lease: %v", err)
			}
			requested := lease.stopRequests(t.Context())
			confirmed := make(chan error, 1)
			go func() { confirmed <- requestDataShutdown(dir, 3*time.Second) }()
			select {
			case <-requested:
			case err := <-confirmed:
				t.Fatalf("stop through a junction never reached the owner: %v", err)
			}
			select {
			case err := <-confirmed:
				t.Fatalf("shutdown was acknowledged while the directory was held: %v", err)
			default:
			}
			lease.close()
			lease = nil
			if err := <-confirmed; err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A stop that fails must not cancel a later relaunch or stop the instance later.
func TestWindowsDataLeaseFailedStopLeavesNothing(t *testing.T) {
	assertNoMarker := func(t *testing.T, dir string) {
		t.Helper()
		if stopped, err := launcherStopped(dir, true); err != nil || stopped {
			t.Fatalf("a failed stop left its marker behind: %t (%v)", stopped, err)
		}
	}
	// The lease without its event is what an instance in another logon session
	// looks like, because the event name is local to a session.
	t.Run("unreachable", func(t *testing.T) {
		dir := t.TempDir()
		file, err := openLeaseFile(dir, windows.OPEN_ALWAYS)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(file)
		err = requestDataShutdown(dir, 300*time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "logon session") {
			t.Fatalf("stop did not say it could not reach the instance: %v", err)
		}
		assertNoMarker(t, dir)
	})
	t.Run("not released in time", func(t *testing.T) {
		dir := t.TempDir()
		lease, err := acquireDataLease(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer lease.close()
		if err := requestDataShutdown(dir, 300*time.Millisecond); err == nil {
			t.Fatal("stop succeeded while the directory was held")
		}
		assertNoMarker(t, dir)
		select {
		case <-lease.stopRequests(t.Context()):
			t.Fatal("a failed stop left its signal pending")
		case <-time.After(500 * time.Millisecond):
		}
	})
}

// A stop that is killed while it waits (Ctrl+C, closed window) must not cancel a
// later relaunch.
func TestWindowsDataLeaseKilledStopLeavesNothing(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "data")
	lease, err := acquireDataLease(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.close()
	requested := lease.stopRequests(t.Context())
	stopper := exec.Command(os.Args[0], "-test.run=^TestWindowsDataLeaseFixture$")
	stopper.Env = append(os.Environ(), leaseFixtureRole+"=stopper", leaseFixtureDir+"="+root)
	if err := stopper.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stopper.Process.Kill() }()
	select {
	case <-requested:
	case <-time.After(20 * time.Second):
		t.Fatal("owner did not receive the stop request")
	}
	if stopped, err := launcherStopped(dir, true); err != nil || !stopped {
		t.Fatalf("relaunch ignored a stop that is still waiting: %t (%v)", stopped, err)
	}
	if err := stopper.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = stopper.Wait()
	if stopped, err := launcherStopped(dir, true); err != nil || stopped {
		t.Fatalf("an abandoned stop still blocks a relaunch: %t (%v)", stopped, err)
	}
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
