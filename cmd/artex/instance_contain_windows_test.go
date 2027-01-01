//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/Autumn-27/artex/internal/toolguard"
)

const (
	leaseFixtureRole = "ARTEX_LEASE_FIXTURE"
	leaseFixtureDir  = "ARTEX_LEASE_DIR"
)

// TestWindowsDataLeaseFixture is the helper process for the containment tests.
// The "owner" roles hold a data lease and start a detached child the way the
// SDK's background and monitor tools do (outside toolguard.Run).
func TestWindowsDataLeaseFixture(t *testing.T) {
	role, dir := os.Getenv(leaseFixtureRole), os.Getenv(leaseFixtureDir)
	switch role {
	case "sleeper":
		time.Sleep(30 * time.Second)
	case "quick":
	case "stopper":
		t.Fatal(requestDataShutdown(filepath.Join(dir, "data"), 30*time.Second))
	case "owner-exit", "owner-wait":
		if _, err := acquireDataLease(filepath.Join(dir, "data")); err != nil {
			t.Fatal(err)
		}
		// A limited tool job must still nest inside the application job.
		quick := exec.Command(os.Args[0], "-test.run=^TestWindowsDataLeaseFixture$")
		quick.Env = append(os.Environ(), leaseFixtureRole+"=quick")
		if res := toolguard.Run(context.Background(), toolguard.Config{MemoryLimitMB: 128, PidsLimit: 8}, quick); res.Err != nil {
			t.Fatalf("nested tool job: %v", res.Err)
		}
		child := exec.Command(os.Args[0], "-test.run=^TestWindowsDataLeaseFixture$")
		child.Env = append(os.Environ(), leaseFixtureRole+"=sleeper")
		child.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "pid"), []byte(strconv.Itoa(child.Process.Pid)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		for {
			if _, err := os.Stat(filepath.Join(dir, "go")); err == nil {
				if role == "owner-exit" {
					os.Exit(instanceAlreadyRunning) // any distinctive launcher code
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

// Both a normal exit and a forced kill of the lease owner must end every process
// it started, and a normal exit must keep its exit code for the launcher.
func TestWindowsDataLeaseOwnerExitStopsEveryChild(t *testing.T) {
	for _, role := range []string{"owner-exit", "owner-wait"} {
		t.Run(role, func(t *testing.T) {
			dir := t.TempDir()
			owner := exec.Command(os.Args[0], "-test.run=^TestWindowsDataLeaseFixture$")
			owner.Env = append(os.Environ(), leaseFixtureRole+"="+role, leaseFixtureDir+"="+dir)
			if err := owner.Start(); err != nil {
				t.Fatal(err)
			}
			defer owner.Process.Kill()
			var pid int
			for until := time.Now().Add(10 * time.Second); pid == 0; time.Sleep(20 * time.Millisecond) {
				if raw, err := os.ReadFile(filepath.Join(dir, "pid")); err == nil && len(raw) > 1 && raw[len(raw)-1] == '\n' {
					pid, _ = strconv.Atoi(string(raw[:len(raw)-1]))
				}
				if time.Now().After(until) {
					t.Fatal("owner never started its child")
				}
			}
			child, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_TERMINATE, false, uint32(pid))
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(child)
			defer windows.TerminateProcess(child, 1)

			if role == "owner-exit" {
				if err := os.WriteFile(filepath.Join(dir, "go"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			} else if err := owner.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			err = owner.Wait()
			if role == "owner-exit" {
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != instanceAlreadyRunning {
					t.Fatalf("owner exit code was not preserved: %v", err)
				}
			}
			if state, err := windows.WaitForSingleObject(child, 3000); err != nil || state != windows.WAIT_OBJECT_0 {
				t.Fatalf("child %d survived its owner: %v (%d)", pid, err, state)
			}
			next, err := acquireDataLease(filepath.Join(dir, "data"))
			if err != nil {
				t.Fatalf("lease was not released by the dead owner: %v", err)
			}
			next.close()
		})
	}
}

// A stop request or a second start may name the directory through a junction.
func TestWindowsDataLeaseStopThroughJunction(t *testing.T) {
	root := t.TempDir()
	dir, link := filepath.Join(root, "data"), filepath.Join(root, "link")
	lease, err := acquireDataLease(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if lease != nil {
			lease.close()
		}
	}()
	if out, err := exec.Command("cmd", "/d", "/c", "mklink", "/J", link, dir).CombinedOutput(); err != nil {
		t.Fatalf("create junction: %v: %s", err, out)
	}
	defer os.Remove(link)
	if _, err := acquireDataLease(link); !errors.Is(err, errDataInUse) {
		t.Fatalf("junction alias was not refused: %v", err)
	}
	requested := lease.stopRequests(t.Context())
	confirmed := make(chan error, 1)
	go func() { confirmed <- requestDataShutdown(link, 3*time.Second) }()
	select {
	case <-requested:
	case err := <-confirmed:
		t.Fatalf("stop through a junction never reached the owner: %v", err)
	}
	lease.close()
	lease = nil
	if err := <-confirmed; err != nil {
		t.Fatal(err)
	}
}
