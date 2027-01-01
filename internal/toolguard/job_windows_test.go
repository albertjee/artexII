//go:build windows

package toolguard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

const jobFixtureRole = "ARTEX_WINDOWS_JOB_FIXTURE"
const jobFixturePID = "ARTEX_WINDOWS_JOB_PID"

func TestWindowsToolJobFixture(t *testing.T) {
	switch os.Getenv(jobFixtureRole) {
	case "clean":
		fmt.Println("FIXTURE_EXECUTED")
	case "child":
		time.Sleep(30 * time.Second)
	case "app":
		child := exec.Command(os.Args[0], "-test.run=^TestWindowsToolJobFixture$")
		child.Env = append(os.Environ(), jobFixtureRole+"=waiting")
		Run(context.Background(), Config{MemoryLimitMB: 128}, child)
	case "memory":
		addr, err := windows.VirtualAlloc(0, 256<<20, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
		if err == nil {
			_ = windows.VirtualFree(addr, 0, windows.MEM_RELEASE)
			t.Fatal("excess allocation unexpectedly succeeded")
		}
		fmt.Println("FIXTURE_MEMORY_DENIED")
		time.Sleep(100 * time.Millisecond)
		os.Exit(7)
	case "memory-handled":
		if _, err := windows.VirtualAlloc(0, 256<<20, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE); err == nil {
			t.Fatal("excess allocation unexpectedly succeeded")
		}
		fmt.Println("FIXTURE_MEMORY_DENIED")
		os.Exit(0)
	case "parent", "waiting":
		child := exec.Command(os.Args[0], "-test.run=^TestWindowsToolJobFixture$")
		child.Env = append(os.Environ(), jobFixtureRole+"=child")
		if err := child.Start(); err != nil {
			fmt.Println("FIXTURE_CHILD_DENIED")
			return
		}
		fmt.Printf("FIXTURE_PID=%d\n", child.Process.Pid)
		if os.Getenv(jobFixtureRole) == "waiting" {
			if err := os.WriteFile(os.Getenv(jobFixturePID), []byte(strconv.Itoa(child.Process.Pid)), 0600); err != nil {
				t.Fatal(err)
			}
			_ = child.Wait()
		}
	}
}

func TestWindowsToolJobContainsDescendantsAndLimitsProcesses(t *testing.T) {
	for _, limit := range []int{8, 1} {
		result, err := runWindowsJobFixture(t, limit)
		if err != nil {
			t.Fatal(err)
		}
		if limit == 1 {
			if !strings.Contains(result.Output, "FIXTURE_CHILD_DENIED") {
				t.Fatalf("Windows process limit failed: %s", result.Output)
			}
			continue
		}
		var pid int
		for _, line := range strings.Split(result.Output, "\n") {
			if id, ok := strings.CutPrefix(line, "FIXTURE_PID="); ok {
				pid, _ = strconv.Atoi(strings.TrimSpace(id))
				break
			}
		}
		if pid == 0 {
			t.Fatalf("child was not started: %q", result.Output)
		}
		process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			continue // no process with that PID remains
		}
		if err != nil {
			t.Fatal(err)
		}
		state, err := windows.WaitForSingleObject(process, 2000)
		windows.CloseHandle(process)
		if err != nil || state != windows.WAIT_OBJECT_0 {
			t.Fatalf("descendant survived the command's exit: %v (%d)", err, state)
		}
	}
}

func runWindowsJobFixture(t *testing.T, limit int) (RunResult, error) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestWindowsToolJobFixture$")
	cmd.Env = append(os.Environ(), jobFixtureRole+"=parent")
	result := Run(t.Context(), Config{MemoryLimitMB: 128, PidsLimit: limit}, cmd)
	return result, result.Err
}

func TestWindowsToolJobReportsMemoryDenial(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestWindowsToolJobFixture$")
	cmd.Env = append(os.Environ(), jobFixtureRole+"=memory")
	result := Run(t.Context(), Config{MemoryLimitMB: 64}, cmd)
	if !strings.Contains(result.Output, "FIXTURE_MEMORY_DENIED") {
		t.Fatalf("Windows did not deny excess allocation: exit=%d output=%q (%v)", result.ExitCode, result.Output, result.Err)
	}
	if !strings.Contains(result.MemoryFailure(), "Windows job memory limit (64 MiB") {
		t.Fatalf("missing limit diagnostics: %+v", result)
	}
}

// As on Linux, a memory failure means the limit ended the command, not that a
// command which handled the refusal and succeeded ran into it.
func TestWindowsToolJobHandledMemoryDenialSucceeds(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestWindowsToolJobFixture$")
	cmd.Env = append(os.Environ(), jobFixtureRole+"=memory-handled")
	result := Run(t.Context(), Config{MemoryLimitMB: 64}, cmd)
	if !strings.Contains(result.Output, "FIXTURE_MEMORY_DENIED") {
		t.Fatalf("Windows did not deny excess allocation: exit=%d output=%q (%v)", result.ExitCode, result.Output, result.Err)
	}
	if result.Err != nil || result.ExitCode != 0 || result.MemoryFailure() != "" {
		t.Fatalf("a command that succeeded was reported as failed: %+v", result)
	}
}

func TestWindowsToolJobCancellationStopsDescendants(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "descendant.pid")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cmd := exec.Command(os.Args[0], "-test.run=^TestWindowsToolJobFixture$")
	cmd.Env = append(os.Environ(), jobFixtureRole+"=waiting", jobFixturePID+"="+pidFile)
	result := make(chan RunResult, 1)
	go func() { result <- Run(ctx, Config{MemoryLimitMB: 128}, cmd) }()
	pid := waitForFixturePID(t, pidFile)
	cancel()
	select {
	case stopped := <-result:
		if !errors.Is(stopped.Err, context.Canceled) {
			t.Fatalf("unexpected cancellation result: %+v", stopped)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("tool runner did not return after cancellation")
	}
	assertFixtureProcessExited(t, pid)
}

func TestWindowsToolJobForcedOwnerExitStopsDescendants(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "descendant.pid")
	cmd := exec.Command(os.Args[0], "-test.run=^TestWindowsToolJobFixture$")
	cmd.Env = append(os.Environ(), jobFixtureRole+"=app", jobFixturePID+"="+pidFile)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	pid := waitForFixturePID(t, pidFile)
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	assertFixtureProcessExited(t, pid)
}

func TestWindowsToolJobBackgroundOwnerWatch(t *testing.T) {
	owner := exec.Command(os.Args[0], "-test.run=^TestWindowsToolJobFixture$")
	owner.Env = append(os.Environ(), jobFixtureRole+"=child")
	if err := owner.Start(); err != nil {
		t.Fatal(err)
	}
	defer owner.Process.Kill()
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(owner.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	birth, err := processBirth(process)
	windows.CloseHandle(process)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := watchBackgroundOwner(ctx, cancel, fmt.Sprintf("%d:%d", owner.Process.Pid, birth)); err != nil {
		t.Fatal(err)
	}
	if err := owner.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = owner.Wait()
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("background tool did not notice owner exit")
	}
}

func waitForFixturePID(t *testing.T, file string) int {
	t.Helper()
	until := time.Now().Add(6 * time.Second)
	for time.Now().Before(until) {
		if raw, err := os.ReadFile(file); err == nil {
			if pid, err := strconv.Atoi(string(raw)); err == nil {
				return pid
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("command fixture never recorded its descendant PID")
	return 0
}

func assertFixtureProcessExited(t *testing.T, pid int) {
	t.Helper()
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(process)
	if state, err := windows.WaitForSingleObject(process, 2000); err != nil || state != windows.WAIT_OBJECT_0 {
		t.Fatalf("fixture process %d survived containment cleanup: %v (%d)", pid, err, state)
	}
}

func TestWindowsToolJobResolvesAbsoluteExecutableSuffix(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	suffix := filepath.Ext(executable)
	if !strings.EqualFold(suffix, ".exe") {
		t.Fatalf("expected a Windows test executable, got %q", executable)
	}
	cmd := exec.Command(strings.TrimSuffix(executable, suffix), "-test.run=^TestWindowsToolJobFixture$")
	cmd.Env = append(os.Environ(), jobFixtureRole+"=clean")
	result := Run(t.Context(), Config{MemoryLimitMB: 128}, cmd)
	if result.Err != nil || !strings.Contains(result.Output, "FIXTURE_EXECUTED") {
		t.Fatalf("extensionless absolute path failed: %+v", result)
	}
}
