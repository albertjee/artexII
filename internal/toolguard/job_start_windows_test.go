//go:build windows

package toolguard

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Releasing a contained command must end what a .cmd shim started, not only cmd.exe.
func TestWindowsToolJobStartContainedStopsShimDescendants(t *testing.T) {
	dir := t.TempDir()
	shim, pidFile := filepath.Join(dir, "shim.cmd"), filepath.Join(dir, "descendant.pid")
	script := fmt.Sprintf("@echo off\r\n\"%s\" \"-test.run=^TestWindowsToolJobFixture$\"\r\n", os.Args[0])
	if err := os.WriteFile(shim, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(shim)
	cmd.Env = append(os.Environ(), jobFixtureRole+"=waiting", jobFixturePID+"="+pidFile)
	release, err := StartContained(cmd)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	pid := waitForFixturePID(t, pidFile)
	release()
	release() // safe to repeat
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		t.Fatal("shim did not exit after release")
	}
	assertFixtureProcessExited(t, pid)
}
