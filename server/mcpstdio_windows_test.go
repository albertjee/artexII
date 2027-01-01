//go:build windows

package server

import (
	"bufio"
	"context"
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

const mcpShimRole = "ARTEX_MCP_SHIM_ROLE"

// TestStdioMCPShimFixture is a fake MCP server, started through a .cmd shim like
// an npm-installed one, that starts its own child and ignores a closed stdin.
func TestStdioMCPShimFixture(t *testing.T) {
	switch os.Getenv(mcpShimRole) {
	case "grandchild":
		time.Sleep(20 * time.Second)
	case "server":
		child := exec.Command(os.Args[0], "-test.run=^TestStdioMCPShimFixture$")
		child.Env = append(os.Environ(), mcpShimRole+"=grandchild")
		child.Stderr = os.Stderr
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		pids := fmt.Sprintf("%d %d", os.Getpid(), child.Process.Pid)
		if err := os.WriteFile(os.Getenv("ARTEX_MCP_SHIM_PIDS"), []byte(pids), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
			t.Fatal(err)
		}
		fmt.Println(`{"jsonrpc":"2.0","id":1,"result":{}}`)
		time.Sleep(20 * time.Second)
	}
}

func TestStdioMCPCloseStopsShimDescendants(t *testing.T) {
	dir := t.TempDir()
	shim, pidFile := filepath.Join(dir, "fake-mcp.cmd"), filepath.Join(t.TempDir(), "pids")
	script := fmt.Sprintf("@echo off\r\n\"%s\" \"-test.run=^TestStdioMCPShimFixture$\"\r\n", os.Args[0])
	if err := os.WriteFile(shim, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// An empty DSN keeps the fixture's TestMain from waiting on the parent's database lock.
	env := map[string]string{mcpShimRole: "server", "ARTEX_MCP_SHIM_PIDS": pidFile, "ARTEX_PG_DSN": "", "ARTEX_CONFIG": filepath.Join(dir, "absent.json")}
	client, err := newStdioMCPClient(ctx, "shim", dir, shim, env)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	var processes []windows.Handle
	for _, text := range strings.Fields(string(raw)) {
		pid, err := strconv.Atoi(text)
		if err != nil {
			t.Fatal(err)
		}
		process, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_TERMINATE, false, uint32(pid))
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(process)
		defer windows.TerminateProcess(process, 1)
		processes = append(processes, process)
	}
	closed := make(chan struct{})
	go func() { _ = client.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return while the shim's descendants were running")
	}
	for i, process := range processes {
		if state, err := windows.WaitForSingleObject(process, 2000); err != nil || state != windows.WAIT_OBJECT_0 {
			t.Fatalf("process %d behind the shim survived Close: %v (%d)", i, err, state)
		}
	}
}
