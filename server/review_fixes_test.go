package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// The gate reviews the stored definition, so a session's older copy must not run.
func TestChangedCustomToolDoesNotRun(t *testing.T) {
	pg := interceptGateDB(t)
	const key = "gate_stale"
	_ = pg.DeleteCustomTool(key)
	t.Cleanup(func() { _ = pg.DeleteCustomTool(key) })
	row := &db.Tool{Key: key, Kind: "command", Enabled: true, Exec: json.RawMessage(`{"command":"echo one"}`)}
	if err := pg.CreateCustomTool(row); err != nil {
		t.Fatal(err)
	}
	// Built as a session builds it, from the tool list.
	tools, err := (&Server{m: &Manager{pg: pg}}).customTools()
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(tools, func(t actool.CoreTool) bool { return t.Name() == key })
	if at < 0 {
		t.Fatal("tool not listed")
	}
	tool := tools[at]
	call := func() string {
		res, err := tool.Call(t.Context(), json.RawMessage(`{}`), nil)
		return fmt.Sprint(res, err)
	}
	if got := call(); strings.Contains(got, "changed or removed") {
		t.Fatalf("unchanged tool was refused: %s", got)
	}
	row.Exec = json.RawMessage(`{"command":"echo two"}`)
	if err := pg.UpdateCustomTool(row); err != nil {
		t.Fatal(err)
	}
	if got := call(); !strings.Contains(got, "changed or removed") {
		t.Errorf("edited tool ran: %s", got)
	}
	row.Exec = json.RawMessage(`{"command":"echo one"}`)
	row.Schema = json.RawMessage(`{"type":"object","properties":{"a":{"type":"string","default":"x"}}}`)
	if err := pg.UpdateCustomTool(row); err != nil {
		t.Fatal(err)
	}
	if got := call(); !strings.Contains(got, "changed or removed") {
		t.Errorf("tool with a new schema ran: %s", got)
	}
	if err := pg.DeleteCustomTool(key); err != nil {
		t.Fatal(err)
	}
	if got := call(); !strings.Contains(got, "changed or removed") {
		t.Errorf("deleted tool ran: %s", got)
	}
}

// cmd.exe searches the current directory first, and an MCP server starts in a
// directory the agent can write to.
func TestStdioMCPDoesNotSearchWorkDirForPrograms(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("cmd.exe behaviour")
	}
	// Some shells set this already; the server must not depend on inheriting it.
	t.Setenv("NoDefaultCurrentDirectoryInExePath", "")
	if err := os.Unsetenv("NoDefaultCurrentDirectoryInExePath"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// The probe is not an MCP server, so the handshake fails; only its environment matters.
	if client, err := newStdioMCPClient(t.Context(), "probe", dir, "cmd", nil, "/c", "set > env.txt"); err == nil {
		defer client.Close()
	}
	var env []byte
	for range 100 {
		env, _ = os.ReadFile(filepath.Join(dir, "env.txt"))
		if strings.Contains(string(env), "windir") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !strings.Contains(string(env), "NoDefaultCurrentDirectoryInExePath=1") {
		t.Fatal("MCP server environment lets cmd.exe run programs from its work directory")
	}
}
