package server

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/toolguard"
)

// A parameter value must reach the shell as literal text. The command only echoes.
func TestCommandToolValuesStayLiteral(t *testing.T) {
	for _, value := range []string{
		"it's",
		"a'; Write-Output INJECTED; '",
		"a\u2019; Write-Output INJECTED; \u2018",
	} {
		shell, flag := "bash", "-c"
		if runtime.GOOS == "windows" {
			shell, flag = "powershell", "-Command"
		}
		script, err := toolguard.RenderCommand("echo {v}", map[string]any{"v": value})
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "windows" {
			script = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script
		}
		out, err := exec.Command(shell, "-NoProfile", flag, script).Output()
		if runtime.GOOS != "windows" {
			out, err = exec.Command(shell, flag, script).Output()
		}
		if got := strings.TrimRight(string(out), "\r\n"); err != nil || got != value {
			t.Errorf("value %q reached the shell as %q (err %v)", value, got, err)
		}
	}
}

// A call that cannot be quoted safely is not run, and says why.
func TestCommandToolRefusesUnsafeCalls(t *testing.T) {
	s := &Server{}
	run := func(command string, params map[string]any) (string, bool) {
		exec, err := json.Marshal(commandExec{Command: command})
		if err != nil {
			t.Fatal(err)
		}
		res, err := s.runCommandTool(context.Background(), exec, params, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}
	if out, isErr := run(`echo "{v}"`, map[string]any{"v": "x"}); !isErr || !strings.Contains(out, "inside quotes") {
		t.Errorf("quoted placeholder: error=%v output %q", isErr, out)
	}
	if runtime.GOOS != "windows" {
		return
	}
	// The batch file only echoes. An unrefused "&" would run the text after it.
	bat := filepath.Join(t.TempDir(), "show.cmd")
	if err := os.WriteFile(bat, []byte("@echo off\r\necho BATCH-RAN %1\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	url := map[string]any{"url": "http://h/?a=1&echo=INJECTED"}
	if out, isErr := run("& '"+bat+"' {url}", url); !isErr || strings.Contains(out, "BATCH-RAN") || !strings.Contains(out, "batch file") {
		t.Errorf("batch target: error=%v output %q", isErr, out)
	}
	if out, isErr := run("Write-Output {url}", url); isErr || !strings.Contains(out, "a=1&echo=INJECTED") {
		t.Errorf("same value without a batch target: error=%v output %q", isErr, out)
	}
}

// A value that looks like a placeholder is data, whatever order params are read in.
func TestRenderHTTPSubstitutesOnce(t *testing.T) {
	for range 50 {
		got, err := toolguard.RenderHTTP(toolguard.HTTPRequest{Body: "{a} {b}"}, map[string]any{"a": "{b}", "b": "x"})
		if err != nil || got.Body != "{b} x" {
			t.Fatalf("rendered %q, %v; want %q", got.Body, err, "{b} x")
		}
	}
}
