package server

import (
	"os/exec"
	"runtime"
	"strings"
	"testing"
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
		script := renderTemplate("echo {v}", map[string]any{"v": value}, shellQuote)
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

// A value that looks like a placeholder is data, whatever order params are read in.
func TestRenderTemplateSubstitutesOnce(t *testing.T) {
	for range 50 {
		got := renderTemplate("{a} {b}", map[string]any{"a": "{b}", "b": "x"}, identity)
		if got != "{b} x" {
			t.Fatalf("rendered %q, want %q", got, "{b} x")
		}
	}
}
