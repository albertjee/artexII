package toolguard

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func fakeLookPath(name string) (string, error) {
	switch name {
	case "npm":
		return `C:\node\npm.cmd`, nil
	case `C:\My Tools\shim`:
		return `C:\My Tools\shim.cmd`, nil
	case "curl":
		return `C:\Windows\curl.exe`, nil
	}
	return "", exec.ErrNotFound
}

// refused reports whether the call is refused, and checks the refusal is usable.
func refused(t *testing.T, windows bool, template string, params map[string]any) bool {
	t.Helper()
	got, err := renderCommand(template, params, windows, fakeLookPath)
	if err == nil {
		return false
	}
	var r *RefusedError
	if !errors.As(err, &r) || got != "" {
		t.Errorf("template %q: got %q, %v; want no command and a RefusedError", template, got, err)
	}
	for _, v := range params {
		if s := ParamText(v); len(s) > 3 && strings.Contains(err.Error(), s) {
			t.Errorf("template %q: refusal echoes the value: %v", template, err)
		}
	}
	return true
}

func TestRenderCommandRefusesQuotedPlaceholders(t *testing.T) {
	both := []string{
		`echo "{v}"`, `echo '{v}'`, `echo "a {v} b"`, `echo 'a {v}'`,
		`echo "$(echo "x") {v}"`, "echo \"${a-\"b\"} {v}\"",
		"# it's\necho '{v}'",
		`echo {v} "unterminated`,
	}
	windows := []string{
		"echo \u2018{v}\u2019", "echo \u201c{v}\u201d", "echo 'it''s {v}'", "echo \"a`\" {v}\"", "echo \"a\"\" {v}\"",
		"$x = @'\nit's\n'@\necho '{v}'", "$x = @\"\n\"\n\"@\necho {v}",
		"cmd.exe --% /c echo {v}", "echo `{v}", "curl -d @{v}",
		"<# ' #> echo '{v}'", "echo a)# '\necho {v}",
		"echo {v}{v}", "echo 'a'{v}", "echo {v}'a'",
		"echo a` #' {v} '", "echo hi # {v}", "echo hi <# {v} #>",
		`tool C:\data\{v}\ next`, `tool {v}-x\; done`, `tool 'C:\Program Files\' {v}`, `tool "C:\Program Files\" {v}`,
	}
	posix := []string{
		`echo "\" {v}"`, `echo \{v}`, `echo ${v}`, `echo $'\' {v}'`, `echo a\ #' {v} '`, "echo a\\\n#' {v} '", "echo hi # {v}",
		"echo `echo {v}`", "cat <<EOF\n{v}\nEOF", "echo \"`echo \"x\"` {v}\"",
	}
	params := map[string]any{"v": "s3cretval"}
	for _, goos := range []bool{true, false} {
		list := append(slices.Clone(both), posix...)
		if goos {
			list = append(slices.Clone(both), windows...)
		}
		for _, template := range list {
			if !refused(t, goos, template, params) {
				t.Errorf("windows=%v: template %q was accepted", goos, template)
			}
		}
	}
}

func TestRenderCommandAcceptsUnquotedPlaceholders(t *testing.T) {
	templates := []string{
		"echo {v}", `echo "x" {v}`, `echo 'a''b' {v}`, "# it's\necho {v}", "echo {v} # it's",
		`echo "$HOME" {v}`, `echo "$(date)" {v}`, `echo "${HOME}/x" {v}`, "curl https://x/#/{v}",
		"tool --x={v} -p{v}", "ssh user@{v}", `awk '{print $1}' {v}`, "echo {v}; echo done", "cat <<< {v}",
	}
	for _, goos := range []bool{true, false} {
		for _, template := range templates {
			if goos && template == "cat <<< {v}" {
				continue
			}
			got, err := renderCommand(template, map[string]any{"v": "value"}, goos, fakeLookPath)
			if err != nil || !strings.Contains(got, "'value'") {
				t.Errorf("windows=%v: template %q rendered %q, %v", goos, template, got, err)
			}
		}
	}
}

func TestRenderCommandWindowsValues(t *testing.T) {
	for _, tc := range []struct {
		template string
		params   map[string]any
		refused  bool
	}{
		{"tool {v}", map[string]any{"v": `a"b`}, true},
		{"tool {v} next", map[string]any{"v": `a b\`}, true},
		{"tool x{a}-{b}", map[string]any{"a": "a b", "b": `c\`}, true},
		{"tool {v} {w}", map[string]any{"v": "--%", "w": "a b"}, true},
		{"tool --{v} {w}", map[string]any{"v": "%", "w": "a b"}, true},
		{"tool -o {v} target", map[string]any{"v": ""}, true},
		{"tool -o {v} target", map[string]any{"v": nil}, true},
		{"tool {v} target", map[string]any{"v": []any{"a"}}, true},
		{"tool {v} target", map[string]any{"v": map[string]any{"k": "v"}}, true},
		{"tool --x={v} target", map[string]any{"v": ""}, false},
		{"tool {v}", map[string]any{"v": ""}, false},
		{"tool {v} | more", map[string]any{"v": ""}, false},
		{"tool {v} next", map[string]any{"v": `C:\a b\c`}, false},
		{"tool {v} next", map[string]any{"v": []any{1.0, 2.0}}, false},
		{"curl {v}", map[string]any{"v": "http://h/?a=1&b=%20;c,d^(e)!"}, false},
		{"tool {v}", map[string]any{"v": "line one\nline two"}, false},
	} {
		if got := refused(t, true, tc.template, tc.params); got != tc.refused {
			t.Errorf("template %q params %q: refused=%v, want %v", tc.template, tc.params, got, tc.refused)
		}
		if tc.params["v"] == "--%" || tc.params["v"] == "%" {
			continue
		}
		if refused(t, false, tc.template, tc.params) {
			t.Errorf("posix: template %q params %q was refused", tc.template, tc.params)
		}
	}
	_, err := renderCommand("tool {v}", map[string]any{"v": map[string]any{"k": "v"}}, true, fakeLookPath)
	if err == nil || !strings.Contains(err.Error(), "script tool") {
		t.Errorf("object refusal should suggest a script tool: %v", err)
	}
}

func TestRenderCommandBatchTargets(t *testing.T) {
	templates := []string{
		"run.cmd {v}", `& "C:\Program Files\x\Run.BAT" {v}`, "cmd /c echo {v}", `C:\Windows\System32\cmd.exe /c echo {v}`,
		"& $env:ComSpec /c echo {v}", "npm view {v}", "Start-Process npm {v}", `.\scan {v}`, "$t='x.cmd'; & $t {v}",
		`& "C:\My Tools\shim" {v}`, `tools\scan {v}`, `.\scan.v2 {v}`, `echo 1; & "..\a b\scan" {v}`,
	}
	values := []string{"a&b", "a|b", "%OS%", "a^b", "a<b", "a>b", "a!b", "a(b", "a)b", "a\nb", "a\rb", "a=b", "a,b", "a;b", "a & b"}
	for _, template := range templates {
		for _, v := range values {
			if !refused(t, true, template, map[string]any{"v": v}) {
				t.Errorf("template %q accepted %q", template, v)
			}
		}
		if refused(t, true, template, map[string]any{"v": "plain value"}) {
			t.Errorf("template %q refused a plain value", template)
		}
	}
	// The value completes the command name.
	for _, template := range []string{`& C:\tools\{t} {v}`, `C:\tools\{t} {v}`, `echo 1 | C:\tools\{t} {v}`} {
		if !refused(t, true, template, map[string]any{"t": "x.cmd", "v": "a&b"}) {
			t.Errorf("template %q with a batch command value was accepted", template)
		}
	}
	// A path in an argument is not a command.
	for _, template := range []string{`curl -o out/page {v}`, `curl -H "Accept: application/json" {v}`, `tools\scan.exe {v}`, `curl -A "Mozilla/5.0 (compatible; Googlebot/2.1)" {v}`, `curl -H 'X: (a/b)' {v}`} {
		if refused(t, true, template, map[string]any{"v": "http://h/?a=1&b=2"}) {
			t.Errorf("template %q refused a URL", template)
		}
	}
	// The value itself names the command.
	for _, template := range []string{"& {t} {v}", ". {t} {v}", "Start-Process -FilePath {t} {v}"} {
		if !refused(t, true, template, map[string]any{"t": "x.bat", "v": "a&b"}) {
			t.Errorf("template %q with a batch command value was accepted", template)
		}
	}
	for _, template := range []string{"curl {v}", `.\scan.exe {v}`, "tool --cmdline {v}", "curl http://h/a {v}"} {
		if refused(t, true, template, map[string]any{"v": "http://h/?a=1&b=2"}) {
			t.Errorf("template %q refused a URL", template)
		}
	}
	// A parameter may itself be called cmd.
	if refused(t, true, "curl {cmd}", map[string]any{"cmd": "a&b"}) {
		t.Error("a parameter named cmd made the command a batch target")
	}
}

func TestRenderCommandLeavesOtherBracesAlone(t *testing.T) {
	got, err := renderCommand(`a {v} {missing} {w}`, map[string]any{"v": "{w}", "w": "x"}, false, fakeLookPath)
	if want := `a '{w}' {missing} 'x'`; err != nil || got != want {
		t.Fatalf("got %q, %v; want %q", got, err, want)
	}
}

// TestHelperArgv prints its arguments for TestRenderCommandNativeArguments.
func TestHelperArgv(t *testing.T) {
	if os.Getenv("ARTEX_ARGV_HELPER") != "1" {
		t.Skip("helper process")
	}
	i := slices.Index(os.Args, "--")
	_ = json.NewEncoder(os.Stdout).Encode(os.Args[i+1:])
	os.Exit(0)
}

// Every value that is accepted reaches a native program as exactly one argument.
func TestRenderCommandNativeArguments(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows PowerShell argument passing")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	template := "& " + QuoteArg(exe) + " '-test.run=TestHelperArgv' '--' {a} --x={b} NEXT"
	for _, values := range [][2]string{
		{"a b", "c d"}, {"it's", "a&b|c"}, {`a\b c`, ""}, {"%OS% ^ !", "$env:OS"}, {"a\nb", "-n"}, {"a\u00a0b", "x;y,z"}, {" ", "--%"},
	} {
		script, err := RenderCommand(template, map[string]any{"a": values[0], "b": values[1]})
		if values[1] == "--%" {
			if err == nil {
				t.Errorf("%q was accepted", values)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q refused: %v", values, err)
			continue
		}
		c := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "+script)
		c.Env = append(os.Environ(), "ARTEX_ARGV_HELPER=1")
		var stderr strings.Builder
		c.Stderr = &stderr
		out, err := c.Output()
		if err != nil {
			t.Log(stderr.String())
		}
		var got []string
		if err == nil {
			err = json.Unmarshal(out, &got)
		}
		if want := []string{values[0], "--x=" + values[1], "NEXT"}; err != nil || !slices.Equal(got, want) {
			t.Errorf("values %q arrived as %q (%v)", values, got, err)
		}
	}
}
