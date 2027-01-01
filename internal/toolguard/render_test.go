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
		// A refusal may name the interpreter, which a value can also name.
		if s := ParamText(v); len(s) > 3 && s != "powershell" && s != "bash" && strings.Contains(err.Error(), s) {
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
		"& $env:ComSpec /c echo {v}", "npm view {v}", `.\scan {v}`, "$t='x.cmd'; & $t {v}",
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

// An escaped space does not start a comment, so the quote after it is real.
func TestRenderCommandEscapedSpaceBeforeHash(t *testing.T) {
	for windows, template := range map[bool]string{
		true:  "echo a` #'\n{v} ' # '",
		false: "echo a\\ #'\n{v} ' # '",
	} {
		if !refused(t, windows, template, map[string]any{"v": "s3cretval"}) {
			t.Errorf("windows=%v: template %q was accepted", windows, template)
		}
	}
}

// A value that a second interpreter reads again has to be a plain word.
func TestRenderCommandSecondInterpreter(t *testing.T) {
	both := []string{
		"powershell -Command Write-Output {x}", "powershell -NoProfile Write-Output {x}", "pwsh -c {x}",
		`& "C:\Program Files\PowerShell\7\pwsh.exe" -c {x}`, "iex {x}", "Invoke-Expression {x}",
		"$h = {x}; iex $h", "{x} | iex", "ssh h ls {x}", "ssh -p 22 user@h {x}", "sudo ssh h ls {x}", "plink h {x}",
		"bash -c {x}", "sh -lc {x}", "echo {x} | bash", "wsl ls {x}", "[scriptblock]::Create({x})",
	}
	values := []string{"a; calc", "a b", "a;b", "a&b", "a|b", "$(id)", "a`b", "a'b", "x=y", "a,b", "{x}", "@a", "~", "a\nb", "//srv/s/a"}
	for _, windows := range []bool{true, false} {
		list := slices.Clone(both)
		if windows {
			list = append(list, "Start-Process ping -ArgumentList {x}", "saps ping {x}", "start ping {x}")
		} else {
			list = append(list, "eval echo {x}", "bash <<< {x}", "$s -c x; {x} -c ls; bash -c {x}")
		}
		for _, template := range list {
			for _, v := range values {
				if !refused(t, windows, template, map[string]any{"x": v}) {
					t.Errorf("windows=%v: template %q accepted %q", windows, template, v)
				}
			}
			for _, v := range []string{"host-1.example.com", "user@10.0.0.1", "80", "/var/log/a_b.log", "-la", "a+b:c"} {
				if refused(t, windows, template, map[string]any{"x": v}) {
					t.Errorf("windows=%v: template %q refused the plain value %q", windows, template, v)
				}
			}
		}
		// A value can name the interpreter or its flag.
		for template, params := range map[string]map[string]any{
			"& {t} -Command {x}": {"t": "powershell", "x": "a;b"},
			"bash {f} {x}":       {"f": "-c", "x": "a;b"},
		} {
			if !refused(t, windows, template, params) {
				t.Errorf("windows=%v: template %q accepted %v", windows, template, params)
			}
		}
		// Nothing here is read a second time.
		for _, template := range []string{
			"ssh-keygen -F {x}", "nmap --script ssh-brute {x}", "bash script.sh {x}", "powershell -File a.ps1 -Name {x}",
			"curl ssh://h {x}", "systemctl start {x}", "git commit -m {x}",
		} {
			if refused(t, windows, template, map[string]any{"x": "a b; c"}) {
				t.Errorf("windows=%v: template %q refused a value", windows, template)
			}
		}
	}
	// A backslash means nothing to PowerShell, but bash consumes it.
	path := map[string]any{"x": `C:\temp\a.txt`}
	if refused(t, true, "iex Get-Item {x}", path) || !refused(t, true, "ssh h cat {x}", path) {
		t.Error("a Windows path should pass to PowerShell only")
	}
	if !refused(t, true, "iex {x}", map[string]any{"x": `\\srv\s\a.exe`}) {
		t.Error("a network path was accepted as code")
	}
	// An encoded command is code whatever the characters are.
	for _, template := range []string{"powershell -enc {x}", "powershell -e {x}", "pwsh -EncodedCommand {x}"} {
		if !refused(t, true, template, map[string]any{"x": "ZWNobw"}) {
			t.Errorf("template %q was accepted", template)
		}
	}
}

// The gate renders before any decision, so rendering must not reach out to a
// host that a value names.
func TestRenderCommandLookups(t *testing.T) {
	var looked []string
	record := func(name string) (string, error) {
		looked = append(looked, name)
		return fakeLookPath(name)
	}
	for _, template := range []string{
		"$h = {v}", "echo ({v})", "& {v} x", "Start-Process {v}", ". {v}", `C:\tools\{v} x`, `{v}\run x`,
		`\\srv\share\tool {v}`, "//srv/share/tool {v}",
	} {
		for _, v := range []string{`\\attacker\s\x`, "//attacker/s/x", "attacker"} {
			_, _ = renderCommand(template, map[string]any{"v": v}, true, record)
		}
	}
	for _, name := range looked {
		if strings.Contains(name, "attacker") || strings.HasPrefix(strings.ReplaceAll(name, "/", `\`), `\\`) {
			t.Errorf("looked up %q", name)
		}
	}
}

func TestRenderCommandValueAsCommand(t *testing.T) {
	url := "http://h/?a=1&b=2"
	for _, tc := range []struct {
		template string
		params   map[string]any
		refused  bool
	}{
		{"& {t} {v}", map[string]any{"t": "npm", "v": "a&b"}, true},
		{`C:\tools\{t} {v}`, map[string]any{"t": "npm", "v": "a&b"}, true},
		{"& {t} {v}", map[string]any{"t": "curl.exe", "v": url}, false},
		{"$t = {t}; & $t {v}", map[string]any{"t": "npm", "v": "a&b"}, true},
		{"$h = {v}; curl $h", map[string]any{"v": url}, false},
		{"echo ({v})", map[string]any{"v": url}, false},
		{`\\srv\s\run {v}`, map[string]any{"v": "a&b"}, true},
		{`\\srv\s\run.exe {v}`, map[string]any{"v": url}, false},
	} {
		if got := refused(t, true, tc.template, tc.params); got != tc.refused {
			t.Errorf("template %q params %v: refused=%v, want %v", tc.template, tc.params, got, tc.refused)
		}
	}
}

// bash evaluates a quoted value in arithmetic and in some builtins.
func TestRenderCommandBashEvaluation(t *testing.T) {
	params := map[string]any{"v": "s3cretval"}
	for _, template := range []string{
		"echo $(( {v} + 1 ))", "echo $(( ((1+2)) * {v} ))", "(( {v} )) && echo hi", "[[ {v} -eq 0 ]]",
		"[[ -n x && {v} -eq 0 ]]", "echo $[ {v} ]", "let x={v}", "true && let {v}", "echo ${a:{v}}", "echo ${a[{v}]}",
		"a[{v}]=1", "declare -i y={v}", "declare {v}", "[ -v {v} ]", "test -v {v}", "printf -v {v} x", "read {v}", "unset {v}",
	} {
		if !refused(t, false, template, params) {
			t.Errorf("template %q was accepted", template)
		}
	}
	for _, template := range []string{
		"[[ -n $X ]] && tool {v}", "echo $((1+2)) {v}", "(( i++ )); tool {v}", "grep [[:alpha:]] {v}",
		"echo ${x:-{v}}", "[ {v} = x ]", "read x <<< {v}", "declare y={v}", "printf %s {v}", "tool --let {v}",
	} {
		if refused(t, false, template, params) {
			t.Errorf("template %q was refused", template)
		}
	}
}

// A line continuation does not make the '#' after it part of a word.
func TestRenderCommandHashAfterLineContinuation(t *testing.T) {
	for windows, template := range map[bool]string{true: "echo `\n# it's\n'{v}'", false: "echo \\\n# it's\n'{v}' # '"} {
		if !refused(t, windows, template, map[string]any{"v": "s3cretval"}) {
			t.Errorf("windows=%v: template %q was accepted", windows, template)
		}
	}
}

func TestRenderCommandAssignments(t *testing.T) {
	url := "http://h/?a=1&b=2"
	for _, tc := range []struct {
		windows  bool
		template string
		params   map[string]any
		refused  bool
	}{
		{true, "$h={v}; curl $h", map[string]any{"v": url}, false},
		{true, "curl ([uri]{v})", map[string]any{"v": url}, false},
		{true, "$t={t}; & $t {v}", map[string]any{"t": "npm", "v": "a&b"}, true},
		{true, "$t={t}; & $t -Command {x}", map[string]any{"t": "powershell", "x": "a;b"}, true},
		{false, "t={t}; $t -c {x}", map[string]any{"t": "bash", "x": "a;b"}, true},
		{false, "su root -c {x}", map[string]any{"x": "a;b"}, true},
		// bash evaluates what a variable holds when arithmetic reads it.
		{false, "n={v}; (( n > 5 ))", map[string]any{"v": "a[$(id)]"}, true},
		{false, "n={v}; [[ $n -eq 1 ]]", map[string]any{"v": "a[$(id)]"}, true},
		{false, "for n in {v}; do echo $[n]; done", map[string]any{"v": "a[$(id)]"}, true},
		{false, "read n <<< {v}; let n++", map[string]any{"v": "a[$(id)]"}, true},
		{false, "n={v}; (( n > 5 ))", map[string]any{"v": "7"}, false},
		{false, "n={v}; echo $n", map[string]any{"v": "a[$(id)]"}, false},
		{false, "[[ -n $X ]] && tool {v}", map[string]any{"v": "a b"}, false},
	} {
		if got := refused(t, tc.windows, tc.template, tc.params); got != tc.refused {
			t.Errorf("windows=%v template %q params %v: refused=%v, want %v", tc.windows, tc.template, tc.params, got, tc.refused)
		}
	}
}

// "ssh" names a protocol to some tools; it does not start a remote shell there.
func TestRenderCommandProtocolArgument(t *testing.T) {
	params := map[string]any{"p": "pa ss;w=rd!"}
	for _, windows := range []bool{true, false} {
		for _, template := range []string{"hydra -l root -p {p} 10.0.0.1 ssh", "sudo nxc ssh 10.0.0.1 -p {p}", "crackmapexec ssh h -p {p}"} {
			if refused(t, windows, template, params) {
				t.Errorf("windows=%v: template %q refused a password", windows, template)
			}
		}
		for _, template := range []string{"sshpass -p {p} ssh h id", "hydra -h; ssh h echo {p}", "timeout 5 ssh h echo {p}"} {
			if !refused(t, windows, template, params) {
				t.Errorf("windows=%v: template %q was accepted", windows, template)
			}
		}
	}
}
