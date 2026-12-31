package db

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// windowsRuleActions returns the actions of the Windows rules that match cmd,
// tried the way the interceptor does it: the raw JSON tool input, then the
// decoded string.
func windowsRuleActions(t *testing.T, cmd string) []string {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"command": cmd})
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, r := range windowsInterceptRules {
		re := regexp.MustCompile(r.pattern)
		if re.Match(raw) || re.MatchString(cmd) {
			actions = append(actions, r.action)
		}
	}
	return actions
}

// scriptForms is the command alone, on a later line of a script and after
// another command on the same line.
func scriptForms(cmd string) []string {
	return []string{cmd, "$x = 1\n" + cmd, "$x = 1\r\n" + cmd + "\r\nWrite-Host ok", "cd C:\\new; " + cmd}
}

var windowsMustMatch = map[string][]string{
	"deny": {
		`Shutdown /s /t 0`,
		`shutdown.exe -r`,
		`Remove-Partition -DiskNumber 0 -PartitionNumber 1`,
		`Get-CimInstance Win32_ShadowCopy | Remove-CimInstance`,
		// PowerShell continues a line with a backtick.
		"Remove-Item C:\\Dev `\n  -Recurse -Force",
		"Remove-Item C:\\Dev `\r\n  -Recurse -Force",
		// Required by the brief.
		`Remove-Item -Recurse -Force C:\Dev`,
		`rd /s /q C:\Users`,
		`del /f /s /q C:\*`,
		`Format-Volume -DriveLetter C`,
		`reg delete HKLM\SOFTWARE /f`,
		`vssadmin delete shadows /all`,
		`Stop-Computer -Force`,
		// Variants.
		`Remove-Item C:\new\users -Recurse`,
		`Remove-Item -Path "C:\Program Files\x" -rec -fo`,
		`ri -r C:\temp\x`,
		`rm -r -fo .\node_modules`,
		`erase /q/s C:\data\*.log`,
		`rmdir/s/q C:\data`,
		`cmd /c "rd /s /q C:\data"`,
		`format C: /fs:ntfs /q`,
		`format.com /q D:`,
		`echo list disk | diskpart`,
		`Clear-Disk -Number 0 -RemoveData`,
		`reg.exe delete HKCU\Software\x /f`,
		`Remove-Item HKLM:\SOFTWARE\Vendor`,
		`Remove-Item -Path "HKCU:\Software\x" -Force`,
		`wmic shadowcopy delete`,
		`wbadmin delete catalog -quiet`,
		`Restart-Computer`,
	},
	"ask": {
		`sc stop WinDefend`,
		`net stop WinDefend`,
		`Restart-Service Spooler`,
		`Enable-NetFirewallRule -Name x`,
		"powershell -NoP `\n  -enc SQBFAFgA",
		`net user backdoor P4ss /add`,
		`net.exe localgroup Administrators backdoor /add`,
		`net user olduser /delete`,
		`New-LocalUser -Name x -NoPassword`,
		`Add-LocalGroupMember -Group Administrators -Member x`,
		`Remove-LocalUser x`,
		`sc delete Spooler`,
		`sc.exe create evil binPath= C:\x.exe`,
		`sc \\host1 config Spooler start= disabled`,
		`Stop-Service -Name WinDefend -Force`,
		`Remove-Service x`,
		`netsh advfirewall set allprofiles state off`,
		`Set-NetFirewallProfile -All -Enabled False`,
		`New-NetFirewallRule -DisplayName x -Action Allow`,
		`Remove-NetFirewallRule -DisplayName x`,
		`powershell -EncodedCommand SQBFAFgA`,
		`powershell.exe -NoP -W Hidden -enc SQBFAFgA`,
		`pwsh -ec SQBFAFgA`,
		`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe /e SQBFAFgA`,
		`& "C:\Program Files\PowerShell\7\pwsh.exe" -en SQBFAFgA`,
	},
}

var windowsBenign = []string{
	"Remove-Item .\\out.txt `\n  -Force\nGet-ChildItem -Recurse",
	// Required by the brief.
	`Get-ChildItem -Recurse`,
	`Format-Table`,
	`curl http://t/api?format=json`,
	`reg query HKLM\SOFTWARE`,
	`Get-Service`,
	`netsh interface show interface`,
	`Remove-Item .\out.txt`,
	`nmap -sV -p- host`,
	`curl -s -D - http://t/`,
	// Near misses.
	`Remove-Item .\out.txt; Get-ChildItem -Recurse`,
	"Remove-Item .\\out.txt\nGet-ChildItem -Recurse",
	`rm out.txt && grep -r needle .`,
	`del .\src\a.txt`,
	`dir /s C:\temp`,
	`docker run --rm -r x`,
	`curl http://t/del -r 0-10`,
	`git log --format=%H`,
	`ffmpeg -format d: x`,
	`Get-Item HKLM:\SOFTWARE`,
	`net user`,
	`net localgroup Administrators`,
	`sc query Spooler`,
	`sc .\config.txt hello`,
	`nmap -sC config.example.com`,
	`Get-NetFirewallRule`,
	`powershell -ExecutionPolicy Bypass -File .\x.ps1`,
	`powershell -ep bypass -Command "grep -e foo x"`,
	`grep -e foo file`,
	`vssadmin list shadows`,
	`Get-Volume`,
}

func TestWindowsInterceptRulesMatch(t *testing.T) {
	for action, cmds := range windowsMustMatch {
		for _, cmd := range cmds {
			for _, s := range scriptForms(cmd) {
				if got := windowsRuleActions(t, s); !slices.Contains(got, action) {
					t.Errorf("%q: matched %v, want %s", s, got, action)
				}
			}
		}
	}
}

func TestWindowsInterceptRulesAllowBenign(t *testing.T) {
	for _, cmd := range windowsBenign {
		for _, s := range scriptForms(cmd) {
			if got := windowsRuleActions(t, s); len(got) != 0 {
				t.Errorf("%q: false positive %v", s, got)
			}
		}
	}
}

// The rules arrive with the normal startup, once. A rule the operator edited or
// deleted is neither overwritten nor created again by the next start.
func TestWindowsInterceptRulesSeededOnce(t *testing.T) {
	const flag = "intercept_default_rules_windows_v1"
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if len(windowsInterceptRules) < 2 {
		t.Fatal("no Windows rules defined")
	}
	if v, _, _ := d.GetSetting(flag); v != "done" {
		t.Fatalf("%s = %q after Open, want done", flag, v)
	}
	for _, r := range windowsInterceptRules {
		var action, timeoutAction string
		var timeoutEnabled, commandOnly bool
		var timeoutSeconds int
		if err := d.QueryRow(`SELECT action, timeout_enabled, timeout_seconds, timeout_action, command_only
FROM intercept_rules WHERE name = $1`, r.name).Scan(&action, &timeoutEnabled, &timeoutSeconds, &timeoutAction, &commandOnly); err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
		if !commandOnly || !strings.HasSuffix(r.name, commandToolsSuffix) {
			t.Errorf("%s: command_only=%v", r.name, commandOnly)
		}
		if action != r.action || timeoutEnabled != (r.action == "ask") {
			t.Errorf("%s: action=%s timeout_enabled=%v", r.name, action, timeoutEnabled)
		}
		if r.action == "ask" && (timeoutSeconds != 300 || timeoutAction != "deny") {
			t.Errorf("%s: timeout %ds/%s, want 300s/deny", r.name, timeoutSeconds, timeoutAction)
		}
	}
	checkOperatorChangesSurviveRestart(t, d, flag)
}

// A database seeded before the approval rules were limited to command tools is
// updated once. A rule the operator changed or deleted is left alone.
func TestWindowsAskRulesLimitedToCommandTools(t *testing.T) {
	const flag = "intercept_windows_ask_command_only_v1"
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := d.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	var asks []interceptSeedRule
	for _, r := range windowsInterceptRules {
		if r.action == "ask" {
			asks = append(asks, r)
		}
	}
	if len(asks) != 4 {
		t.Fatalf("%d Windows ask rules, want 4", len(asks))
	}
	oldName := func(r interceptSeedRule) string { return strings.TrimSuffix(r.name, commandToolsSuffix) }
	remove := func() {
		for _, r := range windowsInterceptRules {
			exec(`DELETE FROM intercept_rules WHERE name IN ($1, $2)`, r.name, oldName(r))
		}
		exec(`DELETE FROM settings WHERE key = $1`, flag)
	}
	t.Cleanup(func() {
		remove()
		exec(`DELETE FROM settings WHERE key = 'intercept_default_rules_windows_v1'`)
		if err := d.seedBuiltins(); err != nil {
			t.Error(err)
		}
	})
	// The state the earlier version seeded: old names, not limited to commands.
	remove()
	for _, r := range asks {
		exec(`INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, command_only)
VALUES ($1, true, 70, 'tool_input', 'regex', $2, 'ask', false)`, oldName(r), r.pattern)
	}
	exec(`UPDATE intercept_rules SET enabled = false WHERE name = $1`, oldName(asks[0]))
	exec(`UPDATE intercept_rules SET pattern = 'x' WHERE name = $1`, oldName(asks[1]))
	exec(`UPDATE intercept_rules SET action = 'deny' WHERE name = $1`, oldName(asks[2]))
	exec(`UPDATE intercept_rules SET name = 'operator renamed Windows rule' WHERE name = $1`, oldName(asks[3]))
	t.Cleanup(func() { exec(`DELETE FROM intercept_rules WHERE name = 'operator renamed Windows rule'`) })
	if err := d.seedBuiltins(); err != nil {
		t.Fatal(err)
	}

	check := func(name string, wantRows int, wantCommandOnly bool) {
		t.Helper()
		var rows, commandOnly int
		if err := d.QueryRow(`SELECT count(*), count(*) FILTER (WHERE command_only) FROM intercept_rules WHERE name = $1`,
			name).Scan(&rows, &commandOnly); err != nil {
			t.Fatal(err)
		}
		want := 0
		if wantCommandOnly {
			want = wantRows
		}
		if rows != wantRows || commandOnly != want {
			t.Errorf("%s: rows=%d command_only=%d, want %d and %d", name, rows, commandOnly, wantRows, want)
		}
	}
	check(asks[0].name, 1, true) // disabled, but otherwise as shipped
	check(oldName(asks[0]), 0, false)
	check(oldName(asks[1]), 1, false)
	check(oldName(asks[2]), 1, false)
	check("operator renamed Windows rule", 1, false)
	check(asks[3].name, 0, false)
	var enabled bool
	if err := d.QueryRow(`SELECT enabled FROM intercept_rules WHERE name = $1`, asks[0].name).Scan(&enabled); err != nil || enabled {
		t.Errorf("a disabled rule must stay disabled: enabled=%v err=%v", enabled, err)
	}
	if v, _, _ := d.GetSetting(flag); v != "done" {
		t.Errorf("%s = %q, want done", flag, v)
	}
}

func checkOperatorChangesSurviveRestart(t *testing.T, d *DB, flag string) {
	t.Helper()
	edited, deleted := windowsInterceptRules[0].name, windowsInterceptRules[1].name
	const renamed = "operator edited Windows rule"
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := d.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		exec(`DELETE FROM intercept_rules WHERE name = $1`, renamed)
		exec(`DELETE FROM settings WHERE key = $1`, flag)
		if err := d.seedWindowsInterceptRules(); err != nil {
			t.Error(err)
		}
	})
	exec(`UPDATE intercept_rules SET name = $2, pattern = 'x', enabled = false WHERE name = $1`, edited, renamed)
	exec(`DELETE FROM intercept_rules WHERE name = $1`, deleted)
	if err := d.seedBuiltins(); err != nil {
		t.Fatal(err)
	}
	var back, kept int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name IN ($1, $2)`, edited, deleted).Scan(&back); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name = $1 AND pattern = 'x' AND NOT enabled`, renamed).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	if back != 0 || kept != 1 {
		t.Errorf("after restart: restored=%d edited-kept=%d, want 0 and 1", back, kept)
	}
}
