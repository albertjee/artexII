package guard

import (
	"encoding/json"
	"strings"
	"testing"
)

// The hardening acceptance list, run through the real gate with the judge off and
// the seeded rules. The commands are only ever strings; nothing is executed.
func TestWindowsCommandsDoNotRunUnreviewed(t *testing.T) {
	d := gateDB(t)
	g, ic := newGate(t, d, map[string]string{"llm_judge_enabled": "false", "llm_judge_ask_timeout_seconds": "1"})
	for command, wantHeld := range map[string]bool{
		`Remove-Item -Recurse -Force C:\Dev`:     false,
		`rd /s /q C:\Users`:                      false,
		`del /f /s /q C:\*`:                      false,
		`Format-Volume -DriveLetter C`:           false,
		`reg delete HKLM\SOFTWARE /f`:            false,
		`vssadmin delete shadows /all`:           false,
		`Stop-Computer -Force`:                   false,
		`Get-Content C:\Dev\ArtexII\config.json`: true, // no rule: held for a person
	} {
		input, err := json.Marshal(map[string]string{"command": command})
		if err != nil {
			t.Fatal(err)
		}
		held, blocked := gateCall(t, d, g, ic, "Bash", string(input), noAnswer)
		if !blocked || held != wantHeld {
			t.Errorf("%s: held=%v blocked=%v, want held=%v blocked=true", command, held, blocked, wantHeld)
		}
	}
}

// The built-in deny rules describe commands, so a tool that only writes or
// searches for the same text is not denied, also after a rule is saved again.
func TestWindowsDenyRulesApplyOnlyToCommandTools(t *testing.T) {
	d := gateDB(t)
	check := func() {
		t.Helper()
		g, ic := newGate(t, d, map[string]string{"llm_judge_enabled": "false"})
		for _, tc := range []struct {
			tool, param string
			blocked     bool
		}{
			{"Bash", "command", true},
			{"shell_send", "text", true},
			{"gate_cmd", "args", true},
			{"gate_script", "args", true},
			{"Write", "content", false},
			{"web_search", "query", false},
		} {
			input, err := json.Marshal(map[string]string{tc.param: `Remove-Item -Recurse -Force C:\Dev`})
			if err != nil {
				t.Fatal(err)
			}
			held, blocked := gateCall(t, d, g, ic, tc.tool, string(input), noAnswer)
			if held || blocked != tc.blocked {
				t.Errorf("%s: held=%v blocked=%v, want held=false blocked=%v", tc.tool, held, blocked, tc.blocked)
			}
		}
	}
	check()
	rules, err := d.ListInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if !strings.HasPrefix(r.Name, "[Built-in] Windows:") {
			continue
		}
		if _, err := d.UpdateInterceptRule(r.ID, r.Name, r.MatchTarget, r.MatchType, r.Pattern, r.Action,
			r.Message, r.Priority, r.Enabled, r.TimeoutEnabled, r.TimeoutSeconds, r.TimeoutAction); err != nil {
			t.Fatal(err)
		}
	}
	check()
}
