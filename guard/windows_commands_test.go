package guard

import (
	"encoding/json"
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
