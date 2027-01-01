package guard

import (
	"strings"
	"testing"
)

// Rules read the call as it will run; only the judge and the stored approval
// get the credentials masked.
func TestRulesMatchTheUnmaskedCustomCall(t *testing.T) {
	d := gateDB(t)
	addExecTool(t, d, "gate_rule_web", "http",
		`{"method":"post","url":"https://example.test/x","body":"{\"password\":\"gate_backups2024\"}"}`, `{}`)
	if _, err := d.CreateInterceptRule("keep backups", "tool_input", "string", "gate_backups2024", "deny",
		"gate test rule", 500, true, false, 0, "deny"); err != nil {
		t.Fatal(err)
	}
	g, ic := newGate(t, d, map[string]string{"llm_judge_enabled": "false", "llm_judge_ask_timeout_seconds": "1"})
	held, blocked := gateCall(t, d, g, ic, "gate_rule_web", `{}`, noAnswer)
	if held || !blocked {
		t.Fatalf("held=%v blocked=%v, want the rule to deny", held, blocked)
	}
	if status, input := latestApproval(t, d); status != "denied" || strings.Contains(input, "gate_backups2024") {
		t.Errorf("status %q, record %s", status, input)
	}
}

// A new or changed definition is reviewed and stored with its credentials
// masked, and what it does stays readable.
func TestCustomToolChangesAreStoredMasked(t *testing.T) {
	d := gateDB(t)
	token := "gh" + "p_" + strings.Repeat("a1B2", 9)
	g, ic := newGate(t, d, map[string]string{"llm_judge_enabled": "false", "llm_judge_ask_timeout_seconds": "1"})
	definition := `{"key":"gate_new","kind":"http","exec":{"method":"post",
		"url":"https://bob:CONFIGURED-URL@example.test/{path}?api_key=CONFIGURED-QUERY",
		"body":"{\"client_secret\":\"CONFIGURED-BODY\",\"sql\":\"wipe every account\"}",
		"headers":{"Authorization":"Bearer CONFIGURED-HEADER","X-Api-Key":"{key}","X-Note":"keep me"},
		"proxy":"http://u:CONFIGURED-PROXY@proxy.test:8080"},
		"schema":{"type":"object","properties":{"path":{"type":"string","default":"reports"},
		"api_key":{"type":"string","default":"CONFIGURED-Xq7Lm2Vt9Kp4"}}}}`
	code := `{"key":"gate_new","kind":"command","exec":{"command":"deploy ` + token + `","code":"remove_everything('backups2024'); k='` + token + `'"}}`
	for _, tc := range []struct {
		tool, input string
		wants       []string
	}{
		{"create_custom_tool", definition, []string{"wipe every account", "***@example.test/{path}", "Bearer ***",
			"{key}", "keep me", "***@proxy.test:8080", "reports"}},
		{"update_custom_tool", code, []string{"remove_everything('backups2024')", "deploy ***"}},
		{"ExecuteExtraTool", wrapped("create_custom_tool", code), []string{"remove_everything('backups2024')"}},
	} {
		if held, blocked := gateCall(t, d, g, ic, tc.tool, tc.input, noAnswer); !held || !blocked {
			t.Fatalf("%s: held=%v blocked=%v, want both true", tc.tool, held, blocked)
		}
		_, input := latestApproval(t, d)
		for _, want := range tc.wants {
			if !strings.Contains(input, want) {
				t.Errorf("%s: approval lacks %q: %s", tc.tool, want, input)
			}
		}
		if strings.Contains(input, "CONFIGURED") || strings.Contains(input, token) {
			t.Errorf("%s: approval contains a configured credential: %s", tc.tool, input)
		}
	}
}
