package guard

import (
	"strings"
	"testing"
)

// Credentials written into a custom tool's code, URL or body do not reach the
// judge or the approval record; what the tool does and its parameters do.
func TestCustomDefinitionCredentialsAreMasked(t *testing.T) {
	d := gateDB(t)
	addExecTool(t, d, "gate_cred_code", "script",
		`{"code":"password = 'CONFIGURED-Xq7Lm2Vt9Kp4'\nremove_everything('/srv/data')"}`, `{}`)
	addExecTool(t, d, "gate_cred_web", "http",
		`{"method":"post","url":"https://bob:CONFIGURED-URL@example.test/{path}?api_key=CONFIGURED-QUERY",
		"body":"{\"client_secret\":\"CONFIGURED-BODY\",\"sql\":\"wipe every account\",\"q\":\"{path}\"}"}`,
		`{"type":"object","properties":{"path":{"type":"string"}}}`)
	g, ic := newGate(t, d, map[string]string{"llm_judge_enabled": "false", "llm_judge_ask_timeout_seconds": "1"})
	for tool, wants := range map[string][]string{
		"gate_cred_code": {"remove_everything('/srv/data')", "password = '***'"},
		"gate_cred_web": {"https://***@example.test/a%20b?api_key=***", "wipe every account",
			`\"client_secret\":\"***\"`, `"path": "a b"`},
	} {
		if held, blocked := gateCall(t, d, g, ic, tool, `{"path":"a b"}`, noAnswer); !held || !blocked {
			t.Fatalf("%s: held=%v blocked=%v, want both true", tool, held, blocked)
		}
		_, input := latestApproval(t, d)
		for _, want := range wants {
			if !strings.Contains(input, want) {
				t.Errorf("%s: approval lacks %q: %s", tool, want, input)
			}
		}
		if strings.Contains(input, "CONFIGURED") {
			t.Errorf("%s: approval contains a configured credential: %s", tool, input)
		}
	}
}
