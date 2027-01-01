package guard

import "testing"

// These tools send requests to a target, including ones that change data. They
// need a verdict even when a saved tool list leaves them out.
func TestActiveHTTPToolsNeedAVerdict(t *testing.T) {
	d := gateDB(t)
	settings := map[string]string{"intercept_enabled_tools": `["Write"]`, "llm_judge_enabled": "false"}
	for _, tool := range []string{"race_http", "verify_graphql"} {
		g, ic := newGate(t, d, settings)
		input := `{"url":"https://target.example/transfer"}`
		if held, blocked := gateCall(t, d, g, ic, tool, input, approve); !held || blocked {
			t.Errorf("%s approved: held=%v blocked=%v", tool, held, blocked)
		}
		if held, blocked := gateCall(t, d, g, ic, tool, input, reject); !held || !blocked {
			t.Errorf("%s rejected: held=%v blocked=%v", tool, held, blocked)
		}
	}
	// Offline tools stay free.
	g, ic := newGate(t, d, settings)
	if held, blocked := gateCall(t, d, g, ic, "verify_jwt", `{"token":"a.b.c"}`, noAnswer); held || blocked {
		t.Errorf("verify_jwt: held=%v blocked=%v", held, blocked)
	}
}
