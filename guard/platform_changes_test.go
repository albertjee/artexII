package guard

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

// Changes to servers, tools, skills and the shared asset library outlive the
// session, so only a person approves them: not the judge, not a saved tool list, not an "allow on timeout" setting.
func TestPlatformChangesNeedAPerson(t *testing.T) {
	d := gateDB(t)
	settings := map[string]string{"llm_judge_enabled": "true", "intercept_enabled_tools": `[]`,
		"llm_judge_ask_timeout_seconds": "1", "llm_judge_ask_timeout_action": "allow"}
	const input = `{"name":"x","transport":"stdio","command":"echo"}`
	judged := 0
	gate := func() (*Guard, *intercept.Interceptor) {
		g, ic := newGate(t, d, settings)
		ic.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
			judged++
			return intercept.Decision{Action: "allow"}, nil
		})
		return g, ic
	}
	g, ic := gate()
	for _, tool := range []string{"create_mcp", "update_mcp", "create_custom_tool", "update_custom_tool",
		"create_skill", "update_skill_file", "delete_assets_by_host"} {
		if held, blocked := gateCall(t, d, g, ic, tool, input, noAnswer); !held || !blocked {
			t.Errorf("%s: held=%v blocked=%v, want both true", tool, held, blocked)
		}
	}
	if held, blocked := gateCall(t, d, g, ic, "ExecuteExtraTool", wrapped("create_mcp", input), noAnswer); !held || !blocked {
		t.Errorf("deferred create_mcp: held=%v blocked=%v, want both true", held, blocked)
	}
	if held, blocked := gateCall(t, d, g, ic, "create_mcp", input, approve); !held || blocked {
		t.Errorf("approved create_mcp: held=%v blocked=%v, want held and allowed", held, blocked)
	}
	if judged != 0 {
		t.Errorf("the judge was asked %d times", judged)
	}

	rule, err := d.CreateInterceptRule("trusted tool edits", "tool_name", "regex", "^update_custom_tool$",
		"allow", "", 200, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })
	g, ic = gate()
	if held, blocked := gateCall(t, d, g, ic, "update_custom_tool", input, noAnswer); held || blocked {
		t.Errorf("allow rule: held=%v blocked=%v, want neither", held, blocked)
	}
}
