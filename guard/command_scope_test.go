package guard

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

// A command tool needs a rule, a model verdict or a person, even when the saved
// interception list leaves it out.
func TestCommandToolsNeedAVerdictWhenUnticked(t *testing.T) {
	d := gateDB(t)
	calls := []struct{ tool, input string }{
		{"Bash", `{"command":"echo"}`},
		{"shell_open", `{"command":"echo"}`},
		{"shell_send", `{"text":"echo"}`},
		{"Monitor", `{"command":"echo"}`},
		{"ExecuteExtraTool", wrapped("Bash", `{"command":"echo"}`)},
	}
	settings := map[string]string{"llm_judge_enabled": "false", "intercept_enabled_tools": `[]`,
		"llm_judge_ask_timeout_seconds": "1"}
	g, ic := newGate(t, d, settings)
	for _, c := range calls {
		if held, blocked := gateCall(t, d, g, ic, c.tool, c.input, noAnswer); !held || !blocked {
			t.Errorf("%s without judge: held=%v blocked=%v, want both true", c.tool, held, blocked)
		}
	}

	settings["llm_judge_enabled"] = "true"
	g, ic = newGate(t, d, settings)
	judged := 0
	ic.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
		judged++
		return intercept.Decision{Action: "allow"}, nil
	})
	for _, c := range calls {
		if held, blocked := gateCall(t, d, g, ic, c.tool, c.input, noAnswer); held || blocked {
			t.Errorf("%s with judge: held=%v blocked=%v, want neither", c.tool, held, blocked)
		}
	}
	if judged != len(calls) {
		t.Errorf("the judge was asked %d times, want %d", judged, len(calls))
	}
}
