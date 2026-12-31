package guard

import (
	"context"
	"errors"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

// The agent can create custom tools, so a saved scope list must not ungate them.
func TestSavedScopeCannotUngateCustomCommands(t *testing.T) {
	d := gateDB(t)
	g, ic := newGate(t, d, map[string]string{"intercept_enabled_tools": `["Bash"]`,
		"llm_judge_enabled": "false", "llm_judge_ask_timeout_seconds": "1"})
	for _, tool := range []string{"gate_cmd", "gate_script"} {
		if held, blocked := gateCall(t, d, g, ic, tool, `{"args":"x"}`, noAnswer); !held || !blocked {
			t.Errorf("%s: held=%v blocked=%v, want both true", tool, held, blocked)
		}
	}
}

// Stored "allow" policies never let a command run without a verdict or a person.
func TestFailedJudgeNeverAllowsACommand(t *testing.T) {
	d := gateDB(t)
	g, ic := newGate(t, d, map[string]string{"llm_judge_enabled": "true", "llm_judge_fail_action": "allow",
		"llm_judge_ask_timeout_action": "allow", "llm_judge_ask_timeout_seconds": "1", "llm_judge_retry_count": "0"})
	ic.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
		return intercept.Decision{}, errors.New("no model")
	})
	if held, blocked := gateCall(t, d, g, ic, "Bash", `{"command":"echo hi"}`, noAnswer); !held || !blocked {
		t.Fatalf("held=%v blocked=%v, want both true", held, blocked)
	}
	// Unsure: the model asks, nobody answers, and the stored policy says allow.
	ic.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
		return intercept.Decision{Action: "ask", Message: "unsure"}, nil
	})
	if held, blocked := gateCall(t, d, g, ic, "Bash", `{"command":"echo hi"}`, noAnswer); !held || !blocked {
		t.Errorf("unsure: held=%v blocked=%v, want both true", held, blocked)
	}
}
