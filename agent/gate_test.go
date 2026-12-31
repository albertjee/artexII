package agent

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
)

// gateRun records what one agent session showed while a probe command was gated.
type gateRun struct {
	mu     sync.Mutex
	result string
	cards  []string // Worker of each intercept_request activity
}

// bashProbe is a model that calls Bash once and then stops.
func bashProbe(command string) llm.Provider {
	turn := 0
	return captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		turn++
		events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
		if turn == 1 {
			events = []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "probe-call", ToolName: "Bash"},
				{Type: llm.SEToolInputJSON, Text: fmt.Sprintf(`{"command":%q}`, command)},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		}
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}}
}

type gatedSession func(t *testing.T, prov llm.Provider, g *guard.Guard, ts *db.ExplorationStore, taskID int64, emit func(db.Activity)) error

var gatedSessions = map[string]gatedSession{
	"planner": func(t *testing.T, prov llm.Provider, g *guard.Guard, ts *db.ExplorationStore, taskID int64, emit func(db.Activity)) error {
		p := NewPlanner(prov, "test-model", t.TempDir(), nil, 0, 3)
		p.SetGuard(g)
		_, _, err := p.Plan(t.Context(), taskID, nil, ts, "probe goal", nil, emit)
		return err
	},
	"mainagent": func(t *testing.T, prov llm.Provider, g *guard.Guard, ts *db.ExplorationStore, taskID int64, emit func(db.Activity)) error {
		m := NewMainAgent(prov, "test-model", t.TempDir(), nil, 0, 3)
		m.SetGuard(g)
		_, err := m.Chat(t.Context(), taskID, 0, nil, ts, "probe goal", "run the probe", emit, nil, nil, nil, nil)
		return err
	},
}

// gateProbeDB prepares a deny rule for a harmless marker and turns the judge off.
func gateProbeDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	reset := func() {
		_, _ = d.Exec(`DELETE FROM settings WHERE key LIKE 'llm_judge_%' OR key='intercept_enabled_tools'`)
	}
	reset()
	t.Cleanup(reset)
	for key, value := range map[string]string{"llm_judge_enabled": "false", "llm_judge_ask_timeout_seconds": "20"} {
		if err := d.SetSetting(key, value); err != nil {
			t.Fatal(err)
		}
	}
	rule, err := d.CreateInterceptRule("gate probe deny", "tool_input", "string", "gate_probe_deny", "deny",
		"blocked by the probe rule", 1000, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })
	return d
}

// The probes are plain echo commands: the arithmetic expands only if the shell
// really ran them, so "_42" in a result proves execution.
func TestPlannerAndMainAgentSessionsAreGated(t *testing.T) {
	d := gateProbeDB(t)
	for name, session := range gatedSessions {
		for _, tc := range []struct {
			label, marker, status string
			approve, held, runs   bool
		}{
			{"deny_rule", "gate_probe_deny", "denied", false, false, false},
			{"approval_rejected", "gate_probe_held", "denied", false, true, false},
			{"approval_granted", "gate_probe_held", "allowed", true, true, true},
		} {
			t.Run(name+"/"+tc.label, func(t *testing.T) {
				expID, err := d.CreateExploration("probe", "probe goal")
				if err != nil {
					t.Fatal(err)
				}
				taskID := strconv.FormatInt(expID, 10)
				t.Cleanup(func() {
					_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, taskID)
					_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
				})
				ic := intercept.New(d)
				run := &gateRun{}
				emit := func(a db.Activity) {
					run.mu.Lock()
					defer run.mu.Unlock()
					switch a.Kind {
					case "tool_result":
						run.result = a.Detail
					case "intercept_request":
						run.cards = append(run.cards, a.Worker)
						var id int64
						err := d.QueryRow(`SELECT id FROM intercept_pending WHERE task_id=$1 AND status='pending'`, taskID).Scan(&id)
						if err == nil {
							err = ic.Decide(id, tc.approve)
						}
						if err != nil {
							t.Error(err)
						}
					}
				}
				prov := bashProbe("echo " + tc.marker + "_$((40+2))")
				if err := session(t, prov, guard.NewWithInterceptor(ic), d.Exploration(expID), expID, emit); err != nil {
					t.Fatal(err)
				}
				if ran := strings.Contains(run.result, tc.marker+"_42"); ran != tc.runs {
					t.Fatalf("ran=%v want %v: %q", ran, tc.runs, run.result)
				}
				if !tc.runs && !strings.Contains(run.result, "Blocked by hook") {
					t.Fatalf("not blocked by the gate: %q", run.result)
				}
				if tc.held && (len(run.cards) != 1 || run.cards[0] != name) {
					t.Fatalf("approval cards=%v want one from %s", run.cards, name)
				}
				var status, agentName string
				if err := d.QueryRow(`SELECT status, agent_name FROM intercept_pending WHERE task_id=$1`, taskID).Scan(&status, &agentName); err != nil {
					t.Fatalf("no approval record for the task: %v", err)
				}
				if status != tc.status || agentName != name {
					t.Fatalf("record status=%s agent=%s", status, agentName)
				}
			})
		}
	}
}
