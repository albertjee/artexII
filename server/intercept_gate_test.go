package server

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/toolguard"
	actool "github.com/Autumn-27/norma/tool"
)

func interceptGateDB(t *testing.T) *db.DB {
	t.Helper()
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated ARTEX_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	return pg
}

func TestPlannerMainAgentGuardWired(t *testing.T) {
	pg := interceptGateDB(t)
	m := &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}, interceptor: intercept.New(pg)}
	s := &Server{ctx: t.Context(), m: m, engine: NewEngine(m), taskAgents: map[string]*taskAgentBundle{}}
	task := &Task{ID: "1", Guard: guard.NewWithInterceptor(m.interceptor)}
	bundle := s.agentsForTask(task)
	if bundle.pl.Guard() != task.Guard {
		t.Error("planner has no approval gate")
	}
	if bundle.main.Guard() != task.Guard {
		t.Error("main agent has no approval gate")
	}
}

// executedCommand renders a command tool the way a real call does: schema
// defaults are injected, then the template is filled in. Nothing is run.
func executedCommand(t *testing.T, template, schema, input string) (string, error) {
	t.Helper()
	var params map[string]any
	probe := actool.Build(actool.Spec{Name: "probe", Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
		return actool.Text(""), json.Unmarshal(in, &params)
	}})
	if _, err := agent.DecorateTool(probe, "", ensureSchema(json.RawMessage(schema))).Call(t.Context(), json.RawMessage(input), nil); err != nil {
		t.Fatal(err)
	}
	return toolguard.RenderCommand(template, params)
}

func TestInterceptReviewRendersTheExecutedCommand(t *testing.T) {
	pg := interceptGateDB(t)
	const template = "run {a} {n} {b} {list} {missing}"
	const schema = `{"type":"object","properties":{"a":{"type":"string","default":"d'f"},"n":{"type":"number","default":7},"b":{"type":"boolean","default":true},"list":{"type":"array"}}}`
	const key = "gate_parity"
	_ = pg.DeleteCustomTool(key)
	if err := pg.CreateCustomTool(&db.Tool{Key: key, Kind: "command", Enabled: true,
		Exec: json.RawMessage(`{"command":"run {a} {n} {b} {list} {missing}"}`), Schema: json.RawMessage(schema)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteCustomTool(key) })
	ic := intercept.New(pg)
	for _, input := range []string{
		`{}`, `{"a":"","n":null}`, `{"a":"it's","n":3,"b":false}`, `{"n":1.5,"list":[1,"two"]}`,
		`{"n":12345678901,"a":"x y; z","list":{"k":"v"}}`, `{"a":null}`,
	} {
		want, wantErr := executedCommand(t, template, schema, input)
		reviewed, err := ic.ReviewArguments(key, []byte(input))
		if wantErr != nil {
			// What the executor refuses, the gate refuses for the same reason.
			if err == nil || err.Error() != wantErr.Error() {
				t.Errorf("input %s: review error %v, execution error %v", input, err, wantErr)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			CustomTool struct {
				Rendered string `json:"rendered_command"`
			} `json:"custom_tool"`
		}
		if err := json.Unmarshal(reviewed, &doc); err != nil {
			t.Fatal(err)
		}
		if doc.CustomTool.Rendered != want {
			t.Errorf("input %s\n reviewed %q\n executed %q", input, doc.CustomTool.Rendered, want)
		}
	}
}
