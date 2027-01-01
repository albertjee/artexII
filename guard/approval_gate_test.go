package guard

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// gateDB creates a throwaway database next to the one named by ARTEX_PG_DSN and
// seeds it with one custom tool of each executable kind.
func gateDB(t *testing.T) *db.DB {
	t.Helper()
	base := os.Getenv("ARTEX_PG_DSN")
	if base == "" {
		t.Skip("requires isolated ARTEX_PG_DSN")
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal("ARTEX_PG_DSN is not a URL")
	}
	// Prefixed with the DSN's database name, so the throwaway ones can be told apart.
	name := strings.TrimPrefix(u.Path, "/") + "_gate_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	u.Path = "/" + name
	d, err := db.Open(u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.Close()
		u.Path = "/postgres"
		admin, err := sql.Open("pgx", u.String())
		if err == nil {
			defer admin.Close()
			// FORCE is refused while an autovacuum worker is in the new database.
			for attempt := 0; attempt < 20; attempt++ {
				if _, err = admin.Exec(`DROP DATABASE "` + name + `" WITH (FORCE)`); err == nil {
					break
				}
				time.Sleep(500 * time.Millisecond)
			}
		}
		if err != nil {
			t.Errorf("drop %s: %v", name, err)
		}
	})
	for key, kind := range map[string]string{"gate_cmd": "command", "gate_script": "script", "gate_http": "http"} {
		addTool(t, d, key, kind)
	}
	return d
}

func addTool(t *testing.T, d *db.DB, key, kind string) {
	t.Helper()
	if err := d.CreateCustomTool(&db.Tool{Key: key, Kind: kind, Enabled: true}); err != nil {
		t.Fatal(err)
	}
}

// newGate resets the gate settings, applies the given ones and returns a fresh
// Guard over a fresh Interceptor.
func newGate(t *testing.T, d *db.DB, settings map[string]string) (*Guard, *intercept.Interceptor) {
	t.Helper()
	if _, err := d.Exec(`DELETE FROM settings WHERE key LIKE 'llm_judge_%' OR key='intercept_enabled_tools'`); err != nil {
		t.Fatal(err)
	}
	for key, value := range settings {
		if err := d.SetSetting(key, value); err != nil {
			t.Fatal(err)
		}
	}
	ic := intercept.New(d)
	return NewWithInterceptor(ic), ic
}

type answer int

const (
	noAnswer answer = iota // let the approval time out
	approve
	reject
)

// gateCall runs PreToolUse and answers any approval request it raises.
func gateCall(t *testing.T, d *db.DB, g *Guard, ic *intercept.Interceptor, tool, input string, a answer) (held, blocked bool) {
	t.Helper()
	var last int64
	if err := d.QueryRow(`SELECT COALESCE(MAX(id),0) FROM intercept_pending`).Scan(&last); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	done := make(chan bool, 1)
	go func() {
		b, _, _ := g.Hooks().PreToolUse(ctx, tool, json.RawMessage(input))
		done <- b
	}()
	for {
		select {
		case blocked = <-done:
			return held, blocked
		case <-time.After(10 * time.Millisecond):
		}
		var id int64
		err := d.QueryRow(`SELECT id FROM intercept_pending WHERE id>$1 AND status='pending'`, last).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			continue // the rules table is renamed in the load-error test
		}
		held, last = true, id
		if a != noAnswer {
			if err := ic.Decide(id, a == approve); err != nil {
				t.Error(err)
			}
		}
	}
}

func wrapped(tool, params string) string {
	return `{"tool_name":"` + tool + `","params":` + params + `}`
}

const (
	cmdInput  = `{"command":"echo gate-check"}`
	textInput = `{"text":"echo gate-check"}`
	fileInput = `{"file_path":"gate.txt","content":"x"}`
)

func TestUnjudgedCommandIsHeldForApproval(t *testing.T) {
	d := gateDB(t)
	calls := []struct{ name, tool, input string }{
		{"bash", "Bash", cmdInput},
		{"shell_open", "shell_open", cmdInput},
		{"shell_send", "shell_send", textInput},
		{"custom_command", "gate_cmd", `{}`},
		{"custom_script", "gate_script", `{}`},
		{"monitor", "Monitor", cmdInput},
		{"mcp", "mcp__srv__run", `{}`},
		{"custom_http", "gate_http", `{}`},
		{"deferred_mcp", "ExecuteExtraTool", wrapped("mcp__srv__run", `{}`)},
		{"deferred_bash", "ExecuteExtraTool", wrapped("Bash", cmdInput)},
		{"nested_deferred", "ExecuteExtraTool", wrapped("ExecuteExtraTool", wrapped("gate_cmd", `{}`))},
	}
	for _, c := range calls {
		for _, tc := range []struct {
			name    string
			answer  answer
			seconds string
			blocked bool
		}{{"approved", approve, "30", false}, {"rejected", reject, "30", true}, {"timeout", noAnswer, "1", true}} {
			t.Run(c.name+"/"+tc.name, func(t *testing.T) {
				// ask_timeout_action=allow must not apply to an unjudged command.
				g, ic := newGate(t, d, map[string]string{"llm_judge_enabled": "false",
					"llm_judge_ask_timeout_seconds": tc.seconds, "llm_judge_ask_timeout_action": "allow"})
				held, blocked := gateCall(t, d, g, ic, c.tool, c.input, tc.answer)
				if !held || blocked != tc.blocked {
					t.Fatalf("held=%v blocked=%v, want held and blocked=%v", held, blocked, tc.blocked)
				}
			})
		}
	}
	t.Run("judge_unset_not_wired", func(t *testing.T) {
		g, ic := newGate(t, d, map[string]string{"llm_judge_ask_timeout_seconds": "1"})
		if held, blocked := gateCall(t, d, g, ic, "Bash", cmdInput, noAnswer); !held || !blocked {
			t.Fatalf("held=%v blocked=%v", held, blocked)
		}
	})
}

func TestJudgeScope(t *testing.T) {
	d := gateDB(t)
	for _, tc := range []struct {
		name, setting, tool, input string
		calls                      int
	}{
		{"unset_write", "", "Write", fileInput, 0},
		{"unset_edit", "", "Edit", fileInput, 0},
		{"unset_webfetch", "", "WebFetch", `{"url":"http://example.test"}`, 0},
		{"unset_web_search", "", "web_search", `{"query":"x"}`, 0},
		{"unset_read", "", "Read", fileInput, 0},
		{"unset_bash", "", "Bash", cmdInput, 1},
		{"unset_custom_command", "", "gate_cmd", `{}`, 1},
		{"unset_custom_http", "", "gate_http", `{}`, 1},
		{"unset_mcp", "", "mcp__srv__run", `{}`, 1},
		{"unset_deferred_mcp", "", "ExecuteExtraTool", wrapped("mcp__srv__run", `{}`), 1},
		{"unset_deferred_custom", "", "ExecuteExtraTool", wrapped("gate_http", `{}`), 1},
		{"on_write", "true", "Write", fileInput, 1},
		{"on_mcp", "true", "mcp__srv__run", `{}`, 1},
		{"off_write", "false", "Write", fileInput, 0},
		{"off_mcp", "false", "mcp__srv__run", `{}`, 0},
		{"off_custom_http", "false", "gate_http", `{}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// With the judge off these wait for a person, and nobody answers.
			waits := strings.HasPrefix(tc.name, "off_mcp") || strings.HasPrefix(tc.name, "off_custom")
			settings := map[string]string{"llm_judge_ask_timeout_seconds": "1"}
			if tc.setting != "" {
				settings["llm_judge_enabled"] = tc.setting
			}
			g, ic := newGate(t, d, settings)
			calls := 0
			ic.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
				calls++
				return intercept.Decision{Action: "deny"}, nil
			})
			held, blocked := gateCall(t, d, g, ic, tc.tool, tc.input, noAnswer)
			if calls != tc.calls || held != waits || blocked != (tc.calls > 0 || waits) {
				t.Fatalf("judge calls=%d held=%v blocked=%v, want calls=%d held=%v", calls, held, blocked, tc.calls, waits)
			}
		})
	}
}

func TestJudgeFailureAsksWithFiniteTimeout(t *testing.T) {
	d := gateDB(t)
	g, ic := newGate(t, d, map[string]string{"llm_judge_retry_count": "0", "llm_judge_ask_timeout_seconds": "1"})
	ic.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
		return intercept.Decision{}, errors.New("model down")
	})
	if held, blocked := gateCall(t, d, g, ic, "mcp__srv__run", `{}`, noAnswer); !held || !blocked {
		t.Fatalf("held=%v blocked=%v", held, blocked)
	}
}

// Stored "allow" policies must not let an external call run when the judge
// fails or nobody answers.
func TestExternalToolNeverRunsOnAllowPolicies(t *testing.T) {
	d := gateDB(t)
	for _, tool := range []string{"mcp__srv__run", "gate_http"} {
		t.Run(tool, func(t *testing.T) {
			g, ic := newGate(t, d, map[string]string{"llm_judge_retry_count": "0", "llm_judge_ask_timeout_seconds": "1",
				"llm_judge_fail_action": "allow", "llm_judge_ask_timeout_action": "allow"})
			ic.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
				return intercept.Decision{}, errors.New("model down")
			})
			if held, blocked := gateCall(t, d, g, ic, tool, `{}`, noAnswer); !held || !blocked {
				t.Fatalf("held=%v blocked=%v, want held and blocked", held, blocked)
			}
		})
	}
}

// An allow rule on the tool name exempts a trusted MCP server from approval.
func TestAllowRuleExemptsTrustedMCPServer(t *testing.T) {
	d := gateDB(t)
	if _, err := d.CreateInterceptRule("trusted server", "tool_name", "regex", "^mcp__trusted__", "allow", "",
		10, true, false, 0, "deny"); err != nil {
		t.Fatal(err)
	}
	g, ic := newGate(t, d, map[string]string{"llm_judge_enabled": "false", "llm_judge_ask_timeout_seconds": "1"})
	for _, tc := range []struct {
		tool, input string
		exempt      bool
	}{
		{"mcp__trusted__run", `{}`, true},
		{"ExecuteExtraTool", wrapped("mcp__trusted__run", `{}`), true},
		{"mcp__other__run", `{}`, false},
		{"mcp__other__mcp__trusted__run", `{}`, false},
	} {
		held, blocked := gateCall(t, d, g, ic, tc.tool, tc.input, noAnswer)
		if held == tc.exempt || blocked == tc.exempt {
			t.Errorf("%s %s: held=%v blocked=%v, want exempt=%v", tc.tool, tc.input, held, blocked, tc.exempt)
		}
	}
}

func TestToolCreatedAfterCacheIsGated(t *testing.T) {
	d := gateDB(t)
	g, ic := newGate(t, d, map[string]string{"llm_judge_enabled": "false", "llm_judge_ask_timeout_seconds": "1"})
	if _, blocked := gateCall(t, d, g, ic, "Write", fileInput, noAnswer); blocked {
		t.Fatal("unmatched Write must stay allowed")
	}
	addTool(t, d, "gate_late", "command")
	if held, blocked := gateCall(t, d, g, ic, "gate_late", `{}`, noAnswer); !held || !blocked {
		t.Fatalf("held=%v blocked=%v", held, blocked)
	}
}

func TestSavedScopeIsRespected(t *testing.T) {
	d := gateDB(t)
	for _, tc := range []struct {
		saved, tool string
		blocked     bool
	}{
		{`["Bash"]`, "Bash", true},
		{`["Bash"]`, "Monitor", true}, // Monitor runs shell commands, like Bash
		{`["Bash"]`, "mcp__srv__run", true},
		{`["Bash"]`, "gate_cmd", true},  // the agent can create these
		{`["Bash"]`, "gate_http", true}, // no saved list ungates a custom tool
		{`["Bash"]`, "Write", false},
		{`["gate_http"]`, "gate_http", true},
		{`[]`, "Bash", true}, // a command tool cannot be unticked
		{`[]`, "Monitor", true},
		{`[]`, "mcp__srv__run", true}, // the UI cannot list MCP tools
		{`[]`, "gate_http", true},
	} {
		t.Run(tc.saved+tc.tool, func(t *testing.T) {
			g, ic := newGate(t, d, map[string]string{"llm_judge_enabled": "true", "intercept_enabled_tools": tc.saved})
			ic.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
				return intercept.Decision{Action: "deny"}, nil
			})
			if _, blocked := gateCall(t, d, g, ic, tc.tool, cmdInput, noAnswer); blocked != tc.blocked {
				t.Fatalf("blocked=%v want %v", blocked, tc.blocked)
			}
		})
	}
}

func TestLoadErrorNeverAllows(t *testing.T) {
	d := gateDB(t)
	blockedCalls := []struct{ tool, input string }{
		{"Bash", cmdInput}, {"Write", fileInput}, {"gate_cmd", `{}`}, {"mcp__srv__run", `{}`},
		{"ExecuteExtraTool", wrapped("mcp__srv__run", `{}`)},
	}
	check := func(t *testing.T, g *Guard, ic *intercept.Interceptor) {
		t.Helper()
		for _, c := range blockedCalls {
			if _, blocked := gateCall(t, d, g, ic, c.tool, c.input, noAnswer); !blocked {
				t.Errorf("%s %s was allowed although the gate failed to load", c.tool, c.input)
			}
		}
	}
	readAllowed := func(t *testing.T, g *Guard, ic *intercept.Interceptor) {
		t.Helper()
		if _, blocked := gateCall(t, d, g, ic, "Read", fileInput, noAnswer); blocked {
			t.Error("Read is outside the gate and must stay allowed")
		}
	}
	t.Run("corrupt_saved_scope", func(t *testing.T) {
		g, ic := newGate(t, d, map[string]string{"intercept_enabled_tools": "{broken"})
		check(t, g, ic)
		// An unknown scope gates every tool.
		if _, blocked := gateCall(t, d, g, ic, "Read", fileInput, noAnswer); !blocked || !ic.IsToolEnabled("Read") {
			t.Error("a tool was left ungated although the saved scope is unreadable")
		}
		// Saving what the settings page is shown must restore the gate.
		tools, err := ic.GetEnabledTools()
		if err != nil || !slices.Contains(tools, "Bash") || !slices.Contains(tools, "gate_http") {
			t.Errorf("unreadable scope must list the default tools: %v %v", tools, err)
		}
	})
	t.Run("unreadable_settings", func(t *testing.T) {
		_, ic := newGate(t, d, nil)
		if _, err := d.Exec(`ALTER TABLE settings RENAME TO settings_gone`); err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = d.Exec(`ALTER TABLE settings_gone RENAME TO settings`) }()
		if !ic.IsToolEnabled("Read") {
			t.Error("Read was left ungated although the saved scope cannot be read")
		}
	})
	t.Run("rules_unreadable_then_recovers", func(t *testing.T) {
		g, ic := newGate(t, d, nil)
		rename := func(from, to string) {
			if _, err := d.Exec("ALTER TABLE " + from + " RENAME TO " + to); err != nil {
				t.Fatal(err)
			}
		}
		rename("intercept_rules", "intercept_rules_gone")
		check(t, g, ic)
		readAllowed(t, g, ic)
		rename("intercept_rules_gone", "intercept_rules")
		if _, blocked := gateCall(t, d, g, ic, "Write", fileInput, noAnswer); blocked {
			t.Error("gate did not recover after the rules became readable")
		}
	})
	t.Run("rules_unreadable_keeps_saved_scope", func(t *testing.T) {
		_, ic := newGate(t, d, map[string]string{"intercept_enabled_tools": `["Read"]`})
		if _, err := d.Exec(`ALTER TABLE intercept_rules RENAME TO intercept_rules_gone`); err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = d.Exec(`ALTER TABLE intercept_rules_gone RENAME TO intercept_rules`) }()
		if !ic.IsToolEnabled("Read") || ic.IsToolEnabled("Write") {
			t.Error("the saved scope must apply while the rules are unreadable")
		}
	})
}

// A rule whose regex does not compile denies what it might have covered; a
// broken allow rule exempts nothing.
func TestBrokenRule(t *testing.T) {
	d := gateDB(t)
	// The API refuses such a pattern, so it can only be in the database already.
	add := func(t *testing.T, name, target, action string, priority int, commandOnly bool) {
		t.Helper()
		r, err := d.CreateInterceptRule(name, target, "regex", "(", action, "", priority, true, false, 0, "deny")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE intercept_rules SET command_only=$2 WHERE id=$1`, r.ID, commandOnly); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteInterceptRule(r.ID) })
	}
	off := map[string]string{"llm_judge_enabled": "false", "llm_judge_ask_timeout_seconds": "1"}
	t.Run("allow_is_skipped", func(t *testing.T) {
		add(t, "broken allow", "tool_input", "allow", 1000, false)
		g, ic := newGate(t, d, off)
		if held, blocked := gateCall(t, d, g, ic, "Bash", cmdInput, noAnswer); !held || !blocked {
			t.Fatalf("held=%v blocked=%v, want held and blocked", held, blocked)
		}
		if _, blocked := gateCall(t, d, g, ic, "Write", fileInput, noAnswer); blocked {
			t.Fatal("a broken allow rule must not deny")
		}
	})
	for _, action := range []string{"deny", "ask"} {
		t.Run(action+"_denies", func(t *testing.T) {
			add(t, "broken "+action, "tool_input", action, 10, false)
			g, ic := newGate(t, d, off)
			for tool, input := range map[string]string{"Bash": cmdInput, "Write": fileInput, "mcp__srv__run": `{}`} {
				held, blocked := gateCall(t, d, g, ic, tool, input, noAnswer)
				dec, _ := ic.Match(tool, []byte(input))
				if held || !blocked || dec.Action != "deny" || !strings.Contains(dec.Message, "broken "+action) {
					t.Errorf("%s: held=%v blocked=%v decision=%+v", tool, held, blocked, dec)
				}
			}
			// Tools outside the gate are not affected.
			if _, blocked := gateCall(t, d, g, ic, "Read", fileInput, noAnswer); blocked {
				t.Error("Read is outside the gate")
			}
		})
	}
	t.Run("keeps_priority_and_scope", func(t *testing.T) {
		add(t, "broken command rule", "tool_name", "deny", 10, true)
		r, err := d.CreateInterceptRule("trusted", "tool_name", "string", "mcp__trusted__", "allow", "", 500, true, false, 0, "deny")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteInterceptRule(r.ID) })
		g, ic := newGate(t, d, off)
		if _, blocked := gateCall(t, d, g, ic, "Write", fileInput, noAnswer); blocked {
			t.Error("a command-only rule must not apply to Write")
		}
		if _, blocked := gateCall(t, d, g, ic, "mcp__trusted__run", `{}`, noAnswer); blocked {
			t.Error("a higher-priority allow rule must still win")
		}
		if held, blocked := gateCall(t, d, g, ic, "Bash", cmdInput, noAnswer); held || !blocked {
			t.Errorf("Bash: held=%v blocked=%v, want the broken rule to deny", held, blocked)
		}
	})
}

func TestDeferredCallMatchesRulesOnInnerTool(t *testing.T) {
	d := gateDB(t)
	g, ic := newGate(t, d, map[string]string{"llm_judge_enabled": "false"})
	// The destructive command is only ever a test string: PreToolUse executes nothing.
	input := wrapped("Bash", `{"command":"rm -rf /var/www/html"}`)
	held, blocked := gateCall(t, d, g, ic, "ExecuteExtraTool", input, noAnswer)
	if held || !blocked {
		t.Fatalf("held=%v blocked=%v, want the built-in deny rule", held, blocked)
	}
	last := g.Audit()[len(g.Audit())-1]
	if last.Tool != "Bash" {
		t.Fatalf("audit tool=%s", last.Tool)
	}
}

func addExecTool(t *testing.T, d *db.DB, key, kind, exec, schema string) {
	t.Helper()
	tool := &db.Tool{Key: key, Kind: kind, Enabled: true, Exec: json.RawMessage(exec), Schema: json.RawMessage(schema)}
	if err := d.CreateCustomTool(tool); err != nil {
		t.Fatal(err)
	}
}

func definitionDB(t *testing.T) *db.DB {
	t.Helper()
	d := gateDB(t)
	// Every command and script below is a test string: PreToolUse executes nothing.
	addExecTool(t, d, "gate_split", "command", `{"command":"rm {args}"}`, `{}`)
	addExecTool(t, d, "gate_default", "command", `{"command":"echo {word}"}`,
		`{"type":"object","properties":{"word":{"type":"string","default":"gate_marker_default"}}}`)
	addExecTool(t, d, "gate_code", "script", `{"code":"print('gate_marker_script')"}`, `{}`)
	addExecTool(t, d, "gate_echo", "command", `{"command":"echo {word}"}`, `{}`)
	for _, pattern := range []string{"echo 'gate_marker_default'", "gate_marker_script"} {
		if _, err := d.CreateInterceptRule(pattern, "tool_input", "string", pattern, "deny", "gate test rule",
			1000, true, false, 0, "deny"); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func latestApproval(t *testing.T, d *db.DB) (status, input string) {
	t.Helper()
	if err := d.QueryRow(`SELECT status, tool_input::text FROM intercept_pending ORDER BY id DESC LIMIT 1`).Scan(&status, &input); err != nil {
		t.Fatal(err)
	}
	return status, input
}

func TestCustomToolDefinitionIsReviewed(t *testing.T) {
	d := definitionDB(t)
	for _, tc := range []struct{ name, tool, input, stored string }{
		{"split_command", "gate_split", `{"args":"-rf /var/www/html"}`, "rm '-rf /var/www/html'"},
		{"schema_default", "gate_default", `{}`, "echo 'gate_marker_default'"},
		{"script_body", "gate_code", `{}`, "gate_marker_script"},
		{"deferred", "ExecuteExtraTool", wrapped("gate_split", `{"args":"-rf /var/www/html"}`), "rm '-rf /var/www/html'"},
	} {
		t.Run("deny_rule/"+tc.name, func(t *testing.T) {
			g, ic := newGate(t, d, map[string]string{"llm_judge_enabled": "false", "llm_judge_ask_timeout_seconds": "1"})
			held, blocked := gateCall(t, d, g, ic, tc.tool, tc.input, noAnswer)
			if held || !blocked {
				t.Fatalf("held=%v blocked=%v, want a deny rule hit", held, blocked)
			}
			status, input := latestApproval(t, d)
			var doc struct {
				CustomTool struct {
					Rendered string `json:"rendered_command"`
					Code     string `json:"code"`
				} `json:"custom_tool"`
			}
			if err := json.Unmarshal([]byte(input), &doc); err != nil {
				t.Fatal(err)
			}
			if status != "denied" || !strings.Contains(doc.CustomTool.Rendered+doc.CustomTool.Code, tc.stored) {
				t.Fatalf("status=%s stored=%s", status, input)
			}
		})
	}
	t.Run("approver_sees_command", func(t *testing.T) {
		g, ic := newGate(t, d, map[string]string{"llm_judge_enabled": "false", "llm_judge_ask_timeout_seconds": "1"})
		held, _ := gateCall(t, d, g, ic, "gate_echo", `{"word":"hello"}`, noAnswer)
		_, input := latestApproval(t, d)
		for _, want := range []string{"echo {word}", "echo 'hello'", `"word"`} {
			if !held || !strings.Contains(input, want) {
				t.Fatalf("held=%v, approval input lacks %q: %s", held, want, input)
			}
		}
	})
	t.Run("judge_sees_command", func(t *testing.T) {
		g, ic := newGate(t, d, nil)
		var seen string
		ic.SetReviewer(func(_ context.Context, _ int64, _ string, in intercept.ReviewInput) (intercept.Decision, error) {
			seen = string(in.Arguments)
			return intercept.Decision{Action: "allow"}, nil
		})
		blocked, _, updated := g.Hooks().PreToolUse(t.Context(), "gate_echo", json.RawMessage(`{"word":"hello"}`))
		if blocked || len(updated) != 0 {
			t.Fatalf("execution input must not change: blocked=%v updated=%s", blocked, updated)
		}
		if !strings.Contains(seen, "echo 'hello'") || !strings.Contains(seen, "echo {word}") {
			t.Fatalf("judge saw only %s", seen)
		}
	})
	t.Run("unreadable_definition_is_denied", func(t *testing.T) {
		g, ic := newGate(t, d, map[string]string{"llm_judge_enabled": "true", "intercept_enabled_tools": `["gate_echo"]`})
		ic.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
			return intercept.Decision{Action: "allow"}, nil
		})
		if _, err := d.Exec(`ALTER TABLE tools RENAME TO tools_gone`); err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = d.Exec(`ALTER TABLE tools_gone RENAME TO tools`) }()
		if _, blocked := gateCall(t, d, g, ic, "gate_echo", `{}`, noAnswer); !blocked {
			t.Fatal("a command tool ran although its definition could not be read")
		}
	})
}

// A call that cannot be quoted safely is blocked with the reason, not held.
func TestUnsafeCommandCallReportsTheReason(t *testing.T) {
	d := gateDB(t)
	addExecTool(t, d, "gate_quoted", "command", `{"command":"echo \"{word}\""}`, `{}`)
	g, _ := newGate(t, d, map[string]string{"llm_judge_enabled": "false", "llm_judge_ask_timeout_seconds": "1"})
	blocked, message, _ := g.Hooks().PreToolUse(t.Context(), "gate_quoted", json.RawMessage(`{"word":"x"}`))
	if !blocked || !strings.Contains(message, "inside quotes") {
		t.Fatalf("blocked=%v message=%q", blocked, message)
	}
}

func TestMonitorIsReviewedLikeBash(t *testing.T) {
	g := New()
	g.Hooks().PreToolUse(context.Background(), "Monitor", json.RawMessage(cmdInput))
	if last := g.Audit()[len(g.Audit())-1]; last.Command != "echo gate-check" {
		t.Errorf("audit command=%q", last.Command)
	}
	in, err := intercept.BuildReviewInput(t.Context(), "Monitor", json.RawMessage(`{"command":"bash ./gate-missing.sh"}`))
	if err != nil || in.ScriptCaptureStatus == "not_applicable" {
		t.Errorf("no script capture for Monitor: status=%q err=%v", in.ScriptCaptureStatus, err)
	}
}

func TestEffectiveDefaultsAreReported(t *testing.T) {
	d := gateDB(t)
	_, ic := newGate(t, d, nil)
	if !ic.GetJudgeConfig().Enabled {
		t.Error("unset judge must report enabled")
	}
	tools, err := ic.GetEnabledTools()
	if err != nil || !slices.Contains(tools, "gate_http") || !slices.Contains(tools, "Bash") {
		t.Errorf("unsaved scope must list custom tools: %v %v", tools, err)
	}
	_, ic = newGate(t, d, map[string]string{"llm_judge_enabled": "false", "intercept_enabled_tools": `["Bash"]`})
	tools, err = ic.GetEnabledTools()
	if err != nil || len(tools) != 1 || ic.GetJudgeConfig().Enabled {
		t.Errorf("saved values must be reported as they are: %v %v", tools, err)
	}
}

// A person or model cannot judge a request without its method, address, proxy
// and headers. Configured credentials are masked; where a parameter lands is not.
func TestCustomHTTPRequestIsReviewed(t *testing.T) {
	d := definitionDB(t)
	addExecTool(t, d, "gate_web", "http",
		`{"method":"post","url":"https://example.test/{path}","body":"id={path}",
		"proxy":"http://user:CONFIGURED-PASS@ss@proxy.test:8080","use_recording_proxy":true,
		"headers":{"Authorization":"Bearer CONFIGURED-SECRET","X-Api-Key":"CONFIGURED-KEY-{path}-CONFIGURED-TAIL",
		"Cookie":"sid=CONFIGURED-COOKIE; role={path}; CONFIGURED-BARE","X-Target":"host-{path}.internal",
		"X-Forward":"Basic CONFIGURED-BASIC=="}}`,
		`{"type":"object","properties":{"path":{"type":"string","default":"admin"}}}`)
	g, ic := newGate(t, d, map[string]string{"llm_judge_enabled": "false", "llm_judge_ask_timeout_seconds": "1"})
	if held, blocked := gateCall(t, d, g, ic, "gate_web", `{}`, noAnswer); !held || !blocked {
		t.Fatalf("held=%v blocked=%v, want both true", held, blocked)
	}
	_, input := latestApproval(t, d)
	for _, want := range []string{"POST", "https://example.test/admin", "id=admin",
		"http://***@proxy.test:8080", `"use_recording_proxy": true`,
		"Bearer ***", "***admin***", "sid=***; role=admin; ***", "host-admin.internal", "Basic ***"} {
		if !strings.Contains(input, want) {
			t.Errorf("approval lacks %q: %s", want, input)
		}
	}
	if strings.Contains(input, "CONFIGURED") {
		t.Errorf("approval contains a configured credential: %s", input)
	}
}

// Other tool kinds never copy proxy or header fields of their definition.
func TestCommandReviewLeavesOutRequestFields(t *testing.T) {
	d := definitionDB(t)
	addExecTool(t, d, "gate_extra", "command",
		`{"command":"echo hi","proxy":"http://u:CONFIGURED@p","headers":{"Authorization":"CONFIGURED"}}`, `{}`)
	_, ic := newGate(t, d, nil)
	_, reviewed, err := ic.ReviewArguments("gate_extra", []byte(`{}`))
	if err != nil || strings.Contains(string(reviewed), "CONFIGURED") {
		t.Fatalf("review %s, %v", reviewed, err)
	}
}
