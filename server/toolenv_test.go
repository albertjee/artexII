package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/toolenv"
	"github.com/Autumn-27/artex/internal/toolguard"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	toolEnvChildVar = "ARTEX_TEST_TOOLENV_CHILD"
	dumpEnvArg      = "-artex-test-dump-env"
	serverMarker    = "server-only-marker-4f1c"
	dotenvValue     = "dotenv-value-9a2e"
	modelKey        = "sk-ant-test-not-a-real-key"
	profileKey      = "sk-test-saved-profile-not-real"
)

// Pruning acts on the whole process, so the checks run in a child: a server
// started with extra variables, looked at from every kind of tool subprocess.
func TestToolSubprocessEnvironment(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	dir := t.TempDir()
	// .env sits next to the config file. The listed secrets must not get through,
	// under their own names or another.
	dotenv := "FROM_DOTENV=" + dotenvValue + "\n" +
		"ANTHROPIC_API_KEY=" + modelKey + "\n" +
		"COPIED_ENV_KEY=" + modelKey + "\n" +
		"COPIED_PROFILE_KEY=" + profileKey + "\n" +
		"COPIED_DSN=\"" + dsn + "\"\n"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(dotenv), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestToolSubprocessEnvironmentChild$", "-test.v")
	cmd.Env = toolguard.MergeEnv(os.Environ(), []string{
		toolEnvChildVar + "=" + dir,
		"ARTEX_CONFIG=" + filepath.Join(dir, "config.json"),
		"ARTEX_PG_DSN=" + dsn,
		"ARTEX_TEST_SERVER_MARKER=" + serverMarker,
		"ANTHROPIC_API_KEY=" + modelKey,
		// The fake key configures a provider: keep anything it sends on this host.
		"ARTEX_LLM_PROVIDER=anthropic",
		"ARTEX_LLM_BASE_URL=http://127.0.0.1:1",
		"ANTHROPIC_BASE_URL=http://127.0.0.1:1",
	})
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "--- PASS: TestToolSubprocessEnvironmentChild") {
		t.Skipf("child did not run its checks:\n%s", out)
	}
}

func TestToolSubprocessEnvironmentChild(t *testing.T) {
	dir := os.Getenv(toolEnvChildVar)
	if dir == "" {
		t.Skip("run through TestToolSubprocessEnvironment")
	}
	m, err := NewManager(filepath.Join(dir, "data"), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()

	// One enabled stdio server with no cached tools: startup discovery launches it.
	discovered := filepath.Join(dir, "discovery.env")
	defer disableOtherMCP(t, m)() // runs before m.Close
	args, _ := json.Marshal([]string{dumpEnvArg, discovered})
	id, err := m.pg.SaveMCP(&db.MCPServer{
		Name: "toolenv_probe", Transport: "stdio", Command: os.Args[0], Args: args,
		Env: json.RawMessage(`{}`), Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteMCP(id)
	// A saved profile that is not the active one: its key counts too.
	profile, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "toolenv_probe", Format: "openai", Model: "test", APIKey: profileKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteProfile(profile)

	PrepareToolEnvironment(m) // the order main uses: after NewManager, before New
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, filepath.Join(dir, "skills"), filepath.Join(dir, "data"), dir)
	defer s.Close()
	defer cancel()
	if cfg, ok := envLLMConfig(); !ok || cfg.APIKey == "" {
		t.Error("the LLM configuration from the environment was lost")
	}

	checkToolEnv(t, "startup discovery", waitForFile(t, discovered))

	direct := filepath.Join(dir, "direct.env")
	if client, err := newStdioMCPClient(ctx, "probe", dir, os.Args[0], nil, dumpEnvArg, direct); err == nil {
		client.Close()
	}
	checkToolEnv(t, "stdio MCP", waitForFile(t, direct))

	work := filepath.Join(dir, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	tasks, err := actool.NewManager("toolenv-" + filepath.Base(dir))
	if err != nil {
		t.Fatal(err)
	}
	// What agent.bashEnv hands a run; its own test covers that it includes these.
	tc := &actool.ToolContext{WorkingDir: work, Tasks: tasks, Env: toolenv.Vars()}
	printEnv := "env"
	if runtime.GOOS == "windows" {
		printEnv = "cmd /c set"
	}
	call := func(name string, tool actool.CoreTool, in map[string]any) string {
		raw, _ := json.Marshal(in)
		res, err := tool.Call(ctx, raw, tc)
		if err != nil || res.IsError {
			t.Fatalf("%s: %v %s", name, err, res.Flatten())
		}
		return res.Flatten()
	}

	checkToolEnv(t, "foreground Bash", call("foreground Bash", toolguard.NewBash(), map[string]any{"command": printEnv}))

	started := call("background Bash", toolguard.NewBash(), map[string]any{"command": printEnv, "run_in_background": true})
	match := regexp.MustCompile(`as (\S+)\. Output file: (.+)\n`).FindStringSubmatch(started)
	if match == nil {
		t.Fatalf("unexpected background reply: %s", started)
	}
	if _, done := tasks.Wait(ctx, match[1], time.Minute); !done {
		t.Fatal("background command did not finish")
	}
	output, err := os.ReadFile(match[2])
	if err != nil {
		t.Fatal(err)
	}
	checkToolEnv(t, "background Bash", string(output))

	command, _ := json.Marshal(map[string]any{"command": printEnv})
	res, err := s.runCommandTool(ctx, command, map[string]any{}, tc)
	if err != nil || res.IsError {
		t.Fatalf("command tool: %v %s", err, res.Flatten())
	}
	checkToolEnv(t, "command tool", res.Flatten())

	script, _ := json.Marshal(map[string]any{"code": "import os\nfor k, v in os.environ.items():\n    print(k + '=' + v)\n"})
	res, err = s.runScriptTool(ctx, "toolenv", script, map[string]any{}, tc)
	if err != nil || res.IsError {
		t.Fatalf("script tool: %v %s", err, res.Flatten())
	}
	checkToolEnv(t, "script tool", res.Flatten())

	// The editor's dry run has no agent session behind it.
	for kind, exec := range map[string]json.RawMessage{"command": command, "script": script} {
		body, _ := json.Marshal(testToolReq{Kind: kind, Exec: exec})
		w := httptest.NewRecorder()
		s.pgTestCustomTool(w, httptest.NewRequest("POST", "/api/tools/test", bytes.NewReader(body)))
		var reply struct {
			Output string `json:"output"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil || w.Code != 200 {
			t.Fatalf("dry run %s: %d %v", kind, w.Code, err)
		}
		checkToolEnv(t, "dry run "+kind, reply.Output)
	}
}

// checkToolEnv reads a dump of NAME=value lines. It reports names, never the dump.
func checkToolEnv(t *testing.T, where, dump string) {
	t.Helper()
	if !strings.Contains(strings.ToUpper(dump), "PATH=") {
		t.Errorf("%s: no environment dump", where)
		return
	}
	if strings.Contains(dump, serverMarker) {
		t.Errorf("%s: the server's variable reached the tool", where)
	}
	if !strings.Contains(dump, "FROM_DOTENV="+dotenvValue) {
		t.Errorf("%s: the .env value did not arrive", where)
	}
	for _, name := range []string{"ARTEX_PG_DSN=", "ANTHROPIC_API_KEY=", "COPIED_ENV_KEY=", "COPIED_PROFILE_KEY=", "COPIED_DSN="} {
		if strings.Contains(dump, name) {
			t.Errorf("%s: %s reached the tool", where, strings.TrimSuffix(name, "="))
		}
	}
}

// disableOtherMCP turns the enabled servers off and returns what turns exactly
// those back on, so the database is left as it was found.
func disableOtherMCP(t *testing.T, m *Manager) (restore func()) {
	t.Helper()
	rows, err := m.pg.Query(`UPDATE mcp_servers SET enabled = false WHERE enabled RETURNING id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return func() {
		for _, id := range ids {
			if _, err := m.pg.Exec(`UPDATE mcp_servers SET enabled = true WHERE id = $1`, id); err != nil {
				t.Error(err)
			}
		}
	}
}

func waitForFile(t *testing.T, path string) string {
	t.Helper()
	for range 300 {
		if data, err := os.ReadFile(path); err == nil && len(data) > 0 {
			return string(data)
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("nothing wrote %s", filepath.Base(path))
	return ""
}
