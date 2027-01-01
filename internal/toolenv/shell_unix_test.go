//go:build !windows

package toolenv

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

const shellChildVar = "ARTEX_TEST_TOOLENV_SHELL_CHILD"

// The SDK starts interactive shells from os.Environ(), so only pruning the
// process itself keeps a server variable out of one. Pruning acts on the whole
// process, hence the child.
func TestShellOpenSeesThePrunedEnvironment(t *testing.T) {
	if dir := os.Getenv(shellChildVar); dir != "" {
		shellOpenChild(t, dir)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestShellOpenSeesThePrunedEnvironment$")
	cmd.Env = append(os.Environ(), shellChildVar+"="+t.TempDir(), "ARTEX_TEST_SERVER_MARKER=server-only-marker")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child failed: %v\n%s", err, out)
	}
}

func shellOpenChild(t *testing.T, dir string) {
	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte("FROM_DOTENV=dotenv-value\nCOPIED=not-for-tools\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, []string{"not-for-tools"}); err != nil {
		t.Fatal(err)
	}
	Prune()
	tasks, err := actool.NewManager("toolenv-shell-" + filepath.Base(dir))
	if err != nil {
		t.Fatal(err)
	}
	input, _ := json.Marshal(map[string]any{
		"command": "env; sleep 5", "mode": "interactive", "quiet_ms": 1000, "startup_grace_ms": 1000,
	})
	res, err := actool.NewShellOpen().Call(context.Background(), input,
		&actool.ToolContext{WorkingDir: dir, Tasks: tasks, Env: Vars()})
	if err != nil || res.IsError {
		t.Fatalf("shell_open: %v %s", err, res.Flatten())
	}
	var session struct {
		Output string `json:"output"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &session); err != nil {
		t.Fatalf("shell_open reply: %v", err)
	}
	if !strings.Contains(session.Output, "PATH=") || !strings.Contains(session.Output, "FROM_DOTENV=dotenv-value") {
		t.Error("the tool variables did not arrive")
	}
	for _, name := range []string{"ARTEX_TEST_SERVER_MARKER=", "COPIED="} {
		if strings.Contains(session.Output, name) {
			t.Errorf("%s reached the shell", name)
		}
	}
}
