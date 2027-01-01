package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/toolenv"
	"github.com/Autumn-27/artex/internal/toolguard"
)

// Variables from the .env file come first, so everything ARTEX sets for a run
// overrides them.
func TestBashEnvPutsDotEnvVariablesLowest(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte("HTTP_PROXY=http://dotenv:1\nFROM_DOTENV=yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := toolenv.Load(path, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = toolenv.Load(filepath.Join(t.TempDir(), "absent"), nil) })

	env := toolguard.MergeEnv(nil, append(bashEnv("http://127.0.0.1:8788", "", ""), "X=1"))
	if !slices.Contains(env, "FROM_DOTENV=yes") {
		t.Errorf("the .env variable is missing: %v", env)
	}
	has := func(env []string, want string) bool {
		// Names are case-insensitive on Windows, where the merge keeps one spelling.
		return slices.ContainsFunc(env, func(kv string) bool { return strings.EqualFold(kv, want) })
	}
	if !has(env, "HTTP_PROXY=http://127.0.0.1:8788") || has(env, "HTTP_PROXY=http://dotenv:1") {
		t.Errorf("the run's proxy must win: %v", env)
	}
	if direct := bashEnv("", "", ""); !slices.Contains(direct, "HTTP_PROXY=http://dotenv:1") {
		t.Errorf("with no proxy of its own the .env one applies: %v", direct)
	}
}
