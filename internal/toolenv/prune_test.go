package toolenv

import (
	"os"
	"slices"
	"strings"
	"testing"
)

func TestAllowed(t *testing.T) {
	for _, name := range []string{
		"SystemRoot", "ComSpec", "PATH", "Path", "PATHEXT", "PSModulePath", "USERPROFILE", "ProgramFiles(x86)",
		"TEMP", "TMP", "HTTP_PROXY", "https_proxy", "NO_PROXY", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS",
		"NoDefaultCurrentDirectoryInExePath", "HOME", "USER", "SHELL", "LANG", "LC_ALL", "TERM", "TZ", "TMPDIR",
		"XDG_CONFIG_HOME", "ARTEX_CONFIG", "ARTEX_TOOL_TIMEOUT_S", "ARTEX_HTTP_USER_AGENT", "ARTEX_PUPPETEER_PATH",
		"NORMA_RIPGREP_NO_INSTALL", "AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "AGENT_CORE_DISABLE_BACKGROUND_TASKS",
		"ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "NUCLEI_TEMPLATES_DIR", "NUCLEI_CONFIG_DIR",
		"DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD", "PLAYWRIGHT_BROWSERS_PATH", "PLAYWRIGHT_MCP_EXECUTABLE_PATH",
		"NODE_PATH", "NEXT_TELEMETRY_DISABLED",
	} {
		if !allowed(name) {
			t.Errorf("%s would be dropped", name)
		}
	}
	for _, name := range []string{
		"ARTEX_PG_DSN", "ARTEX_TEST_ADMIN_DSN", "ARTEX_LLM_PROXY", "POSTGRES_PASSWORD", "PGPASSWORD",
		"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "ANTHROPIC_AUTH_TOKEN",
		"AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "SOMETHING_ELSE",
	} {
		if allowed(name) {
			t.Errorf("%s would be kept", name)
		}
	}
}

// An endpoint with a user name, password or query string is not for tools.
func TestPruneDropsEndpointsThatCarryCredentials(t *testing.T) {
	for value, kept := range map[string]bool{
		"https://gateway.test/v1":                true,
		"https://user:zz-secret@gateway.test/v1": false,
		"https://zz-secret@gateway.test":         false,
		"https://gateway.test/v1?key=zz-secret":  false,
		"user:zz-secret@gateway.test":            false,
	} {
		for _, name := range []string{"ANTHROPIC_BASE_URL", "OPENAI_BASE_URL"} {
			before := os.Environ()
			t.Setenv(name, value)
			dropped := Prune()
			_, ok := os.LookupEnv(name)
			restoreEnv(before)
			if ok != kept || slices.Contains(dropped, name) == kept {
				t.Errorf("%s=%s: kept=%v, want %v (dropped %v)", name, value, ok, kept, dropped)
			}
			if !kept && Withheld(name) != value {
				t.Errorf("%s: the server's own value was lost", name)
			}
			if strings.Contains(strings.Join(dropped, " "), "zz-secret") {
				t.Errorf("dropped must list names only: %v", dropped)
			}
		}
	}
}

func TestPrune(t *testing.T) {
	// Prune acts on the whole process environment, so put it back afterwards.
	before := os.Environ()
	t.Cleanup(func() { restoreEnv(before) })
	t.Setenv("ARTEX_TEST_MARKER", "marker")
	t.Setenv("ARTEX_TOOL_TIMEOUT_S", "7")

	dropped := Prune()

	if _, ok := os.LookupEnv("ARTEX_TEST_MARKER"); ok {
		t.Error("the marker variable survived")
	}
	if os.Getenv("ARTEX_TOOL_TIMEOUT_S") != "7" {
		t.Error("an allowed variable was removed")
	}
	if !slices.Contains(dropped, "ARTEX_TEST_MARKER") || slices.Contains(dropped, "marker") {
		t.Errorf("dropped must list names only: %v", dropped)
	}
}
