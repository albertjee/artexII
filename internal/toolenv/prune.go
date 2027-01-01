// Package toolenv decides what environment the server's tool subprocesses see.
//
// The server process environment is pruned to an allowlist once startup has read
// what it needs. Filtering there, not at each launch, also covers the processes
// the agent SDK starts from os.Environ() (interactive shells, background tasks).
package toolenv

import (
	"os"
	"slices"
	"strings"
)

// keepNames is compared in upper case: Windows names are case-insensitive, and
// the proxy variables are conventionally written both ways.
var keepNames = upperSet(
	// Windows system and profile.
	"SystemRoot", "SystemDrive", "windir", "ComSpec", "PATH", "PATHEXT", "PSModulePath",
	"USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "ProgramData", "ALLUSERSPROFILE",
	"PUBLIC", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "CommonProgramFiles",
	"CommonProgramFiles(x86)", "CommonProgramW6432", "COMPUTERNAME", "USERNAME", "USERDOMAIN",
	"USERDOMAIN_ROAMINGPROFILE", "LOGONSERVER", "SESSIONNAME", "OS", "DriverData", "NUMBER_OF_PROCESSORS",
	"PROCESSOR_ARCHITECTURE", "PROCESSOR_ARCHITEW6432", "PROCESSOR_IDENTIFIER", "PROCESSOR_LEVEL",
	"PROCESSOR_REVISION", "NoDefaultCurrentDirectoryInExePath",
	// Unix basics.
	"HOME", "USER", "LOGNAME", "SHELL", "HOSTNAME", "LANG", "LANGUAGE", "TERM", "TZ", "ZONEINFO",
	// Temp, proxy and certificate authorities.
	"TEMP", "TMP", "TMPDIR",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "FTP_PROXY", "NODE_USE_ENV_PROXY",
	"SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO",
	"NODE_EXTRA_CA_CERTS",
	// Settings the server or the tool runner reads after startup.
	"ARTEX_CONFIG", "ARTEX_SKILL_DIR", "ARTEX_HTTP_USER_AGENT", "ARTEX_REQUIRE_FINDING_TRAFFIC",
	"ARTEX_TOOL_MEMORY_LIMIT_MB", "ARTEX_TOOL_TIMEOUT_S", "ARTEX_TOOL_PIDS_LIMIT",
	"ARTEX_TOOL_CGROUP_PARENT", "ARTEX_TOOL_DEFAULTS", "ARTEX_TOOL_INVENTORY",
	"ARTEX_NOTIFY_ALLOW_LOCAL", "ARTEX_REPEATER_ALLOW_LOCAL", "ARTEX_BTW_MAX_OUTPUT_TOKENS",
	"NORMA_DISABLE_RIPGREP", "NORMA_RIPGREP_NO_INSTALL",
	"AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "AGENT_CORE_DISABLE_BACKGROUND_TASKS",
	// The LLM client falls back to these when a saved profile has no endpoint.
	// Prune still removes one that carries credentials.
	"ANTHROPIC_BASE_URL", "OPENAI_BASE_URL",
	// Set by the container image (Dockerfile.safe) for the tools in it.
	"PLAYWRIGHT_BROWSERS_PATH", "PLAYWRIGHT_MCP_EXECUTABLE_PATH", "NODE_PATH", "ARTEX_PUPPETEER_PATH",
	"NEXT_TELEMETRY_DISABLED", "NUCLEI_TEMPLATES_DIR", "NUCLEI_CONFIG_DIR",
	"DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD",
	// Go runtime: removing it would change the running server's behaviour.
	"GODEBUG",
)

var keepPrefixes = []string{"LC_", "XDG_"}

func upperSet(names ...string) map[string]bool {
	set := make(map[string]bool, len(names))
	for _, name := range names {
		set[strings.ToUpper(name)] = true
	}
	return set
}

func allowed(name string) bool {
	upper := strings.ToUpper(name)
	return keepNames[upper] || slices.ContainsFunc(keepPrefixes, func(prefix string) bool {
		return strings.HasPrefix(upper, prefix)
	})
}

// withheld holds the endpoints Prune removed for carrying credentials. It is
// written once during startup.
var withheld = map[string]string{}

// Withheld returns the value of an endpoint variable that tools may not see, for
// the server's own model client; "" when Prune did not remove it.
func Withheld(name string) string { return withheld[name] }

// Prune removes every variable outside the allowlist from the process
// environment, and a model endpoint with a user name, password or query string.
// It returns the removed names, sorted. Values are never returned.
func Prune() []string {
	var dropped []string
	for _, kv := range os.Environ() {
		// Windows lists per-drive directories as "=C:=...": the name is empty.
		name, value, _ := strings.Cut(kv, "=")
		upper := strings.ToUpper(name)
		// "@" and "?" also catch forms that do not parse as a URL.
		secret := (upper == "ANTHROPIC_BASE_URL" || upper == "OPENAI_BASE_URL") && strings.ContainsAny(value, "@?")
		if name == "" || (allowed(name) && !secret) {
			continue
		}
		if secret {
			withheld[upper] = value
		}
		_ = os.Unsetenv(name)
		dropped = append(dropped, name)
	}
	slices.Sort(dropped)
	return dropped
}
