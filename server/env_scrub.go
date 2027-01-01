package server

import (
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/toolenv"
	"github.com/jackc/pgx/v5"
)

// envLLMConfig is the LLM provider taken from the environment, which New falls
// back to when no saved profile is active.
var envLLMConfig = agent.FromEnv

// envSetupToken returns the optional first-run setup token. Like envLLMConfig it
// is captured before the environment is pruned: an empty token turns the check off.
var envSetupToken = func() string { return strings.TrimSpace(os.Getenv("ARTEX_SETUP_TOKEN")) }

// captureStartupSettings keeps the settings that New still needs once the
// environment is pruned.
func captureStartupSettings() {
	cfg, ok := agent.FromEnv()
	envLLMConfig = func() (agent.Config, bool) { return cfg, ok }
	token := envSetupToken()
	envSetupToken = func() string { return token }
	egress.Default() // reads ARTEX_NOISE_PROFILE on first use
}

// PrepareToolEnvironment reads the .env file that sits next to the config file,
// for tool subprocesses only, and reduces the process environment to what those
// may inherit. Call it after NewManager, which still needs the database
// variables, and before New, which starts work that can launch tools.
func PrepareToolEnvironment(m *Manager) {
	captureStartupSettings()
	loadToolEnvFile(m, filepath.Join(filepath.Dir(config.Path()), ".env"))
	if dropped := toolenv.Prune(); len(dropped) > 0 {
		log.Printf("[env] not passed to tools: %s", strings.Join(dropped, ", "))
	}
}

// loadToolEnvFile loads path into toolenv. If the secrets to refuse cannot all
// be read, nothing is loaded.
func loadToolEnvFile(m *Manager, path string) {
	secrets, err := toolSecrets(m)
	if err != nil {
		log.Printf("[env] %s not loaded: cannot read the saved LLM keys: %v", path, err)
		return
	}
	refused, err := toolenv.Load(path, secrets)
	if err != nil {
		log.Printf("[env] %s not loaded: %v", path, err)
		return
	}
	if len(refused) > 0 {
		log.Printf("[env] %s, left out: %s", path, strings.Join(refused, ", "))
	}
	if n := len(toolenv.Vars()); n > 0 {
		log.Printf("[env] %s: %d variables for tools", path, n)
	}
}

// toolSecrets lists the values a .env file may not carry: the database password
// and connection strings, and the model API keys.
func toolSecrets(m *Manager) ([]string, error) {
	var secrets []string
	// add records a value and, for a URL, the password inside it.
	add := func(value string) {
		secrets = append(secrets, value)
		if u, err := url.Parse(value); err == nil && u.User != nil {
			password, _ := u.User.Password()
			secrets = append(secrets, password)
		}
	}
	for _, name := range toolenv.SecretNames {
		value := os.Getenv(name)
		if name == "ARTEX_LLM_PROXY" { // a proxy address is no secret, its password is
			if u, err := url.Parse(value); err == nil && u.User != nil {
				password, _ := u.User.Password()
				secrets = append(secrets, password)
			}
			continue
		}
		add(value)
	}
	database := config.Load().Database
	add(database.DSN)
	add(database.Password)
	if dsn, _, err := db.DSN(); err == nil {
		add(dsn)
		// Covers the key=value form and a password file.
		if parsed, err := pgx.ParseConfig(dsn); err == nil {
			add(parsed.Password)
		}
	}
	profiles, err := m.pg.ListProfiles()
	if err != nil {
		return nil, err
	}
	for _, listed := range profiles { // the list carries no keys
		profile, err := m.pg.ProfileByID(listed.ID)
		if err != nil {
			return nil, err
		}
		if profile != nil {
			add(profile.APIKey)
		}
	}
	return secrets, nil
}

// savedKeyAllowedForEndpoint reports whether a stored LLM API key saved for
// (savedProvider, savedBaseURL, savedProxy) may be reused when testing or
// listing models against (reqProvider, reqBaseURL, reqProxy). Empty request
// fields mean "keep saved".
func savedKeyAllowedForEndpoint(savedProvider, savedBaseURL, savedProxy, reqProvider, reqBaseURL, reqProxy string) bool {
	if rp := normalizeLLMProviderKey(reqProvider); rp != "" && rp != normalizeLLMProviderKey(savedProvider) {
		return false
	}
	if rb := normalizeLLMBaseURLKey(reqBaseURL); rb != "" && rb != normalizeLLMBaseURLKey(savedBaseURL) {
		return false
	}
	if rpx := normalizeLLMProxyKey(reqProxy); rpx != "" && rpx != normalizeLLMProxyKey(savedProxy) {
		return false
	}
	return true
}

func normalizeLLMProxyKey(raw string) string {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		return ""
	}
	if u, err := url.Parse(s); err == nil && u.Scheme != "" && u.Host != "" {
		u.Scheme = strings.ToLower(u.Scheme)
		u.Host = strings.ToLower(u.Host)
		return strings.TrimRight(u.String(), "/")
	}
	return s
}

func normalizeLLMProviderKey(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	if p == "" {
		return ""
	}
	return p
}

func normalizeLLMBaseURLKey(raw string) string {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		return ""
	}
	for _, suffix := range []string{"/v1/messages", "/chat/completions", "/responses"} {
		s = strings.TrimRight(strings.TrimSuffix(s, suffix), "/")
	}
	if u, err := url.Parse(s); err == nil && u.Scheme != "" && u.Host != "" {
		u.Scheme = strings.ToLower(u.Scheme)
		u.Host = strings.ToLower(u.Host)
		return strings.TrimRight(u.String(), "/")
	}
	return s
}
