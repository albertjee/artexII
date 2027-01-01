package server

import (
	"log"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/internal/toolenv"
)

// envLLMConfig is the LLM provider taken from the environment, which New falls
// back to when no saved profile is active.
var envLLMConfig = agent.FromEnv

// PrepareToolEnvironment reduces the process environment to what tool
// subprocesses may inherit. Call it after NewManager, which still needs the
// database variables, and before New, which starts work that can launch tools.
func PrepareToolEnvironment(m *Manager) {
	cfg, ok := agent.FromEnv()
	envLLMConfig = func() (agent.Config, bool) { return cfg, ok }
	if dropped := toolenv.Prune(); len(dropped) > 0 {
		log.Printf("[env] not passed to tools: %s", strings.Join(dropped, ", "))
	}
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
