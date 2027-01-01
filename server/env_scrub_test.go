package server

import "testing"

func TestSavedKeyAllowedForEndpoint(t *testing.T) {
	t.Parallel()
	if !savedKeyAllowedForEndpoint("openai", "https://api.openai.com/v1", "", "openai", "https://api.openai.com/v1/chat/completions", "") {
		t.Fatal("same normalized endpoint should be allowed")
	}
	if !savedKeyAllowedForEndpoint("anthropic", "https://api.anthropic.com", "http://127.0.0.1:8080", "", "", "") {
		t.Fatal("omitted provider/base_url/proxy should keep saved endpoint")
	}
	if !savedKeyAllowedForEndpoint("openai", "http://internal-llm:8000/v1", "http://proxy.corp:3128", "openai", "http://internal-llm:8000/v1", "http://PROXY.CORP:3128/") {
		t.Fatal("same normalized proxy should be allowed")
	}
	if savedKeyAllowedForEndpoint("openai", "https://api.openai.com/v1", "", "openai", "https://evil.example/v1", "") {
		t.Fatal("different base_url must not reuse saved API key")
	}
	if savedKeyAllowedForEndpoint("openai", "https://api.openai.com/v1", "", "anthropic", "https://api.openai.com/v1", "") {
		t.Fatal("different provider must not reuse saved API key")
	}
	if savedKeyAllowedForEndpoint("openai", "http://internal-llm:8000/v1", "", "openai", "http://internal-llm:8000/v1", "http://attacker.example:8080") {
		t.Fatal("injected proxy must not reuse saved API key")
	}
	if savedKeyAllowedForEndpoint("openai", "http://internal-llm:8000/v1", "http://proxy-a:3128", "openai", "http://internal-llm:8000/v1", "http://proxy-b:3128") {
		t.Fatal("different proxy must not reuse saved API key")
	}
}
