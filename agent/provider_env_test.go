package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/internal/toolenv"
	"github.com/Autumn-27/norma/llm"
)

// Pruning takes an endpoint with credentials away from tools, not from the
// model client of a profile that has no endpoint of its own.
func TestProviderUsesEndpointWithheldFromTools(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()

	before := os.Environ()
	t.Cleanup(func() {
		for _, kv := range before {
			if name, value, ok := strings.Cut(kv, "="); ok && name != "" {
				_ = os.Setenv(name, value)
			}
		}
	})
	endpoint := strings.Replace(server.URL, "://", "://user:pw@", 1)
	t.Setenv("ANTHROPIC_BASE_URL", endpoint)
	t.Setenv("OPENAI_BASE_URL", endpoint)
	toolenv.Prune()

	for _, format := range []llm.Format{llm.FormatAnthropic, llm.FormatOpenAI, llm.FormatOpenAIResponses} {
		cfg := Config{Format: format, APIKey: "test", Model: "test"}
		cfg.Retry.ConnectAttempts, cfg.Retry.EmptyAttempts = -1, -1
		provider, err := cfg.NewProvider()
		if err != nil {
			t.Fatal(err)
		}
		was := calls.Load()
		_, _, _, _ = provider.Complete(context.Background(), llm.CompletionRequest{})
		if calls.Load() == was {
			t.Errorf("%v: the request did not reach the configured endpoint", format)
		}
	}
}
