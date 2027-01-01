package intercept

import (
	"strings"
	"testing"
)

func TestActiveHTTPToolCredentialsAreMaskedForReview(t *testing.T) {
	input := `{"url":"https://u:plantedPw1@t.example/pay?token=plantedTok2","method":"PUT","headers":{"Authorization":"Bearer plantedBearer3","Cookie":"sid=plantedSid4","X-Trace":"keep-me"},"body":"amount=5&password=plantedPw5"}`
	for _, name := range []string{"race_http", "verify_graphql"} {
		match, shown, err := (&Interceptor{}).ReviewArguments(name, []byte(input))
		if err != nil {
			t.Fatal(err)
		}
		if string(match) != input {
			t.Errorf("%s: rules no longer see the call as it runs: %s", name, match)
		}
		if strings.Contains(string(shown), "planted") {
			t.Errorf("%s: credentials shown: %s", name, shown)
		}
		for _, keep := range []string{"t.example/pay", "PUT", "Bearer", "sid=", "keep-me", "amount=5"} {
			if !strings.Contains(string(shown), keep) {
				t.Errorf("%s: %q is missing: %s", name, keep, shown)
			}
		}
	}
	if _, _, err := (&Interceptor{}).ReviewArguments("race_http", []byte(`{"headers":"x"}`)); err == nil {
		t.Error("a call that cannot be read was offered for review")
	}
}
