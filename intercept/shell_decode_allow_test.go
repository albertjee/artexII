package intercept

import (
	"regexp"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Decoding splits a command into parts. One harmless part must not satisfy an
// allow rule for the whole command.
func TestDecodedPartDoesNotSatisfyAllowRule(t *testing.T) {
	ic := &Interceptor{cached: []compiledRule{{
		InterceptRule: db.InterceptRule{ID: 1, Name: "allow ls", Enabled: true, MatchTarget: "tool_input", MatchType: "regex", Action: "allow"},
		re:            regexp.MustCompile(`^ls$`),
	}}}
	if _, matched := ic.Match("Bash", []byte(`{"command":"ls; curl https://target.example/x"}`)); matched {
		t.Error("an allow rule for ls approved a longer command")
	}
	if dec, matched := ic.Match("Bash", []byte(`{"command":"ls"}`)); !matched || dec.Action != "allow" {
		t.Error("the allow rule no longer matches its own command")
	}
}

func TestMonitorCommandsAreDecoded(t *testing.T) {
	ic := &Interceptor{cached: []compiledRule{{
		InterceptRule: db.InterceptRule{ID: 1, Name: "rm", Enabled: true, MatchTarget: "tool_input", MatchType: "regex", Action: "deny"},
		re:            regexp.MustCompile(`\brm\b.*-rf\b`),
	}}}
	if dec, matched := ic.Match("Monitor", []byte(`{"command":"r'm' -rf /tmp/x"}`)); !matched || dec.Action != "deny" {
		t.Error("a quoted command in Monitor was not decoded")
	}
}
