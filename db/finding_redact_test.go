package db

import (
	"context"
	"strings"
	"testing"
)

func TestRedactFindingSecrets(t *testing.T) {
	in := `Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.signature123` +
		` and token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig456`
	out := redactFindingSecrets(in)
	if strings.Contains(out, "eyJ") || strings.Contains(out, "signature123") || strings.Contains(out, "sig456") {
		t.Fatalf("secret leaked in redacted text: %s", out)
	}
	if !strings.Contains(out, "Bearer [REDACTED_JWT]") || strings.Count(out, "[REDACTED_JWT]") != 2 {
		t.Fatalf("unexpected redaction result: %s", out)
	}
	opaque := "Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345"
	if got := redactFindingSecrets(opaque); !strings.Contains(got, "Bearer [REDACTED]") {
		t.Fatalf("opaque bearer token not redacted: %s", got)
	}
}

func TestRecordFindingRequiresTrafficWhenGateEnabled(t *testing.T) {
	t.Setenv("ARTEX_REQUIRE_FINDING_TRAFFIC", "1")
	_, err := RecordFindingTx(context.Background(), nil, RecordFindingInput{}, nil)
	if err == nil || !strings.Contains(err.Error(), "ARTEX_REQUIRE_FINDING_TRAFFIC") {
		t.Fatalf("expected traffic gate error, got %v", err)
	}
}
