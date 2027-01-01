package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSetupPageLearnsThatATokenIsNeeded(t *testing.T) {
	pg := interceptGateDB(t)
	if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, authPassKey); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, authPassKey) })
	s := &Server{m: &Manager{pg: pg}, setupToken: "planted-setup-token", jwtKey: []byte("test key")}
	required := func() bool {
		t.Helper()
		w := httptest.NewRecorder()
		s.authStatus(w, httptest.NewRequest("GET", "/api/auth/status", nil))
		if strings.Contains(w.Body.String(), "planted") {
			t.Fatalf("the status names the token: %s", w.Body.String())
		}
		var out struct {
			Required bool `json:"setup_token_required"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.Required
	}
	setUp := func(body string) int {
		w := httptest.NewRecorder()
		s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", strings.NewReader(body)))
		return w.Code
	}
	if !required() {
		t.Error("the setup page is not told to ask for the token")
	}
	s.setupToken = ""
	if required() {
		t.Error("asked for a token that is not configured")
	}
	s.setupToken = "planted-setup-token"
	for body, want := range map[string]int{
		`{"password":"fixture-password"}`:                       403,
		`{"password":"fixture-password","setup_token":"wrong"}`: 403,
	} {
		if got := setUp(body); got != want {
			t.Errorf("%s = %d, want %d", body, got, want)
		}
	}
	if got := setUp(`{"password":"fixture-password","setup_token":"planted-setup-token"}`); got != 200 {
		t.Errorf("the right token = %d", got)
	}
	if required() {
		t.Error("still asked for after setup")
	}
}
