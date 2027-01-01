package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestAdminRotationAndStreamScope(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := &Server{m: m, jwtKey: []byte("test-only-admin-signing-key-fixture")}
	router := http.NewServeMux()
	router.HandleFunc("POST /api/auth/init", s.authInit)
	router.HandleFunc("POST /api/auth/change-password", s.authChangePassword)
	router.HandleFunc("POST /api/stream-ticket", s.issueStreamTicket)
	for _, path := range []string{"/api/logs/stream", "/api/tasks"} {
		router.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
	}
	handler := s.requireAuth(router)
	request := func(method, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	initialized := request("POST", "/api/auth/init", `{"password":"initial-fixture-password"}`, nil)
	if initialized.Code != 200 || len(initialized.Result().Cookies()) != 1 {
		t.Fatalf("init: %d %s", initialized.Code, initialized.Body)
	}
	// Only rows this test created: init refuses a database that has a password.
	// A leftover session version answers 401 to later tests that share it.
	defer func() {
		if _, err := m.pg.Exec(`DELETE FROM settings WHERE key IN ($1,'auth.session_version')`, authPassKey); err != nil {
			t.Errorf("remove admin credentials: %v", err)
		}
	}()
	old := initialized.Result().Cookies()[0]
	if !old.HttpOnly || old.SameSite != http.SameSiteStrictMode {
		t.Fatal("admin cookie is missing browser protections")
	}
	if r := request("GET", "/api/tasks?token="+old.Value, "", nil); r.Code != 401 {
		t.Fatalf("URL token accepted: %d", r.Code)
	}
	issued := request("POST", "/api/stream-ticket", `{"path":"/api/logs/stream?since=5"}`, old)
	if issued.Code != 200 {
		t.Fatalf("ticket: %d %s", issued.Code, issued.Body)
	}
	var ticket struct{ Ticket string }
	if err := decode(httptest.NewRequest("POST", "/", issued.Body), &ticket); err != nil {
		t.Fatal(err)
	}
	path := "/api/logs/stream?since=5&stream_ticket=" + ticket.Ticket
	if r := request("GET", path, "", nil); r.Code != 204 {
		t.Fatalf("authorized stream: %d %s", r.Code, r.Body)
	}
	if r := request("GET", "/api/logs/stream?since=1&stream_ticket="+ticket.Ticket, "", nil); r.Code != 401 {
		t.Fatalf("modified stream query accepted: %d", r.Code)
	}
	rotation := request("POST", "/api/auth/change-password", `{"old_password":"initial-fixture-password","new_password":"rotated-fixture-password"}`, old)
	if rotation.Code != 200 || len(rotation.Result().Cookies()) != 1 {
		t.Fatalf("rotation: %d %s", rotation.Code, rotation.Body)
	}
	if r := request("GET", "/api/tasks", "", old); r.Code != 401 {
		t.Fatalf("old session accepted: %d", r.Code)
	}
	if r := request("GET", path, "", nil); r.Code != 401 {
		t.Fatalf("old stream ticket accepted: %d", r.Code)
	}
	if r := request("GET", "/api/tasks", "", rotation.Result().Cookies()[0]); r.Code != 204 {
		t.Fatalf("new cookie rejected: %d", r.Code)
	}
}

func TestRecoverRerunTranscriptsOnBothSidesOfCommit(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	for _, committed := range []bool{false, true} {
		name := "exp1-worker-i1.jsonl"
		transcript := filepath.Join(m.dir, "transcripts", name)
		writeTestFile(t, transcript, "local test transcript")
		stage, err := stageRerunTranscripts(m.dir, newBackupRestoreID(), []string{name})
		if err != nil {
			t.Fatal(err)
		}
		if committed {
			tx, err := m.pg.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if err := db.RecordRerunCommit(tx, stage.id); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
		if err := recoverRerunTranscripts(m.dir, m.pg); err != nil {
			t.Fatal(err)
		}
		_, err = os.Stat(transcript)
		if (committed && !os.IsNotExist(err)) || (!committed && err != nil) {
			t.Fatalf("committed=%t transcript stat: %v", committed, err)
		}
		if _, err := os.Stat(stage.root); !os.IsNotExist(err) {
			t.Fatalf("staging remains after recovery: %v", err)
		}
		if recorded, err := m.pg.LocalOperationCommitted(context.Background(), "rerun", stage.id); err != nil || recorded {
			t.Fatalf("stale commit marker: %t (%v)", recorded, err)
		}
	}
}
