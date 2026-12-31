package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestFreshRerunCommitsHistoryWithAdmission(t *testing.T) {
	for _, mode := range []string{"admission fails", "database delete fails", "batch delete fails", "transcript remove fails", "malformed request", "successful fresh rerun"} {
		t.Run(mode, func(t *testing.T) {
			m, err := NewManager(t.TempDir(), "")
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			task, err := m.CreateTask("qa rerun", "local fixture", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			iid, err := task.Store.AddIntent(map[string]any{"summary": "retry"}, 1, nil, "planner")
			if err != nil {
				t.Fatal(err)
			}
			if err = task.Store.SetIntentBlockedReason(iid, "network_unavailable"); err != nil {
				t.Fatal(err)
			}
			if err = m.SetTaskStatus(task.ID, "done"); err != nil {
				t.Fatal(err)
			}
			if _, err = m.pg.Exec("INSERT INTO activity(exploration_id,node_id,worker,kind,summary) VALUES($1,$2,'fixture','text','old activity')", task.ExpID, iid); err != nil {
				t.Fatal(err)
			}
			base := filepath.Join(m.dir, "transcripts", agent.WorkerSessionID(task.ExpID, iid))
			if err = os.MkdirAll(base, 0700); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(base, "messages.jsonl"), []byte("old transcript directory"), 0600); err != nil {
				t.Fatal(err)
			}
			if mode == "transcript remove fails" {
				if err = os.MkdirAll(base+".jsonl", 0700); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(base+".jsonl", "child"), []byte("old transcript"), 0600); err != nil {
					t.Fatal(err)
				}
			} else if err = os.WriteFile(base+".jsonl", []byte("old transcript"), 0600); err != nil {
				t.Fatal(err)
			}
			body := `{"fresh":true}`
			switch mode {
			case "admission fails":
				_, err = m.pg.Exec("UPDATE tasks SET deleted_at=now() WHERE id=$1", task.ID)
			case "database delete fails", "batch delete fails":
				_, err = m.pg.Exec("CREATE OR REPLACE FUNCTION qa_forbid_delete() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'fixture blocked delete'; END$$; CREATE TRIGGER qa_delete BEFORE DELETE ON activity FOR EACH ROW EXECUTE FUNCTION qa_forbid_delete()")
				defer m.pg.Exec("DROP TRIGGER IF EXISTS qa_delete ON activity; DROP FUNCTION IF EXISTS qa_forbid_delete()")
			case "malformed request":
				body = `{"fresh":"bad","fresh":true}`
			}
			if err != nil {
				t.Fatal(err)
			}
			s := newAdmissionTestServer(m, nil)
			req := httptest.NewRequest(http.MethodPost, "/rerun", strings.NewReader(body))
			req.SetPathValue("id", task.ID)
			req.SetPathValue("iid", fmt.Sprint(iid))
			rec := httptest.NewRecorder()
			if mode == "batch delete fails" {
				s.rerunBlocked(rec, req)
			} else {
				s.rerunIntent(rec, req)
			}
			node, err := task.Store.GetNode(iid)
			if err != nil || node == nil {
				t.Fatalf("get node: %v", err)
			}
			var count int
			if err = m.pg.QueryRow("SELECT count(*) FROM activity WHERE exploration_id=$1 AND node_id=$2", task.ExpID, iid).Scan(&count); err != nil {
				t.Fatal(err)
			}
			_, transcriptErr := os.Stat(base + ".jsonl")
			_, dirErr := os.Stat(base)
			t.Logf("status=%d state=%s activity=%d transcriptPresent=%t directoryPresent=%t body=%s", rec.Code, node.State, count, transcriptErr == nil, dirErr == nil, rec.Body.String())
			switch mode {
			case "successful fresh rerun":
				if rec.Code != 200 || count != 0 || !os.IsNotExist(transcriptErr) || !os.IsNotExist(dirErr) {
					t.Fatal("fresh rerun did not clear fixture history")
				}
			case "malformed request":
				if rec.Code != 400 || count != 1 || transcriptErr != nil || node.State != "blocked" {
					t.Fatal("malformed request mutated history")
				}
			default:
				if rec.Code != 500 || count != 1 || transcriptErr != nil || dirErr != nil || node.State != "blocked" {
					t.Fatal("failed rerun mutated history or state, or reported success")
				}
			}
		})
	}
}
