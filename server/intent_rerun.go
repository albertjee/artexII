package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
)

var errNoRerunIntents = errors.New("no rerunnable intents")

type intentRerun struct {
	beforeCommit func()
	ctx          context.Context
	task         *Task
	id           int64
	batch        bool
	fresh        bool
	count        int
}

func (rerun *intentRerun) apply(tx *sql.Tx, dataDir string) (*rerunTranscriptStage, error) {
	ids, err := rerun.task.Store.ReopenRerunIntents(tx, rerun.id, rerun.batch, rerun.fresh)
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, errNoRerunIntents
	}
	rerun.count = len(ids)
	if !rerun.fresh {
		return nil, nil
	}

	var targets []string
	for _, id := range ids {
		base := filepath.Join(dataDir, "transcripts", agent.WorkerSessionID(rerun.task.ExpID, id))
		for _, path := range []string{base + ".jsonl", base} {
			info, err := os.Lstat(path)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if (path == base && !info.IsDir()) || (path != base && !info.Mode().IsRegular()) {
				return nil, fmt.Errorf("unexpected transcript type at %s", path)
			}
			targets = append(targets, filepath.Base(path))
		}
	}
	if len(targets) == 0 {
		return nil, nil
	}
	id := newBackupRestoreID()
	if err := pgdb.RecordRerunCommit(tx, id); err != nil {
		return nil, err
	}
	return stageRerunTranscripts(dataDir, id, targets)
}

func (s *Server) rerunIntent(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad intent id")
		return
	}
	s.rerunIntents(w, r, id, false)
}

func (s *Server) rerunBlocked(w http.ResponseWriter, r *http.Request) {
	s.rerunIntents(w, r, 0, true)
}

func (s *Server) rerunIntents(w http.ResponseWriter, r *http.Request, id int64, batch bool) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var body struct {
		Fresh bool `json:"fresh"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	if err := decoder.Decode(&body); err != io.EOF {
		if err != nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
			writeErr(w, http.StatusBadRequest, "invalid rerun request")
			return
		}
	}
	rerun := &intentRerun{ctx: r.Context(), task: t, id: id, batch: batch, fresh: body.Fresh}
	queued, err := s.admitTaskWithRerun(t, "resume", false, false, "", false, 0, false, rerun)
	if errors.Is(err, errNoRerunIntents) {
		if batch {
			writeJSON(w, http.StatusOK, map[string]any{"id": t.ID, "reopened": 0, "queued": false})
		} else {
			writeErr(w, http.StatusConflict, "intent is not in a rerunnable state (only blocked/exhausted/stopped can be rerun)")
		}
		return
	}
	if errors.Is(err, errTaskAdmissionDeleting) {
		writeErr(w, http.StatusConflict, "task is being deleted; cannot rerun intents")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	reopened := id
	if batch {
		reopened = int64(rerun.count)
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": t.ID, "reopened": reopened, "queued": queued})
}
