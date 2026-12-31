package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/Autumn-27/artex/db"
)

const rerunStageDir = ".rerun-staging"

var rerunTranscriptName = regexp.MustCompile(`^exp[0-9]+-worker-i[0-9]+([.]jsonl)?$`)
var localOperationName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

type rerunTranscriptStage struct {
	id      string
	root    string
	targets []string
}

func stageRerunTranscripts(dataDir, id string, targets []string) (*rerunTranscriptStage, error) {
	if len(targets) == 0 {
		return nil, nil
	}
	root := filepath.Join(dataDir, rerunStageDir)
	if err := os.MkdirAll(root, archiveDirMode); err != nil {
		return nil, err
	}
	stage := &rerunTranscriptStage{id: id, root: filepath.Join(root, id), targets: targets}
	if err := os.Mkdir(stage.root, archiveDirMode); err != nil {
		return nil, err
	}
	if err := os.Mkdir(stage.payload(), archiveDirMode); err != nil {
		return nil, err
	}
	journalTemp := filepath.Join(stage.root, "journal.tmp")
	if err := writeArchiveJournal(journalTemp, targets); err != nil {
		return nil, err
	}
	if err := os.Rename(journalTemp, filepath.Join(stage.root, "journal.json")); err != nil {
		return nil, err
	}
	for _, name := range targets {
		source := filepath.Join(dataDir, "transcripts", name)
		if err := os.Rename(source, filepath.Join(stage.payload(), name)); err != nil {
			return nil, errors.Join(err, stage.finish(dataDir, false))
		}
	}
	return stage, nil
}

func (s *rerunTranscriptStage) payload() string {
	return filepath.Join(s.root, "payload")
}

func (s *rerunTranscriptStage) finish(dataDir string, committed bool) error {
	if s == nil {
		return nil
	}
	if !committed {
		for _, name := range s.targets {
			source := filepath.Join(s.payload(), name)
			destination := filepath.Join(dataDir, "transcripts", name)
			if _, err := os.Lstat(source); errors.Is(err, fs.ErrNotExist) {
				if _, err := os.Lstat(destination); err != nil {
					return fmt.Errorf("verify unstaged transcript %s: %w", name, err)
				}
				continue
			} else if err != nil {
				return err
			}
			if _, err := os.Lstat(destination); !errors.Is(err, fs.ErrNotExist) {
				if err != nil {
					return err
				}
				return fmt.Errorf("cannot restore staged transcript %s: destination already exists", name)
			}
			if err := os.Rename(source, destination); err != nil {
				return err
			}
		}
	}
	// Keep the journal intact if deleting the payload fails midway.
	if err := os.RemoveAll(s.payload()); err != nil {
		return err
	}
	return os.RemoveAll(s.root)
}

func recoverRerunTranscripts(dataDir string, pg *db.DB) error {
	root := filepath.Join(dataDir, rerunStageDir)
	entries, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() || !localOperationName.MatchString(entry.Name()) {
			return fmt.Errorf("unexpected rerun stage %q", entry.Name())
		}
		stage := &rerunTranscriptStage{id: entry.Name(), root: filepath.Join(root, entry.Name())}
		raw, err := os.ReadFile(filepath.Join(stage.root, "journal.json"))
		if errors.Is(err, fs.ErrNotExist) {
			// An interrupted stage creation cannot have moved any files.
			files, err := os.ReadDir(stage.payload())
			if len(files) != 0 || (err != nil && !errors.Is(err, fs.ErrNotExist)) {
				return fmt.Errorf("rerun stage %s has an unreadable or nonempty payload without a journal", stage.id)
			}
		} else if err != nil {
			return err
		} else if err := json.Unmarshal(raw, &stage.targets); err != nil {
			return fmt.Errorf("read rerun stage %s: %w", stage.id, err)
		}
		for _, name := range stage.targets {
			if !rerunTranscriptName.MatchString(name) {
				return fmt.Errorf("invalid staged transcript name %q", name)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		committed, err := pg.LocalOperationCommitted(ctx, "rerun", stage.id)
		cancel()
		if err != nil {
			return err
		}
		if err := stage.finish(dataDir, committed); err != nil {
			return err
		}
		_ = pg.ForgetLocalOperation(context.Background(), "rerun", stage.id)
	}
	return nil
}
