package server

import (
	"archive/tar"
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/klauspost/compress/zstd"
)

// One-click backup / restore (data migration).
//
// A backup package is a tar.zst with this layout:
//
//	db/<table>.copy   COPY text data of each PostgreSQL table (large tables are split into parts suffixed .000001…)
//	files/<rel>       the data directory (task workspaces, sessions, traffic, evidence, archive packages, MITM CA…)
//	skills/<name>/…   skill directories
//	manifest.json     written last: table structure, parts and row counts, source data directory, list of top-level entries
//
// Restore takes two steps: the upload is only unpacked into <data>/.restore-pending and checked
// against the current schema, then a restart is requested. The actual replacement is done by
// ApplyPendingRestore on the next start, before any component opens the data: at that point the
// agents, the traffic proxy and the SQLite index have not touched the data directory yet, which
// is what makes the swap safe. The database is replaced as a whole inside one transaction; on
// failure the original data is left untouched.

const (
	backupFormat         = 2
	backupManifestName   = "manifest.json"
	backupPendingDir     = ".restore-pending"
	backupUploadPrefix   = ".restore-upload-"
	backupPreviousDir    = ".restore-previous"
	backupCompletePrefix = ".restore-complete-"
	backupDBDoneMarker   = ".db-restored"
	backupRestoreIDFile  = ".restore-id"
	backupMaxFiles       = 20_000_000
	backupTrafficIndex   = "traffic/_index" // live SQLite; exported via SnapshotIndex
)

// backupCopyChunkBytes bounds each streamed DB COPY tar entry so large tables
// flush compressed bytes to the client without disk spooling or proxy timeouts.
var backupCopyChunkBytes = 8 << 20

// backupSkipped lists data-dir paths (slash form, relative) that hold transient
// staging state rather than data. Top-level dot entries are skipped as well.
var backupSkipped = map[string]bool{
	"traffic/_delete_staging":  true,
	"archives/tasks/.staging":  true,
	"archives/tasks/.restore":  true,
	"evidence/.staging":        true,
	"traffic/_index/.snapshot": true,
}

type backupTableEntry struct {
	pgdb.BackupTable
	Parts int `json:"parts,omitempty"`
}

var portableReconnect = []string{"LLM and search providers", "Proxy routes", "MCP integrations", "Notification channels", "Target authentication", "API access tokens"}

var errRestoreRolledBack = errors.New("database restore rolled back")

type backupManifest struct {
	Reconnect []string           `json:"reconnect,omitempty"`
	Portable  bool               `json:"portable,omitempty"`
	Format    int                `json:"format"`
	Version   string             `json:"version"`
	CreatedAt time.Time          `json:"created_at"`
	DataDir   string             `json:"data_dir"`
	Separator string             `json:"separator"`
	Tables    []backupTableEntry `json:"tables"`
	Entries   []string           `json:"entries"`
	Skills    []string           `json:"skills"`
}

// backupMu serializes export and restore staging: two concurrent restores
// would race on the pending directory, and an export racing a restore upload
// is never what the operator meant.
var backupMu sync.Mutex

// BackupRestoreResult is the outcome of the boot-time restore, reported to the
// UI after the restart that applied it.
type BackupRestoreResult struct {
	Reconnect []string  `json:"reconnect,omitempty"`
	ID        string    `json:"id,omitempty"`
	Applied   bool      `json:"applied"`
	Error     string    `json:"error,omitempty"`
	At        time.Time `json:"at"`
	Source    string    `json:"source_version,omitempty"`
	Created   time.Time `json:"backup_created_at,omitempty"`
}

var (
	bootRestoreMu sync.Mutex
	bootRestore   *BackupRestoreResult
)

// SetBootRestoreResult is called once by main with ApplyPendingRestore's result.
func SetBootRestoreResult(result *BackupRestoreResult) {
	bootRestoreMu.Lock()
	defer bootRestoreMu.Unlock()
	bootRestore = result
}

func bootRestoreResult() *BackupRestoreResult {
	bootRestoreMu.Lock()
	defer bootRestoreMu.Unlock()
	return bootRestore
}

// GET /api/system/backup/status
func (s *Server) backupStatus(w http.ResponseWriter, r *http.Request) {
	_, err := os.Stat(filepath.Join(s.m.dir, backupPendingDir))
	writeJSON(w, 200, map[string]any{"pending": err == nil, "last_restore": bootRestoreResult()})
}

// GET|HEAD /api/system/backup/export streams the backup package. Errors after
// the first byte abort the connection so a partial file never looks complete.
func (s *Server) backupExport(w http.ResponseWriter, r *http.Request) {
	s.serveBackup(w, r, nil)
}

func (s *Server) backupFullExport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid backup request")
		return
	}
	passphrase := r.PostForm.Get("passphrase")
	if len(passphrase) < 12 || len(passphrase) > 1024 {
		writeErr(w, http.StatusBadRequest, "backup passphrase must be 12–1024 bytes")
		return
	}
	recipient, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid backup passphrase")
		return
	}
	s.serveBackup(w, r, recipient)
}

func (s *Server) serveBackup(w http.ResponseWriter, r *http.Request, recipient *age.ScryptRecipient) {
	if s.pg(w) == nil {
		return
	}
	if !backupMu.TryLock() {
		w.Header().Set("X-Artex-Error-Code", "backup_busy")
		writeProductError(w, 409, "backup_busy", "a backup or restore is already in progress", nil)
		return
	}
	defer backupMu.Unlock()
	active, err := s.m.pg.CountActiveTasks(r.Context())
	if err != nil {
		log.Printf("[backup] failed to check for running tasks: %v", err)
		writeProductError(w, 500, "data_unavailable", "failed to check for running tasks", nil)
		return
	}
	if active > 0 {
		w.Header().Set("X-Artex-Error-Code", "backup_active_tasks")
		writeProductError(w, 409, "backup_active_tasks", "there are running or queued tasks that are not paused; pause them or wait for them to finish before downloading a backup", map[string]any{"count": active})
		return
	}
	name := "artex-backup-" + time.Now().Format("20060102-150405") + ".tar.zst"
	if recipient == nil {
		w.Header().Set("Content-Type", "application/zstd")
	} else {
		name += ".age"
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	setFileDisposition(w, "attachment", name)
	if r.Method == http.MethodHead {
		return
	}
	started := time.Now()
	var errExport error
	if recipient == nil {
		errExport = s.writeBackup(r.Context(), w, true)
	} else {
		var encrypted io.WriteCloser
		encrypted, errExport = age.Encrypt(w, recipient)
		if errExport == nil {
			errExport = s.writeBackup(r.Context(), encrypted, false)
			if errExport == nil {
				errExport = encrypted.Close()
			}
		}
	}
	if errExport != nil {
		log.Printf("[backup] export failed: %v", errExport)
		panic(http.ErrAbortHandler)
	}
	log.Printf("[backup] exported backup %s (%s)", name, time.Since(started).Round(time.Millisecond))
}

func (s *Server) writeBackup(ctx context.Context, out io.Writer, portable bool) error {
	encoder, err := zstd.NewWriter(out, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderCRC(true))
	if err != nil {
		return err
	}
	flusher, _ := out.(http.Flusher)
	tw := tar.NewWriter(encoder)
	manifest := backupManifest{
		Format: backupFormat, Portable: portable, Version: BuildVersion, CreatedAt: time.Now().UTC(),
		DataDir: s.m.dir, Separator: string(filepath.Separator), Entries: []string{}, Skills: []string{},
	}
	if portable {
		manifest.Reconnect = portableReconnect
	}
	chunkMax := backupCopyChunkBytes
	if chunkMax <= 0 {
		chunkMax = 8 << 20
	}
	var copyBuf []byte
	dump := s.m.pg.DumpTables
	if portable {
		dump = s.m.pg.DumpPortableTables
	}
	err = dump(ctx, func(table pgdb.BackupTable, copyTo func(io.Writer) (int64, error)) error {
		cw := copyChunkWriter{
			tw:       tw,
			encoder:  encoder,
			flusher:  flusher,
			table:    table.Name,
			modTime:  manifest.CreatedAt,
			buf:      copyBuf[:0],
			chunkMax: chunkMax,
		}
		rows, copyErr := copyTo(&cw)
		if copyErr != nil {
			return copyErr
		}
		parts, err := cw.finish()
		if err != nil {
			return err
		}
		copyBuf = cw.buf[:0]
		table.Rows = rows
		entry := backupTableEntry{BackupTable: table}
		if parts > 1 {
			entry.Parts = parts
		}
		manifest.Tables = append(manifest.Tables, entry)
		return nil
	})
	if err != nil {
		return err
	}
	snapshot := ""
	if tr := s.m.Traffic(); tr != nil {
		spool, err := os.MkdirTemp(s.m.dir, ".backup-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(spool)
		snapshot = filepath.Join(spool, "index.sqlite")
		if err := tr.SnapshotIndex(snapshot); err != nil {
			return fmt.Errorf("snapshot traffic index: %w", err)
		}
		if err := addBackupFile(tw, snapshot, "files/"+backupTrafficIndex+"/index.sqlite"); err != nil {
			return err
		}
		if err := encoder.Flush(); err != nil {
			return err
		}
		if flusher != nil {
			flusher.Flush()
		}
	}
	err = walkBackupTree(s.m.dir, func(relative string, info fs.FileInfo) (bool, error) {
		if portable {
			switch strings.ToLower(relative) {
			case "traffic/_ca", jwtKeyFilename, "config.json":
				return false, nil
			}
		}
		if !strings.Contains(relative, "/") {
			if strings.HasPrefix(relative, ".") {
				return false, nil
			}
			manifest.Entries = append(manifest.Entries, relative)
		}
		if backupSkipped[relative] || (snapshot != "" && relative == backupTrafficIndex) {
			return false, nil
		}
		return true, addBackupEntry(tw, filepath.Join(s.m.dir, filepath.FromSlash(relative)), "files/"+relative, info)
	})
	if err != nil {
		return err
	}
	if s.skillDir != "" {
		err = walkBackupTree(s.skillDir, func(relative string, info fs.FileInfo) (bool, error) {
			if strings.HasPrefix(relative, ".") {
				return false, nil
			}
			if !strings.Contains(relative, "/") {
				if !info.IsDir() {
					return false, nil
				}
				manifest.Skills = append(manifest.Skills, relative)
			}
			return true, addBackupEntry(tw, filepath.Join(s.skillDir, filepath.FromSlash(relative)), "skills/"+relative, info)
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: backupManifestName, Mode: archiveFileMode, Size: int64(len(raw)), ModTime: manifest.CreatedAt, Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	if _, err := tw.Write(raw); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return encoder.Close()
}

func backupTableCopyPath(table string, part int) string {
	if part == 0 {
		return "db/" + table + ".copy"
	}
	return fmt.Sprintf("db/%s.copy.%06d", table, part)
}

func backupTablesOnly(entries []backupTableEntry) []pgdb.BackupTable {
	tables := make([]pgdb.BackupTable, len(entries))
	for i, entry := range entries {
		tables[i] = entry.BackupTable
	}
	return tables
}

type copyChunkWriter struct {
	tw       *tar.Writer
	encoder  *zstd.Encoder
	flusher  http.Flusher
	table    string
	modTime  time.Time
	buf      []byte
	chunkMax int
	parts    int
}

func (w *copyChunkWriter) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		space := w.chunkMax - len(w.buf)
		n := min(space, len(p))
		w.buf = append(w.buf, p[:n]...)
		p = p[n:]
		if len(w.buf) == w.chunkMax {
			if err := w.flushChunk(); err != nil {
				return total - len(p), err
			}
		}
	}
	return total, nil
}

func (w *copyChunkWriter) finish() (int, error) {
	if len(w.buf) > 0 || w.parts == 0 {
		if err := w.flushChunk(); err != nil {
			return w.parts, err
		}
	}
	return w.parts, nil
}

func (w *copyChunkWriter) flushChunk() error {
	header := &tar.Header{
		Name:     backupTableCopyPath(w.table, w.parts),
		Mode:     archiveFileMode,
		Size:     int64(len(w.buf)),
		ModTime:  w.modTime,
		Typeflag: tar.TypeReg,
	}
	if err := w.tw.WriteHeader(header); err != nil {
		return err
	}
	if len(w.buf) > 0 {
		if _, err := w.tw.Write(w.buf); err != nil {
			return err
		}
	}
	w.buf = w.buf[:0]
	w.parts++
	if err := w.encoder.Flush(); err != nil {
		return err
	}
	if w.flusher != nil {
		w.flusher.Flush()
	}
	return nil
}

// walkBackupTree visits root's descendants in lexical order with slash-form
// relative paths. visit returns false to skip an entry (and its subtree).
// Symlinks are skipped: the package format only carries files and directories.
func walkBackupTree(root string, visit func(relative string, info fs.FileInfo) (bool, error)) error {
	return filepath.WalkDir(root, func(current string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if current != root && errors.Is(walkErr, fs.ErrNotExist) {
				return nil // removed while walking (an agent cleaned up)
			}
			return walkErr
		}
		relative, err := filepath.Rel(root, current)
		if err != nil || relative == "." {
			return err
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			log.Printf("[backup] ignoring symlink: %s", current)
			return nil
		}
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return nil
		}
		keep, err := visit(filepath.ToSlash(relative), info)
		if err != nil {
			return err
		}
		if !keep && info.IsDir() {
			return filepath.SkipDir
		}
		return nil
	})
}

func addBackupFile(tw *tar.Writer, path, name string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	return addBackupEntry(tw, path, name, info)
}

func addBackupEntry(tw *tar.Writer, path, name string, info fs.FileInfo) error {
	header, err := tar.FileInfoHeader(info, "")
	if err != nil {
		return err
	}
	header.Name = name
	header.Uname, header.Gname = "", ""
	if info.IsDir() {
		header.Name += "/"
		return tw.WriteHeader(header)
	}
	input, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // removed between listing and opening
	}
	if err != nil {
		return err
	}
	defer input.Close()
	if err := tw.WriteHeader(header); err != nil {
		return err
	}
	// Exactly the stat'ed size: a file still being appended to is cut at that
	// point instead of overflowing its tar entry.
	if _, err := io.CopyN(tw, input, header.Size); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	return nil
}

// POST /api/system/backup/restore — body is the raw .tar.zst package.
func (s *Server) backupRestore(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	if _, running := updHub.snapshot(); running {
		writeProductError(w, 409, "backup_update_running", "an update is in progress; the backup cannot be restored now", nil)
		return
	}
	if !backupMu.TryLock() {
		writeProductError(w, 409, "backup_busy", "a backup or restore is already in progress", nil)
		return
	}
	defer backupMu.Unlock()
	reader, encrypted, err := backupUploadReader(r)
	if err != nil {
		writeProductError(w, 400, "backup_invalid", err.Error(), nil)
		return
	}
	manifest, restoreID, err := s.stageBackupUpload(r.Context(), reader, encrypted)
	if err != nil {
		log.Printf("[backup] restore package validation failed: %v", err)
		writeProductError(w, 400, "backup_invalid", "invalid backup package: "+err.Error(), map[string]any{"message": err.Error()})
		return
	}
	log.Printf("[backup] backup received (version %s, created at %s); restarting to finish the restore", manifest.Version, manifest.CreatedAt.Format(time.RFC3339))
	writeJSON(w, 202, map[string]any{"ok": true, "restore_id": restoreID, "version": manifest.Version, "created_at": manifest.CreatedAt})
	go func() {
		time.Sleep(500 * time.Millisecond)
		requestRestart()
	}()
}

func backupUploadReader(r *http.Request) (io.Reader, bool, error) {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		reader := bufio.NewReader(r.Body)
		magic, _ := reader.Peek(len("age-encryption.org/"))
		if string(magic) == "age-encryption.org/" {
			return nil, false, errors.New("an encrypted backup requires its passphrase")
		}
		return reader, false, nil
	}
	multipart, err := r.MultipartReader()
	if err != nil {
		return nil, false, errors.New("invalid encrypted backup upload")
	}
	part, err := multipart.NextPart()
	if err != nil || part.FormName() != "passphrase" {
		return nil, false, errors.New("an encrypted backup requires its passphrase")
	}
	passphrase, err := io.ReadAll(io.LimitReader(part, 1025))
	if err != nil || len(passphrase) == 0 || len(passphrase) > 1024 {
		return nil, false, errors.New("invalid backup passphrase")
	}
	part.Close()
	identity, err := age.NewScryptIdentity(string(passphrase))
	if err != nil {
		return nil, false, errors.New("invalid backup passphrase")
	}
	identity.SetMaxWorkFactor(18)
	part, err = multipart.NextPart()
	if err != nil || part.FormName() != "backup" {
		return nil, false, errors.New("encrypted backup file is missing")
	}
	reader, err := age.Decrypt(part, identity)
	if err != nil {
		return nil, false, errors.New("could not decrypt backup with that passphrase")
	}
	return reader, true, nil
}

func newBackupRestoreID() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err == nil {
		return hex.EncodeToString(raw[:])
	}
	return fmt.Sprintf("%d", time.Now().UnixNano())
}

func (s *Server) stageBackupUpload(ctx context.Context, body io.Reader, encrypted bool) (*backupManifest, string, error) {
	upload, err := os.MkdirTemp(s.m.dir, backupUploadPrefix)
	if err != nil {
		return nil, "", err
	}
	staged := false
	defer func() {
		if !staged {
			_ = os.RemoveAll(upload)
		}
	}()
	if err := extractTarZst(body, upload, backupMaxFiles); err != nil {
		return nil, "", fmt.Errorf("unpack failed: %w", err)
	}
	if encrypted {
		// Tar can finish before the authenticated encryption stream reaches EOF.
		if _, err := io.Copy(io.Discard, body); err != nil {
			return nil, "", fmt.Errorf("verify encrypted backup: %w", err)
		}
	}
	for _, name := range []string{backupDBDoneMarker, backupRestoreIDFile} {
		if _, err := os.Lstat(filepath.Join(upload, name)); !errors.Is(err, fs.ErrNotExist) {
			return nil, "", fmt.Errorf("backup contains a reserved restore control file: %s", name)
		}
	}
	manifest, err := readBackupManifest(upload)
	if err != nil {
		return nil, "", err
	}
	if err := validateUploadedFiles(upload, manifest); err != nil {
		return nil, "", err
	}
	if err := s.m.pg.CheckRestoreTables(ctx, backupTablesOnly(manifest.Tables)); err != nil {
		return nil, "", err
	}
	restoreID := newBackupRestoreID()
	if err := os.WriteFile(filepath.Join(upload, backupRestoreIDFile), []byte(restoreID), archiveFileMode); err != nil {
		return nil, "", err
	}
	pending := filepath.Join(s.m.dir, backupPendingDir)
	oldPending := upload + "-old"
	hadPending := false
	if _, err := os.Lstat(pending); err == nil {
		if err := os.Rename(pending, oldPending); err != nil {
			return nil, "", err
		}
		hadPending = true
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, "", err
	}
	if err := os.Rename(upload, pending); err != nil {
		if hadPending {
			_ = os.Rename(oldPending, pending)
		}
		return nil, "", err
	}
	staged = true
	if hadPending {
		_ = os.RemoveAll(oldPending)
	}
	return manifest, restoreID, nil
}

// readBackupManifest loads and validates the manifest of an extracted package:
// every name it lists must be a single local path element that actually exists,
// so a crafted manifest cannot point the restore outside the package.
func readBackupManifest(root string) (*backupManifest, error) {
	raw, err := os.ReadFile(filepath.Join(root, backupManifestName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errors.New("manifest.json is missing (not an ARTEX backup package, or the file is incomplete)")
	}
	if err != nil {
		return nil, err
	}
	var manifest backupManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("malformed manifest.json: %w", err)
	}
	if manifest.Format < 1 || manifest.Format > backupFormat {
		return nil, fmt.Errorf("unsupported backup format version %d (the backup may come from a newer ARTEX version)", manifest.Format)
	}
	if len(manifest.Tables) == 0 {
		return nil, errors.New("the backup contains no database tables")
	}
	for _, table := range manifest.Tables {
		if !singleElement(table.Name) || len(table.Columns) == 0 {
			return nil, fmt.Errorf("invalid backup table name: %q", table.Name)
		}
		parts := max(table.Parts, 1)
		if table.Parts < 0 || parts > backupMaxFiles {
			return nil, fmt.Errorf("invalid part count for backup table %s: %d", table.Name, table.Parts)
		}
		for part := range parts {
			if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(backupTableCopyPath(table.Name, part)))); err != nil {
				return nil, fmt.Errorf("data for table %s is missing", table.Name)
			}
		}
	}
	for _, name := range manifest.Entries {
		if !singleElement(name) || strings.HasPrefix(name, ".") {
			return nil, fmt.Errorf("invalid backup entry name: %q", name)
		}
	}
	for _, name := range manifest.Skills {
		if !singleElement(name) || strings.HasPrefix(name, ".") {
			return nil, fmt.Errorf("invalid backup skill name: %q", name)
		}
	}
	return &manifest, nil
}

func validateUploadedFiles(root string, manifest *backupManifest) error {
	for _, group := range []struct {
		dir   string
		names []string
	}{{"files", manifest.Entries}, {"skills", manifest.Skills}} {
		for _, name := range group.names {
			info, err := os.Lstat(filepath.Join(root, group.dir, name))
			if err != nil {
				return fmt.Errorf("backup entry %s/%s is missing or unreadable: %w", group.dir, name, err)
			}
			if !info.IsDir() && (group.dir == "skills" || !info.Mode().IsRegular()) {
				return fmt.Errorf("backup entry %s/%s has an unexpected type", group.dir, name)
			}
		}
	}
	return nil
}

func singleElement(name string) bool {
	return name != "" && filepath.IsLocal(name) && !strings.ContainsAny(name, `/\`)
}

// ApplyPendingRestore installs a backup staged by the restore endpoint. main
// calls it before anything opens the data directory or the database. It returns
// nil when nothing was pending.
//
// The restore ID is committed in PostgreSQL with the replacement rows.
// A failed or ambiguous phase leaves the pending package available for retry.
func ApplyPendingRestore(dataDir, skillDir string) (*BackupRestoreResult, error) {
	if abs, err := filepath.Abs(dataDir); err == nil {
		dataDir = abs
	}
	pending := filepath.Join(dataDir, backupPendingDir)
	previous := filepath.Join(dataDir, backupPreviousDir)
	if _, err := os.Stat(pending); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("inspect pending restore: %w", err)
		}
		_ = os.RemoveAll(previous)
		cleanBackupUploads(dataDir)
		return nil, nil
	}
	cleanBackupUploads(dataDir)
	result := &BackupRestoreResult{At: time.Now()}
	fail := func(err error) (*BackupRestoreResult, error) {
		result.Error = err.Error()
		return result, err
	}
	idPath := filepath.Join(pending, backupRestoreIDFile)
	rawID, err := os.ReadFile(idPath)
	if errors.Is(err, fs.ErrNotExist) {
		rawID = []byte(newBackupRestoreID())
		err = os.WriteFile(idPath, rawID, archiveFileMode)
	}
	if err != nil {
		return fail(fmt.Errorf("read pending restore ID: %w", err))
	}
	result.ID = strings.TrimSpace(string(rawID))
	if !localOperationName.MatchString(result.ID) {
		return fail(errors.New("invalid pending restore ID"))
	}
	manifest, err := readBackupManifest(pending)
	if err != nil {
		return fail(err)
	}
	result.Source, result.Created = manifest.Version, manifest.CreatedAt
	if manifest.Portable {
		result.Reconnect = portableReconnect
	}
	log.Printf("[backup] starting backup restore (version %s, created at %s)", manifest.Version, manifest.CreatedAt.Format(time.RFC3339))
	if err := restoreBackupDatabase(pending, dataDir, result.ID, manifest); err != nil {
		if !errors.Is(err, errRestoreRolledBack) {
			return fail(fmt.Errorf("restore database phase incomplete: %w", err))
		}
		failed := filepath.Join(dataDir, ".restore-failed-"+result.ID)
		if renameErr := os.Rename(pending, failed); renameErr != nil {
			return fail(errors.Join(err, renameErr))
		}
		result.Error = err.Error()
		log.Printf("[backup] original data retained; restore package parked: %v", err)
		return result, nil
	}
	if err := installBackupFiles(pending, dataDir, skillDir, result.ID, manifest); err != nil {
		return fail(fmt.Errorf("database restored; file installation must finish before startup: %w", err))
	}

	// Unpublish the pending operation before deleting any of its control files.
	completed := filepath.Join(dataDir, backupCompletePrefix+result.ID)
	if err := os.Rename(pending, completed); err != nil {
		return fail(fmt.Errorf("finalize completed restore: %w", err))
	}
	for _, path := range []string{previous, completed} {
		if err := os.RemoveAll(path); err != nil {
			log.Printf("[backup] clean up completed restore files: %v", err)
		}
	}
	result.Applied = true
	log.Printf("[backup] backup restore complete")
	return result, nil
}

func cleanBackupUploads(dataDir string) {
	entries, _ := os.ReadDir(dataDir)
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), backupUploadPrefix) || strings.HasPrefix(entry.Name(), backupCompletePrefix) || strings.HasPrefix(entry.Name(), ".backup-") {
			_ = os.RemoveAll(filepath.Join(dataDir, entry.Name()))
		}
	}
}

func restoreBackupDatabase(pending, dataDir, id string, manifest *backupManifest) error {
	// Honor an already-committed restore staged by an older local binary.
	if _, err := os.Lstat(filepath.Join(pending, backupDBDoneMarker)); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	dsn, _, err := pgdb.DSN()
	if err != nil {
		return err
	}
	pg, err := pgdb.Open(dsn)
	if err != nil {
		return err
	}
	defer pg.Close()
	if err := recoverRerunTranscripts(dataDir, pg); err != nil {
		return err
	}
	committed, err := pg.LocalOperationCommitted(context.Background(), "restore", id)
	if err != nil || committed {
		return err
	}
	// Created outside schema.sql; a fresh target database does not have them yet.
	if err := pg.EnsureLLMRecordsTable(); err != nil {
		return err
	}
	if err := pg.EnsureLLMUsageTable(); err != nil {
		return err
	}
	tables := make([]pgdb.RestoreTable, len(manifest.Tables))
	for i, table := range manifest.Tables {
		name, parts := table.Name, max(table.Parts, 1)
		tables[i] = pgdb.RestoreTable{
			BackupTable: table.BackupTable,
			Open:        func() (io.ReadCloser, error) { return openBackupTableParts(pending, name, parts) },
		}
	}
	move := pgdb.PathPrefixMove{From: manifest.DataDir, FromSeparator: manifest.Separator, To: dataDir, ToSeparator: string(filepath.Separator)}
	if err := pg.RestoreTablesForOperation(context.Background(), tables, move, id, manifest.Portable); err != nil {
		committed, checkErr := pg.LocalOperationCommitted(context.Background(), "restore", id)
		if checkErr != nil {
			return errors.Join(err, checkErr)
		}
		if !committed {
			return fmt.Errorf("%w: %v", errRestoreRolledBack, err)
		}
	}
	// A machine-specific interpreter path from the old host would break custom
	// tools; dropping it lets startup re-detect the local one.
	if value, ok, _ := pg.GetSetting(settingPythonInterp); ok && strings.TrimSpace(value) != "" {
		if _, err := os.Stat(strings.TrimSpace(value)); err != nil {
			if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, settingPythonInterp); err != nil {
				log.Printf("[backup] failed to clear the stale python interpreter setting: %v", err)
			}
		}
	}
	return nil
}

func openBackupTableParts(pending, table string, parts int) (io.ReadCloser, error) {
	if parts <= 1 {
		return os.Open(filepath.Join(pending, filepath.FromSlash(backupTableCopyPath(table, 0))))
	}
	paths := make([]string, parts)
	for i := range parts {
		paths[i] = filepath.Join(pending, filepath.FromSlash(backupTableCopyPath(table, i)))
	}
	return &multiFileReader{paths: paths}, nil
}

type multiFileReader struct {
	paths   []string
	index   int
	current *os.File
}

func (r *multiFileReader) Read(p []byte) (int, error) {
	for {
		if r.current == nil {
			if r.index >= len(r.paths) {
				return 0, io.EOF
			}
			f, err := os.Open(r.paths[r.index])
			if err != nil {
				return 0, err
			}
			r.current = f
			r.index++
		}
		n, err := r.current.Read(p)
		if n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
			if errors.Is(err, io.EOF) {
				_ = r.current.Close()
				r.current = nil
				return n, nil
			}
			return n, err
		}
		if closeErr := r.current.Close(); closeErr != nil {
			r.current = nil
			return 0, closeErr
		}
		r.current = nil
	}
}

func (r *multiFileReader) Close() error {
	if r.current != nil {
		err := r.current.Close()
		r.current = nil
		return err
	}
	return nil
}

func installBackupFiles(pending, dataDir, skillDir, restoreID string, manifest *backupManifest) error {
	previous := filepath.Join(dataDir, backupPreviousDir, restoreID)
	if err := os.MkdirAll(previous, archiveDirMode); err != nil {
		return err
	}
	keep := make(map[string]bool, len(manifest.Entries))
	for _, name := range manifest.Entries {
		keep[name] = true
	}
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || keep[name] {
			continue
		}
		if err := moveAside(filepath.Join(dataDir, name), filepath.Join(previous, name)); err != nil {
			return err
		}
	}
	preparedDir := filepath.Join(previous, ".install-prepared")
	if err := os.MkdirAll(preparedDir, archiveDirMode); err != nil {
		return err
	}
	_, legacyErr := os.Lstat(filepath.Join(pending, backupDBDoneMarker))
	if legacyErr != nil && !errors.Is(legacyErr, fs.ErrNotExist) {
		return legacyErr
	}
	for _, name := range manifest.Entries {
		source := filepath.Join(pending, "files", name)
		destination := filepath.Join(dataDir, name)
		receipt := filepath.Join(preparedDir, name)
		_, receiptErr := os.Stat(receipt)
		prepared := receiptErr == nil
		if !prepared && !errors.Is(receiptErr, fs.ErrNotExist) {
			return receiptErr
		}
		if _, err := os.Lstat(source); errors.Is(err, fs.ErrNotExist) {
			if !prepared && legacyErr != nil {
				return fmt.Errorf("missing backup source and install receipt for %s", name)
			}
			if _, err := os.Lstat(destination); err != nil {
				return fmt.Errorf("missing restored file %s: %w", name, err)
			}
			continue
		} else if err != nil {
			return err
		}
		if _, err := os.Lstat(destination); err == nil {
			if prepared {
				return fmt.Errorf("restore destination appeared during installation: %s", name)
			}
			if err := moveAside(destination, filepath.Join(previous, name)); err != nil {
				return err
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if !prepared {
			// From here onward, a destination can only have come from staging.
			if err := writeArchiveJournal(receipt, name); err != nil {
				return err
			}
		}
		if err := os.Rename(source, destination); err != nil {
			return err
		}
	}
	if skillDir == "" {
		return nil
	}
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		return err
	}
	// Skills already present here are kept: built-in skills ship with this
	// build and must not be downgraded by an older backup's copy.
	for _, name := range manifest.Skills {
		source := filepath.Join(pending, "skills", name)
		destination := filepath.Join(skillDir, name)
		if _, err := os.Lstat(destination); err == nil {
			continue
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if _, err := os.Lstat(source); err != nil {
			return fmt.Errorf("missing staged skill %s: %w", name, err)
		}
		if err := os.Rename(source, destination); err != nil {
			if err := copyBackupTree(source, destination); err != nil {
				return fmt.Errorf("install skill %s: %w", name, err)
			}
		}
	}
	return nil
}

func moveAside(source, destination string) error {
	if _, err := os.Lstat(destination); err == nil {
		if err := os.RemoveAll(destination); err != nil {
			return err
		}
	}
	return os.Rename(source, destination)
}

// copyBackupTree is the fallback when the skill directory sits on another
// filesystem than the data directory (a Docker bind mount), where rename fails.
func copyBackupTree(source, destination string) error {
	temporary := destination + ".restore-tmp"
	_ = os.RemoveAll(temporary)
	err := filepath.WalkDir(source, func(current string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(source, current)
		if err != nil {
			return err
		}
		target := filepath.Join(temporary, relative)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		input, err := os.Open(current)
		if err != nil {
			return err
		}
		defer input.Close()
		output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm())
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(output, input)
		return errors.Join(copyErr, output.Close())
	})
	if err != nil {
		_ = os.RemoveAll(temporary)
		return err
	}
	return os.Rename(temporary, destination)
}
