package server

import (
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// Workspace file manager — browse / view / edit / download / upload / delete the
// shared work dir (s.m.dir), where all agents write their artifacts. Every path is
// confined to the work dir root (traversal via ".." is neutralised, and junctions
// and symlinks may not lead out of it). All routes sit behind requireAuth (see
// Handler()).

const (
	maxWorkspaceRead   = 2 << 20   // 2 MiB: files bigger than this aren't inlined for view/edit (download instead)
	maxWorkspaceUpload = 512 << 20 // 512 MiB per upload request
)

// wsResolve maps a user-supplied relative path to a path INSIDE the work dir. abs
// keeps the names that were asked for and is for reporting; real has every link
// followed and is for file access. It returns ok=false if the path would escape
// the root.
func (s *Server) wsResolve(rel string) (abs, real string, ok bool) {
	if abs, ok = s.wsPath(rel); ok {
		real, ok = s.wsReal(abs)
	}
	return abs, real, ok
}

// wsReal follows every junction and symlink on path and reports whether the
// result stays inside the work dir.
func (s *Server) wsReal(path string) (string, bool) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", false
	}
	return agent.ResolveWorkspacePath(s.m.dir, abs)
}

// wsPath is the textual part of wsResolve: filepath.Clean on a rooted copy
// collapses any ".." so nothing can climb above the root.
func (s *Server) wsPath(rel string) (string, bool) {
	base := filepath.Clean(s.m.dir)
	rel = strings.TrimPrefix(strings.TrimSpace(rel), "/")
	clean := filepath.Clean("/" + rel) // e.g. "/a/../../etc" → "/etc" (still rooted at "/")
	abs := filepath.Clean(filepath.Join(base, clean))
	if abs != base && !strings.HasPrefix(abs, base+string(os.PathSeparator)) {
		return "", false
	}
	return abs, true
}

// wsRel renders an absolute path back as a workspace-relative path (forward slashes).
func (s *Server) wsRel(abs string) string {
	base := filepath.Clean(s.m.dir)
	rel, err := filepath.Rel(base, abs)
	if err != nil || rel == "." {
		return ""
	}
	return filepath.ToSlash(rel)
}

type wsEntry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Dir   bool   `json:"dir"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"` // unix millis
}

// GET /api/workspace/list?path=<rel>
func (s *Server) wsList(w http.ResponseWriter, r *http.Request) {
	abs, real, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	fi, err := os.Stat(real)
	if err != nil {
		writeErr(w, 404, "path not found")
		return
	}
	if !fi.IsDir() {
		writeErr(w, 400, "not a directory")
		return
	}
	ents, err := os.ReadDir(real)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]wsEntry, 0, len(ents))
	for _, e := range ents {
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, wsEntry{
			Name:  e.Name(),
			Path:  s.wsRel(filepath.Join(abs, e.Name())),
			Dir:   e.IsDir(),
			Size:  info.Size(),
			MTime: info.ModTime().UnixMilli(),
		})
	}
	// Directories first, each group sorted by name.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "entries": out})
}

// GET /api/workspace/read?path=<rel> — inline text for view/edit. Binary or oversize
// files return {binary:true}/{too_large:true} with no content (use download instead).
func (s *Server) wsRead(w http.ResponseWriter, r *http.Request) {
	abs, real, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	fi, err := os.Stat(real)
	if err != nil {
		writeErr(w, 404, "file not found")
		return
	}
	if fi.IsDir() {
		writeErr(w, 400, "path is a directory and cannot be read as a file")
		return
	}
	f, err := os.Open(real)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer f.Close()
	writeTextFile(w, s.wsRel(abs), f, fi.Size())
}

// POST /api/workspace/write  {path, content} — create/overwrite a text file.
func (s *Server) wsWrite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	abs, real, ok := s.wsResolve(req.Path)
	if !ok || abs == filepath.Clean(s.m.dir) {
		writeErr(w, 400, "invalid path")
		return
	}
	if fi, err := os.Stat(real); err == nil && fi.IsDir() {
		writeErr(w, 400, "target is a directory")
		return
	}
	if err := os.MkdirAll(filepath.Dir(real), 0o755); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := os.WriteFile(real, []byte(req.Content), 0o644); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(abs)})
}

// POST /api/workspace/mkdir  {path}
func (s *Server) wsMkdir(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	abs, real, ok := s.wsResolve(req.Path)
	if !ok || abs == filepath.Clean(s.m.dir) {
		writeErr(w, 400, "invalid path")
		return
	}
	if err := os.MkdirAll(real, 0o755); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(abs)})
}

// DELETE /api/workspace/delete?path=<rel> — removes a file or a directory tree
// (confined to the work dir; the root itself can't be deleted).
func (s *Server) wsDelete(w http.ResponseWriter, r *http.Request) {
	abs, ok := s.wsPath(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	if abs == filepath.Clean(s.m.dir) {
		writeErr(w, 400, "cannot delete the workspace root directory")
		return
	}
	// Only the parent is followed: a link named here is removed itself.
	parent, ok := s.wsReal(filepath.Dir(abs))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	// Windows drops trailing dots, so a name such as "..." can mean the parent.
	target, err := filepath.Abs(filepath.Join(parent, filepath.Base(abs)))
	if err != nil || filepath.Dir(target) != parent {
		writeErr(w, 400, "invalid path")
		return
	}
	if _, err := os.Lstat(target); err != nil {
		writeErr(w, 404, "path not found")
		return
	}
	if err := os.RemoveAll(target); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/workspace/download?path=<rel> — stream a file as an attachment.
func (s *Server) wsDownload(w http.ResponseWriter, r *http.Request) {
	abs, real, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	fi, err := os.Stat(real)
	if err != nil || fi.IsDir() {
		writeErr(w, 404, "file not found")
		return
	}
	name := filepath.Base(abs)
	// RFC 5987 filename* keeps non-ASCII names intact; plain filename is the fallback.
	setFileDisposition(w, "attachment", name)
	http.ServeFile(w, r, real)
}

// GET /api/workspace/preview?path=<rel> — serve an image inline for report
// Markdown. Unlike download, this uses an inline content disposition so a
// report can render a saved browser screenshot with a normal Markdown image URL.
func (s *Server) wsPreview(w http.ResponseWriter, r *http.Request) {
	rawPath := strings.TrimSpace(r.URL.Query().Get("path"))
	abs, real, ok := s.wsResolve(rawPath)
	if filepath.IsAbs(rawPath) {
		base := filepath.Clean(s.m.dir)
		candidate := filepath.Clean(rawPath)
		ok = candidate == base || strings.HasPrefix(candidate, base+string(os.PathSeparator))
		if ok {
			abs = candidate
			real, ok = s.wsReal(candidate)
		}
	}
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	fi, err := os.Stat(real)
	// Reports use the workspace-relative canonical path
	// findings/screenshots/finding-<node>-step-<n>.png, while the files live
	// under the per-conversation session directory. Resolve that exact suffix
	// in the newest matching session so the links stay portable across reports.
	if (err != nil || fi.IsDir()) && !filepath.IsAbs(rawPath) {
		if named, followed, found := s.findSessionPreview(rawPath); found {
			abs, real = named, followed
			fi, err = os.Stat(real)
		}
	}
	if err != nil || fi.IsDir() {
		writeErr(w, 404, "file not found")
		return
	}
	// The served file's own extension decides, not that of a link to it.
	ext := strings.ToLower(filepath.Ext(real))
	if ext != ".png" && ext != ".jpg" && ext != ".jpeg" && ext != ".webp" && ext != ".gif" {
		writeErr(w, 415, "only image previews are supported")
		return
	}
	if s.m.pg.GetBool(settingScreenshotTimestamp, defaultScreenshotTimestamp) {
		rawRel := filepath.ToSlash(strings.TrimPrefix(strings.TrimSpace(rawPath), "/"))
		rel := filepath.ToSlash(s.wsRel(abs))
		if strings.HasPrefix(rawRel, "findings/screenshots/") || strings.HasPrefix(rel, "findings/screenshots/") || strings.Contains(rel, "/findings/screenshots/") {
			// The frontend renders this as a small top-right overlay. Use the
			// file mtime so the label reflects capture/save time, not view time.
			// Containers may run with UTC even when the host is configured for
			// China Standard Time, so make the report display zone explicit.
			w.Header().Set("X-Report-Screenshot-Timestamp", reportScreenshotTimestamp(fi.ModTime()))
		}
	}
	w.Header().Set("Content-Disposition", "inline; filename=\""+sanitizeFilename(filepath.Base(abs))+"\"")
	http.ServeFile(w, r, real)
}

func reportScreenshotTimestamp(t time.Time) string {
	return t.In(time.FixedZone("CST", 8*60*60)).Format("2006-01-02 15:04:05")
}

func (s *Server) findSessionPreview(rawPath string) (abs, real string, ok bool) {
	rel := filepath.Clean(strings.TrimPrefix(strings.TrimSpace(rawPath), "/"))
	const prefix = "findings" + string(os.PathSeparator) + "screenshots" + string(os.PathSeparator)
	if rel == "." || !strings.HasPrefix(rel, prefix) || strings.Contains(rel, ".."+string(os.PathSeparator)) {
		return "", "", false
	}
	root := filepath.Clean(s.m.dir)
	var matches []string
	for _, sub := range []string{"sessions", "tasks"} {
		if found, err := filepath.Glob(filepath.Join(root, sub, "*", filepath.FromSlash(rel))); err == nil {
			matches = append(matches, found...)
		}
	}
	return s.wsNewest(matches)
}

// wsNewest returns the most recently modified file among matches, by name and
// with its links followed. Matches that lead out of the work dir are ignored.
func (s *Server) wsNewest(matches []string) (abs, real string, ok bool) {
	var newestTime int64
	for _, candidate := range matches {
		followed, inside := s.wsReal(candidate)
		if !inside {
			continue
		}
		info, statErr := os.Stat(followed)
		if statErr != nil || info.IsDir() {
			continue
		}
		if mtime := info.ModTime().UnixNano(); abs == "" || mtime > newestTime {
			abs, real, newestTime = candidate, followed, mtime
		}
	}
	return abs, real, abs != ""
}

// archiveFindingScreenshots materializes report-referenced screenshots in the
// task workspace. Browser runs use per-session working directories, while
// reports intentionally use the portable findings/screenshots/ path.
func (s *Server) archiveFindingScreenshots(taskID int64, markdown string) error {
	if taskID <= 0 {
		return nil
	}
	for _, match := range screenshotMarkdownLink.FindAllStringSubmatch(markdown, -1) {
		raw := strings.TrimSpace(match[2])
		rel := filepath.Clean(strings.TrimPrefix(raw, "/"))
		const prefix = "findings" + string(os.PathSeparator) + "screenshots" + string(os.PathSeparator)
		if !strings.HasPrefix(rel, prefix) || strings.Contains(rel, ".."+string(os.PathSeparator)) {
			continue
		}
		_, target, ok := s.wsResolve(filepath.Join("tasks", fmt.Sprint(taskID), rel))
		if !ok {
			continue
		}
		if info, err := os.Stat(target); err == nil && !info.IsDir() {
			continue
		}
		source, ok := s.resolveSessionScreenshot(rel)
		if !ok {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		in, err := os.Open(source)
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
		if err == nil {
			_, err = io.Copy(out, in)
		}
		_ = in.Close()
		_ = out.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) resolveSessionScreenshot(rel string) (string, bool) {
	matches, err := filepath.Glob(filepath.Join(filepath.Clean(s.m.dir), "sessions", "*", rel))
	if err != nil {
		return "", false
	}
	_, real, ok := s.wsNewest(matches)
	return real, ok
}

// POST /api/workspace/upload?path=<dir> — multipart form field "file" (one or more).
func (s *Server) wsUpload(w http.ResponseWriter, r *http.Request) {
	dirAbs, dirReal, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	if fi, err := os.Stat(dirReal); err != nil || !fi.IsDir() {
		writeErr(w, 400, "target directory not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWorkspaceUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "failed to parse upload or size limit exceeded: "+err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "missing upload file (form field file)")
		return
	}
	saved := 0
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename) // strip any path component
		if name == "" || name == "." || name == ".." {
			continue
		}
		_, dest, okd := s.wsResolve(filepath.Join(s.wsRel(dirAbs), name))
		if !okd {
			writeErr(w, 400, "invalid path: "+name)
			return
		}
		if err := saveUpload(hdr, dest); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		saved++
	}
	writeJSON(w, 200, map[string]any{"uploaded": saved})
}

func saveUpload(hdr *multipart.FileHeader, dest string) error {
	src, err := hdr.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, src)
	return err
}

// sanitizeFilename strips characters unsafe for a Content-Disposition filename token.
func sanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, "\"", "")
	name = strings.ReplaceAll(name, "\\", "")
	name = strings.ReplaceAll(name, "\n", "")
	name = strings.ReplaceAll(name, "\r", "")
	return name
}
