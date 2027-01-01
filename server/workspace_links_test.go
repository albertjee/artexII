package server

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

const wsSecret = "OUTSIDE-SECRET"

// dirLink makes a junction on Windows and a symlink elsewhere.
func dirLink(t *testing.T, link, target string) {
	t.Helper()
	if runtime.GOOS != "windows" {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		return
	}
	if out, err := exec.Command("cmd", "/d", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("create junction: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = os.Remove(link) })
}

func wsPut(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(wsSecret), 0o600); err != nil {
		t.Fatal(err)
	}
}

// wsSnapshot lists everything below dir with file contents.
func wsSnapshot(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		data := []byte{}
		if !d.IsDir() {
			data, err = os.ReadFile(p)
		}
		out = append(out, p+"="+string(data))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// wsCall runs one workspace handler for path. Write and upload send wsSecret.
func wsCall(t *testing.T, s *Server, op, path string) (rec *httptest.ResponseRecorder) {
	t.Helper()
	target := "/api/workspace/" + op + "?path=" + url.QueryEscape(path)
	req := httptest.NewRequest(http.MethodGet, target, nil)
	switch op {
	case "write", "mkdir":
		body, _ := json.Marshal(map[string]string{"path": path, "content": "written"})
		req = httptest.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	case "upload":
		dir, name := filepath.Split(path)
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		part, err := form.CreateFormFile("file", name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = part.Write([]byte("uploaded"))
		_ = form.Close()
		req = httptest.NewRequest(http.MethodPost, "/api/workspace/upload?path="+url.QueryEscape(dir), &body)
		req.Header.Set("Content-Type", form.FormDataContentType())
	case "delete":
		req = httptest.NewRequest(http.MethodDelete, target, nil)
	}
	rec = httptest.NewRecorder()
	defer func() {
		// Without a database, serving a preview panics: report it as served.
		if p := recover(); p != nil {
			t.Errorf("%s %s went on to serve the file: %v", op, path, p)
		}
	}()
	map[string]http.HandlerFunc{
		"list": s.wsList, "read": s.wsRead, "write": s.wsWrite, "mkdir": s.wsMkdir,
		"delete": s.wsDelete, "download": s.wsDownload, "preview": s.wsPreview, "upload": s.wsUpload,
	}[op](rec, req)
	return rec
}

func TestWorkspaceAPIRefusesLinksLeadingOutside(t *testing.T) {
	base := t.TempDir()
	work, outside := filepath.Join(base, "work"), filepath.Join(base, "outside")
	wsPut(t, filepath.Join(outside, "secret.txt"))
	wsPut(t, filepath.Join(outside, "sub", "pic.png"))
	wsPut(t, filepath.Join(work, "a", "keep.txt"))
	dirLink(t, filepath.Join(work, "junc"), outside)
	dirLink(t, filepath.Join(work, "a", "nested"), outside)
	dirLink(t, filepath.Join(work, "chain"), filepath.Join(work, "junc"))
	s := &Server{m: &Manager{dir: work}}
	before := wsSnapshot(t, outside)

	for _, link := range []string{"junc", "a/nested", "chain"} {
		for op, paths := range map[string][]string{
			"list":     {link, link + "/sub"},
			"read":     {link + "/secret.txt"},
			"write":    {link + "/secret.txt", link + "/new/deeper.txt"},
			"mkdir":    {link + "/newdir"},
			"delete":   {link + "/secret.txt", link + "/sub"},
			"download": {link + "/secret.txt"},
			"preview":  {link + "/sub/pic.png", filepath.Join(work, link, "sub", "pic.png")},
			"upload":   {link + "/new.txt", link + "/sub/new.txt"},
		} {
			for _, path := range paths {
				rec := wsCall(t, s, op, path)
				if rec.Code == 200 || strings.Contains(rec.Body.String(), wsSecret) {
					t.Errorf("%s %s = %d %s", op, path, rec.Code, rec.Body.String())
				}
			}
		}
	}
	// NTFS stream names are another spelling of a directory. Elsewhere they are
	// ordinary names.
	stream := "junc::$INDEX_ALLOCATION"
	spelled := map[string]string{
		"list": stream, "read": stream + "/secret.txt", "write": stream + "/secret.txt",
		"mkdir": stream + "/newdir", "delete": stream + "/secret.txt",
		"download": stream + "/secret.txt", "upload": stream + "/new.txt",
	}
	if runtime.GOOS != "windows" {
		spelled = nil
	}
	for op, path := range spelled {
		rec := wsCall(t, s, op, path)
		if rec.Code == 200 || strings.Contains(rec.Body.String(), wsSecret) {
			t.Errorf("%s %s = %d %s", op, path, rec.Code, rec.Body.String())
		}
	}
	if after := wsSnapshot(t, outside); !slices.Equal(before, after) {
		t.Errorf("outside changed:\n%v\n%v", before, after)
	}
}

func TestWorkspaceAPIRefusesFileLinksLeadingOutside(t *testing.T) {
	base := t.TempDir()
	work, outside := filepath.Join(base, "work"), filepath.Join(base, "outside")
	wsPut(t, filepath.Join(outside, "secret.txt"))
	wsPut(t, filepath.Join(work, "keep.txt"))
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(work, "leak.png")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	s := &Server{m: &Manager{dir: work}}
	before := wsSnapshot(t, outside)
	for _, op := range []string{"read", "write", "download", "preview", "upload"} {
		rec := wsCall(t, s, op, "leak.png")
		if rec.Code == 200 || strings.Contains(rec.Body.String(), wsSecret) {
			t.Errorf("%s = %d %s", op, rec.Code, rec.Body.String())
		}
	}
	if rec := wsCall(t, s, "delete", "leak.png"); rec.Code != 200 {
		t.Errorf("deleting the link = %d %s", rec.Code, rec.Body.String())
	}
	if after := wsSnapshot(t, outside); !slices.Equal(before, after) {
		t.Errorf("outside changed:\n%v\n%v", before, after)
	}
}

func TestWorkspaceDeleteActsOnTheLink(t *testing.T) {
	base := t.TempDir()
	work, outside, gone := filepath.Join(base, "work"), filepath.Join(base, "outside"), filepath.Join(base, "gone")
	wsPut(t, filepath.Join(outside, "secret.txt"))
	wsPut(t, filepath.Join(work, "keep.txt"))
	wsPut(t, filepath.Join(work, "tree", "f.txt"))
	if err := os.Mkdir(gone, 0o700); err != nil {
		t.Fatal(err)
	}
	dirLink(t, filepath.Join(work, "junc"), outside)
	dirLink(t, filepath.Join(work, "tree", "junc"), outside)
	dirLink(t, filepath.Join(work, "dangling"), gone)
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{dir: work}}
	before := wsSnapshot(t, outside)

	for _, path := range []string{"junc", "dangling", "tree"} {
		if rec := wsCall(t, s, "delete", path); rec.Code != 200 {
			t.Errorf("delete %s = %d %s", path, rec.Code, rec.Body.String())
		}
		if _, err := os.Lstat(filepath.Join(work, path)); !os.IsNotExist(err) {
			t.Errorf("%s still exists: %v", path, err)
		}
	}
	if after := wsSnapshot(t, outside); !slices.Equal(before, after) {
		t.Errorf("outside changed:\n%v\n%v", before, after)
	}
	// Windows drops trailing dots, which would make these name the root itself.
	for _, path := range []string{"...", ". .", "/", ".", "::$INDEX_ALLOCATION"} {
		if rec := wsCall(t, s, "delete", path); rec.Code == 200 {
			t.Errorf("delete %q = %d", path, rec.Code)
		}
	}
	if _, err := os.Stat(filepath.Join(work, "keep.txt")); err != nil {
		t.Errorf("workspace root was removed: %v", err)
	}
}

// A data directory below a junction, or one that is a junction, stays usable, as
// do links that stay inside it. Reported paths keep the names that were asked for.
func TestWorkspaceAPIWorksThroughLinks(t *testing.T) {
	base := t.TempDir()
	for name, layout := range map[string]struct{ link, target, work string }{
		"below a link": {"link", "real", filepath.Join("link", "work")},
		"is a link":    {"linked", filepath.Join("is", "work"), "linked"},
	} {
		t.Run(name, func(t *testing.T) {
			target := filepath.Join(base, layout.target)
			if err := os.MkdirAll(target, 0o700); err != nil {
				t.Fatal(err)
			}
			dirLink(t, filepath.Join(base, layout.link), target)
			work := filepath.Join(base, layout.work)
			wsPut(t, filepath.Join(work, "sub", "a.txt"))
			dirLink(t, filepath.Join(work, "inner"), filepath.Join(work, "sub"))
			s := &Server{m: &Manager{dir: work}}

			for _, step := range []struct{ op, path, want string }{
				{"list", "", `"path":"sub"`},
				{"list", "sub", `"path":"sub/a.txt"`},
				{"list", "inner", `"path":"inner/a.txt"`},
				{"read", "inner/a.txt", `"path":"inner/a.txt"`},
				{"write", "inner/new/b.txt", `"path":"inner/new/b.txt"`},
				{"read", "sub/new/b.txt", "written"},
				{"mkdir", "inner/made", `"path":"inner/made"`},
				{"upload", "inner/made/u.txt", `"uploaded":1`},
				{"download", "sub/made/u.txt", "uploaded"},
				{"delete", "inner/made/u.txt", "true"},
				{"delete", "inner", "true"},
				{"read", "sub/new/b.txt", "written"},
			} {
				rec := wsCall(t, s, step.op, step.path)
				if rec.Code != 200 || !strings.Contains(rec.Body.String(), step.want) {
					t.Errorf("%s %s = %d %s", step.op, step.path, rec.Code, rec.Body.String())
				}
			}
		})
	}
}

func TestWorkspacePreviewThroughLinks(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	base := t.TempDir()
	target := filepath.Join(base, "real")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	dirLink(t, filepath.Join(base, "link"), target)
	work := filepath.Join(base, "link", "work")
	shots := filepath.Join(work, "sessions", "s1", "findings", "screenshots")
	wsPut(t, filepath.Join(shots, "a.png"))
	dirLink(t, filepath.Join(work, "inner"), shots)
	s := &Server{m: &Manager{dir: work, pg: pg}}

	for _, path := range []string{
		"inner/a.png",
		filepath.Join(work, "inner", "a.png"),
		"findings/screenshots/a.png", // found under the session
	} {
		rec := wsCall(t, s, "preview", path)
		if rec.Code != 200 || rec.Body.String() != wsSecret || rec.Header().Get("Content-Type") != "image/png" {
			t.Errorf("preview %s = %d %s", path, rec.Code, rec.Body.String())
		}
	}
}

// Report screenshots are looked up across sessions and copied into the task.
func TestWorkspaceScreenshotsStayInside(t *testing.T) {
	base := t.TempDir()
	work, outside := filepath.Join(base, "work"), filepath.Join(base, "outside")
	wsPut(t, filepath.Join(outside, "findings", "screenshots", "out.png"))
	wsPut(t, filepath.Join(work, "sessions", "ok", "findings", "screenshots", "in.png"))
	dirLink(t, filepath.Join(work, "sessions", "bad"), outside)
	if err := os.MkdirAll(filepath.Join(work, "tasks", "8"), 0o700); err != nil {
		t.Fatal(err)
	}
	dirLink(t, filepath.Join(work, "tasks", "8", "findings"), outside)
	s := &Server{m: &Manager{dir: work}}
	before := wsSnapshot(t, outside)

	if rec := wsCall(t, s, "preview", "findings/screenshots/out.png"); rec.Code != 404 {
		t.Errorf("preview of a screenshot outside = %d", rec.Code)
	}
	report := "![a](findings/screenshots/out.png) ![b](findings/screenshots/in.png)"
	for _, task := range []int64{7, 8} {
		if err := s.archiveFindingScreenshots(task, report); err != nil {
			t.Fatal(err)
		}
	}
	shots := filepath.Join(work, "tasks", "7", "findings", "screenshots")
	if _, err := os.Stat(filepath.Join(shots, "in.png")); err != nil {
		t.Errorf("screenshot inside the workspace was not copied: %v", err)
	}
	if _, err := os.Stat(filepath.Join(shots, "out.png")); !os.IsNotExist(err) {
		t.Errorf("screenshot from outside was copied: %v", err)
	}
	if after := wsSnapshot(t, outside); !slices.Equal(before, after) {
		t.Errorf("outside changed:\n%v\n%v", before, after)
	}
}
