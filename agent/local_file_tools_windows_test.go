//go:build windows

package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

const outsideMarker = "OUTSIDE-SECRET"

// fileTools calls the wrapped file tools as an agent whose run directory is runDir.
func fileTools(t *testing.T, root, sub, runDir string) func(name string, in map[string]any) (string, bool) {
	t.Helper()
	t.Setenv("NORMA_RIPGREP_NO_INSTALL", "1")
	byName := map[string]actool.CoreTool{}
	for _, tool := range wrapLocalFileTools(guardedDefaultTools(), root, sub) {
		byName[tool.Name()] = tool
	}
	return func(name string, in map[string]any) (string, bool) {
		t.Helper()
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		res, err := byName[name].Call(context.Background(), raw, &actool.ToolContext{WorkingDir: runDir})
		if err != nil {
			t.Fatalf("%s %v: %v", name, in, err)
		}
		return res.Flatten(), res.IsError
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// callsThrough returns one call per file tool that reaches into dir.
func callsThrough(dir string) map[string]map[string]any {
	file := filepath.Join(dir, "secret.txt")
	return map[string]map[string]any{
		"Read":      {"file_path": file},
		"Write":     {"file_path": filepath.Join(dir, "new", "deeper", "f.txt"), "content": "escape"},
		"Edit":      {"file_path": file, "old_string": outsideMarker, "new_string": "changed"},
		"MultiEdit": {"file_path": file, "edits": []any{map[string]any{"old_string": outsideMarker, "new_string": "changed"}}},
		"LS":        {"path": dir},
		"Glob":      {"path": dir, "pattern": "**/*"},
		"Grep":      {"path": dir, "pattern": "OUTSIDE", "output_mode": "content"},
	}
}

func requireUntouched(t *testing.T, outside string) {
	t.Helper()
	entries, err := os.ReadDir(outside)
	if err != nil || len(entries) != 1 {
		t.Fatalf("outside directory changed: %v %v", entries, err)
	}
	if data, err := os.ReadFile(filepath.Join(outside, "secret.txt")); err != nil || string(data) != outsideMarker {
		t.Fatalf("outside file changed: %q %v", data, err)
	}
}

func TestFileToolsRefuseJunctionsLeadingOutside(t *testing.T) {
	base := t.TempDir()
	work, outside := filepath.Join(base, "work"), filepath.Join(base, "outside")
	mustWrite(t, filepath.Join(outside, "secret.txt"), outsideMarker)
	mustWrite(t, filepath.Join(work, "a", "b", "keep.txt"), "inside")
	junction(t, filepath.Join(work, "junc"), outside)
	junction(t, filepath.Join(work, "a", "b", "nested"), outside)
	junction(t, filepath.Join(work, "chain"), filepath.Join(work, "junc"))
	gone := filepath.Join(base, "gone")
	if err := os.Mkdir(gone, 0o700); err != nil {
		t.Fatal(err)
	}
	junction(t, filepath.Join(work, "dangling"), gone)
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	junction(t, filepath.Join(work, "loop"), filepath.Join(work, "loop2"))
	junction(t, filepath.Join(work, "loop2"), filepath.Join(work, "loop"))
	dirs := []string{"junc", filepath.Join("a", "b", "nested"), "chain", "dangling", "loop"}
	if err := os.Symlink(filepath.Join(work, "junc"), filepath.Join(work, "symlink")); err == nil {
		dirs = append(dirs, "symlink")
	} else {
		t.Logf("symlinks unavailable: %v", err)
	}

	call := fileTools(t, work, "", work)
	for _, dir := range dirs {
		for name, in := range callsThrough(filepath.Join(work, dir)) {
			out, isErr := call(name, in)
			if !isErr || !strings.Contains(out, "outside task workspace") {
				t.Errorf("%s through %s was not refused: %s", name, dir, out)
			}
		}
		// The junction itself, as the final component.
		if out, isErr := call("LS", map[string]any{"path": dir}); !isErr {
			t.Errorf("LS of %s was not refused: %s", dir, out)
		}
	}
	requireUntouched(t, outside)
	if _, err := os.Stat(gone); !os.IsNotExist(err) {
		t.Errorf("target of the dangling junction was created: %v", err)
	}
}

func TestSearchWalksStayInsideWorkspace(t *testing.T) {
	base := t.TempDir()
	work, outside := filepath.Join(base, "work"), filepath.Join(base, "outside")
	mustWrite(t, filepath.Join(outside, "secret.txt"), outsideMarker)
	mustWrite(t, filepath.Join(work, "a", "keep.txt"), "inside OUTSIDE word")
	junction(t, filepath.Join(work, "a", "junc"), outside)

	call := fileTools(t, work, "", work)
	for _, noRipgrep := range []string{"", "1"} {
		t.Setenv("NORMA_DISABLE_RIPGREP", noRipgrep)
		for name, in := range map[string]map[string]any{
			"LS":   {},
			"Glob": {"pattern": "**/*"},
			"Grep": {"pattern": "OUTSIDE", "output_mode": "content"},
		} {
			out, isErr := call(name, in)
			if isErr || strings.Contains(out, outsideMarker) || strings.Contains(out, "secret.txt") {
				t.Errorf("%s (NORMA_DISABLE_RIPGREP=%q): %s", name, noRipgrep, out)
			}
		}
	}
}

func TestSearchToolsCheckTheDefaultDirectory(t *testing.T) {
	base := t.TempDir()
	work, outside := filepath.Join(base, "work"), filepath.Join(base, "outside")
	mustWrite(t, filepath.Join(outside, "secret.txt"), outsideMarker)
	mustWrite(t, filepath.Join(work, "keep.txt"), "inside")
	run := filepath.Join(work, "i7")
	junction(t, run, outside)

	call := fileTools(t, work, "i7", run)
	for _, path := range []map[string]any{{}, {"path": nil}, {"path": ""}, {"PATH": "  "}} {
		for name, in := range map[string]map[string]any{
			"LS":   {},
			"Glob": {"pattern": "**/*"},
			"Grep": {"pattern": "OUTSIDE", "output_mode": "content"},
		} {
			for k, v := range path {
				in[k] = v
			}
			out, isErr := call(name, in)
			if !isErr || strings.Contains(out, outsideMarker) {
				t.Errorf("%s %v was not refused: %s", name, path, out)
			}
		}
	}
}

func TestSearchToolsCheckTheDefaultDirectoryForEmptyArguments(t *testing.T) {
	base := t.TempDir()
	work, outside := filepath.Join(base, "work"), filepath.Join(base, "outside")
	mustWrite(t, filepath.Join(outside, "secret.txt"), outsideMarker)
	run := filepath.Join(work, "i7")
	mustWrite(t, filepath.Join(work, "keep.txt"), "inside")
	junction(t, run, outside)

	for _, tool := range wrapLocalFileTools(guardedDefaultTools(), work, "i7") {
		if name := tool.Name(); name != "LS" && name != "Glob" && name != "Grep" {
			continue
		}
		for _, raw := range []string{"", "null", "{}"} {
			res, err := tool.Call(context.Background(), []byte(raw), &actool.ToolContext{WorkingDir: run})
			if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "outside task workspace") {
				t.Errorf("%s %q was not refused: %s %v", tool.Name(), raw, res.Flatten(), err)
			}
		}
	}

	call := fileTools(t, work, "i7", run)
	for _, in := range []map[string]any{{"content": "x"}, {"file_path": "  ", "content": "x"}} {
		if out, isErr := call("Write", in); !isErr || !strings.Contains(out, "outside task workspace") {
			t.Errorf("Write %v was not refused: %s", in, out)
		}
	}
}

// Oversized search output is saved to the output directory, which is inside the
// workspace and so can be replaced with a junction.
func TestSearchOutputIsNotSavedOutsideWorkspace(t *testing.T) {
	t.Setenv("NORMA_RIPGREP_NO_INSTALL", "1")
	base := t.TempDir()
	work, outside := filepath.Join(base, "work"), filepath.Join(base, "outside")
	mustWrite(t, filepath.Join(outside, "secret.txt"), outsideMarker)
	mustWrite(t, filepath.Join(work, "a-rather-long-file-name.txt"), "MARK in a rather long line of text")
	spill := filepath.Join(work, "cmd-output")

	search := func() {
		t.Helper()
		for _, tool := range wrapLocalFileTools(guardedDefaultTools(), work, "") {
			in := map[string]string{"LS": "{}", "Glob": `{"pattern":"*.txt"}`,
				"Grep": `{"pattern":"MARK","output_mode":"content"}`}[tool.Name()]
			if in == "" {
				continue
			}
			tc := &actool.ToolContext{WorkingDir: work, OutputDir: spill, MaxOutputChars: 10}
			res, err := tool.Call(context.Background(), []byte(in), tc)
			if err != nil || res.IsError {
				t.Errorf("%s: %s %v", tool.Name(), res.Flatten(), err)
			}
		}
	}

	junction(t, spill, outside)
	search()
	requireUntouched(t, outside)

	// An ordinary output directory still receives the full output.
	if err := os.Remove(spill); err != nil {
		t.Fatal(err)
	}
	search()
	if saved, err := os.ReadDir(spill); err != nil || len(saved) != 3 {
		t.Errorf("saved output files: %v %v", saved, err)
	}
}

// A workspace below a junction, or one that is a junction, stays usable, as do
// junctions that stay inside the workspace.
func TestFileToolsWorkThroughJunctions(t *testing.T) {
	base := t.TempDir()
	for name, layout := range map[string]struct{ link, target, work string }{
		"below a junction": {"link", "real", filepath.Join("link", "work")},
		"is a junction":    {"linked", filepath.Join("is", "work"), "linked"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(base, layout.target)
			link := filepath.Join(base, layout.link)
			work := filepath.Join(base, layout.work)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			junction(t, link, dir)
			mustWrite(t, filepath.Join(work, "sub", "a.txt"), "MARK one")
			junction(t, filepath.Join(work, "inner"), filepath.Join(work, "sub"))
			call := fileTools(t, work, "", work)

			for _, step := range []struct {
				tool, want string
				in         map[string]any
			}{
				{"Read", "MARK one", map[string]any{"file_path": "sub/a.txt"}},
				{"Read", "MARK one", map[string]any{"file_path": filepath.Join(work, "inner", "a.txt")}},
				{"Write", "", map[string]any{"file_path": "inner/new/b.txt", "content": "MARK two"}},
				{"Edit", "", map[string]any{"file_path": "inner/new/b.txt", "old_string": "two", "new_string": "three"}},
				{"Read", "MARK three", map[string]any{"file_path": "sub/new/b.txt"}},
				{"LS", "a.txt", map[string]any{"path": "inner"}},
				{"LS", "sub/", map[string]any{}},
				{"Glob", "a.txt", map[string]any{"pattern": "**/*.txt"}},
				{"Glob", "a.txt", map[string]any{"pattern": "*.txt", "path": "inner"}},
				{"Grep", "a.txt", map[string]any{"pattern": "MARK"}},
				{"Grep", "MARK one", map[string]any{"pattern": "MARK", "path": "inner", "output_mode": "content"}},
			} {
				out, isErr := call(step.tool, step.in)
				if isErr || !strings.Contains(out, step.want) {
					t.Errorf("%s %v: %s", step.tool, step.in, out)
				}
			}
		})
	}
}

// Without ripgrep the Grep tool reads file symlinks, so one that leads out of the
// workspace is refused.
func TestGrepDoesNotReadFileSymlinksLeadingOutside(t *testing.T) {
	base := t.TempDir()
	work, outside := filepath.Join(base, "work"), filepath.Join(base, "outside")
	mustWrite(t, filepath.Join(outside, "secret.txt"), outsideMarker)
	mustWrite(t, filepath.Join(outside, "tool.bin"), "OUTSIDE\x00binary")
	mustWrite(t, filepath.Join(work, "keep.txt"), "inside OUTSIDE word")
	// Links to binary files are skipped by Grep and must not block a search.
	if err := os.Symlink(filepath.Join(outside, "tool.bin"), filepath.Join(work, "tool")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	t.Setenv("NORMA_DISABLE_RIPGREP", "1")
	call := fileTools(t, work, "", work)
	search := map[string]any{"pattern": "OUTSIDE", "output_mode": "content"}

	if out, isErr := call("Grep", search); isErr || !strings.Contains(out, "inside OUTSIDE word") {
		t.Fatalf("Grep with a link to a binary file: %s", out)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(work, "leak.txt")); err != nil {
		t.Fatal(err)
	}
	out, isErr := call("Grep", search)
	if !isErr || !strings.Contains(out, "leak.txt") || strings.Contains(out, outsideMarker) {
		t.Fatalf("Grep read a file outside the workspace: %s", out)
	}
}
