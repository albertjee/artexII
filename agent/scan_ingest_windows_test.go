//go:build windows

package agent

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/d", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("create junction: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = os.Remove(link) })
}

// A workspace below a junction must be readable, and a junction that leads out of
// the workspace must stay refused.
func TestIngestScanOutputBelowJunction(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "real", "work")
	outside := filepath.Join(root, "outside")
	for _, dir := range []string{filepath.Join(work, "sub"), outside} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	scan := []byte(`{"commandline":"ffuf","results":[{"url":"https://app.example.com/ok","status":200,"length":10}]}`)
	for _, file := range []string{filepath.Join(work, "sub", "ffuf.json"), filepath.Join(outside, "ffuf.json")} {
		if err := os.WriteFile(file, scan, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "link")
	junction(t, link, filepath.Join(root, "real"))
	junction(t, filepath.Join(work, "escape"), outside)

	workDir := filepath.Join(link, "work")
	ctx := WithRunInfo(context.Background(), RunInfo{WorkDir: workDir})
	tool := NewToolSet(nil, "worker-1").ingestScanOutput()
	call := func(path string) (bool, string) {
		in, _ := json.Marshal(map[string]any{"path": path})
		res, err := tool.Call(ctx, in, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.IsError, res.Flatten()
	}

	for _, path := range []string{"sub/ffuf.json", filepath.Join(workDir, "sub", "ffuf.json")} {
		if failed, out := call(path); failed || !strings.Contains(out, `"parsed_records":1`) {
			t.Errorf("%s: want the file parsed, got %s", path, out)
		}
	}
	for _, path := range []string{
		"escape/ffuf.json",
		filepath.Join(workDir, "escape", "ffuf.json"),
		filepath.Join(link, "work", "..", "..", "outside", "ffuf.json"),
		filepath.Join(outside, "ffuf.json"),
		"../../outside/ffuf.json",
	} {
		if failed, out := call(path); !failed {
			t.Errorf("%s: read a file outside the workspace: %s", path, out)
		}
	}
	if failed, out := call("sub/missing.json"); !failed || !strings.Contains(out, "not found") {
		t.Errorf("missing file: %s", out)
	}
}

// A run directory that is itself a junction must not redirect reads.
func TestIngestScanOutputRefusesJunctionRunDir(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	scan := []byte(`{"commandline":"ffuf","results":[{"url":"https://app.example.com/ok","status":200,"length":10}]}`)
	if err := os.WriteFile(filepath.Join(outside, "ffuf.json"), scan, 0o600); err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(root, "run")
	junction(t, runDir, outside)
	in, _ := json.Marshal(map[string]any{"path": "ffuf.json"})
	res, err := NewToolSet(nil, "worker-1").ingestScanOutput().Call(WithRunInfo(context.Background(), RunInfo{WorkDir: runDir}), in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Errorf("read through a junction run directory: %s", res.Flatten())
	}
}
