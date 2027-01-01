package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// junction makes link point at target. Unlike a symbolic link it needs no
// privilege. It is removed before the directories around it are cleaned up.
func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = os.Remove(link) })
}

func TestExportScreenshotThroughJunction(t *testing.T) {
	write := func(path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	real, outside := t.TempDir(), t.TempDir()
	// The data directory sits below a junction, as on a moved profile or drive.
	through := filepath.Join(t.TempDir(), "link")
	junction(t, through, real)
	data := filepath.Join(through, "data")
	shots := filepath.Join(data, "tasks", "7", "findings", "screenshots")
	write(filepath.Join(shots, "step.png"))
	write(filepath.Join(data, "sessions", "conv-3", "findings", "screenshots", "session.png"))
	write(filepath.Join(outside, "outside.png"))
	write(filepath.Join(data, "notes", "inside.png"))

	for _, raw := range []string{filepath.Join(shots, "step.png"), "findings/screenshots/session.png"} {
		got, ok := resolveExportScreenshot(data, raw)
		if !ok {
			t.Errorf("%q must be exported", raw)
			continue
		}
		if content, err := os.ReadFile(got); err != nil || string(content) != "x" {
			t.Errorf("%q: resolved to %q: %v", raw, got, err)
		}
	}
	_, screenshots, err := prepareFindingExportReport("![a](findings/screenshots/session.png)", 1, data)
	if err != nil || len(screenshots) != 1 {
		t.Errorf("report screenshot: %v %v", screenshots, err)
	}

	// A junction must not lead an export out of the screenshot directories.
	junction(t, filepath.Join(shots, "out"), outside)
	junction(t, filepath.Join(shots, "notes"), filepath.Join(data, "notes"))
	for _, raw := range []string{filepath.Join(shots, "out", "outside.png"), filepath.Join(shots, "notes", "inside.png")} {
		if got, ok := resolveExportScreenshot(data, raw); ok {
			t.Errorf("%q must be refused, got %q", raw, got)
		}
	}
}
