package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// filepath.EvalSymlinks does not follow junctions, and os.ModeSymlink is not set
// on them, so the attachment check must use the junction-aware resolver.
func TestChatAttachmentRefusesJunctionOutOfTheSession(t *testing.T) {
	outside, base := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(base, "uploads"), outside).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	if got, ok := validateChatAttachmentPath(base, "uploads/secret.txt"); ok {
		t.Fatalf("attachment behind a junction was accepted: %q", got)
	}
}
