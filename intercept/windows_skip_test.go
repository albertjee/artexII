package intercept

import (
	"runtime"
	"testing"
)

// skipOnWindows skips tests whose fixtures require Unix shell, sed, or Python
// interpreter layouts that Windows cannot execute directly.
func skipOnWindows(t *testing.T, why string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Unix-only fixture: " + why)
	}
}
