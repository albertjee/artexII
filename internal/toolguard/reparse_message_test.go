package toolguard

import (
	"strings"
	"testing"
)

func TestSecondReaderRefusalNamesTheWayOut(t *testing.T) {
	_, err := RenderCommand("ssh user@host {cmd}", map[string]any{"cmd": "uname -a"})
	if err == nil || !strings.Contains(err.Error(), "use a script tool") {
		t.Errorf("got %v, want a refusal that says to use a script tool", err)
	}
}
