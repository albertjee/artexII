package intercept

import (
	"strings"
	"testing"
)

// The context stored with a later approval holds definitions masked too.
func TestTraceMasksCustomToolDefinitions(t *testing.T) {
	call := `{"key":"gate_new","exec":{"code":"k='` + fakeGitHub + `'"}}`
	for tool, input := range map[string]string{
		"create_custom_tool": call,
		"ExecuteExtraTool":   `{"tool_name":"update_custom_tool","params":` + call + `}`,
	} {
		trace := &Trace{calls: map[string]*tracedCall{}}
		trace.Start("1", tool, []byte(input))
		if text := trace.entries[0].Text; strings.Contains(text, fakeGitHub) || !strings.Contains(text, "gate_new") {
			t.Errorf("%s: context %s", tool, text)
		}
	}
}
