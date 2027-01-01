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

// A spec sent as text is code too: what it removes stays readable.
func TestMaskDefinitionSpecSentAsText(t *testing.T) {
	for _, exec := range []string{
		`"{\"code\":\"session='backups2024'; shutil.rmtree(session); k='` + fakeGitHub + `'\"}"`,
		`"session='backups2024'; shutil.rmtree(session); k='` + fakeGitHub + `'"`,
	} {
		got := string(maskDefinitionCall("create_custom_tool", []byte(`{"key":"gate_new","exec":`+exec+`}`)))
		if !strings.Contains(got, "backups2024") || strings.Contains(got, fakeGitHub) {
			t.Errorf("exec %s: %s", exec, got)
		}
	}
}
