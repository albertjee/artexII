package intercept

import (
	"runtime"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

// Expanding {1..1000000000} would use up the server's memory before any verdict.
func TestReviewDoesNotExpandBraces(t *testing.T) {
	word := func(text string) *syntax.Word {
		file, err := syntax.NewParser().Parse(strings.NewReader("echo "+text), "")
		if err != nil {
			t.Fatal(err)
		}
		return file.Stmts[0].Cmd.(*syntax.CallExpr).Args[1]
	}
	const huge, escaped = "{1..300000}", `\{1..300000\}`
	for name, expand := range map[string]func(){
		"escaped":  func() { staticWord(word(escaped)); decodeShellCommand("echo " + escaped) },
		"decode":   func() { decodeShellCommand("echo " + huge) },
		"static":   func() { staticWord(word(huge)) },
		"inline":   func() { inlineShellWords(word(huge), nil) },
		"constant": func() { constantWordFields(word(huge), nil) },
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		expand()
		runtime.ReadMemStats(&after)
		if used := after.TotalAlloc - before.TotalAlloc; used > 5<<20 {
			t.Errorf("%s allocated %d MB", name, used>>20)
		}
	}
	for text, want := range map[string]string{"{}": "{}", `'{a,b}'`: "{a,b}"} {
		if got, ok := staticWord(word(text)); !ok || got != want {
			t.Errorf("staticWord(%s) = %q, %v", text, got, ok)
		}
	}
}
