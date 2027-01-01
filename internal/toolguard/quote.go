package toolguard

import (
	"maps"
	"runtime"
	"slices"
	"strings"
)

// PowerShell treats the typographic single quotes as quote characters too.
var powerShellQuotes = strings.NewReplacer("'", "''",
	"\u2018", "\u2018\u2018", "\u2019", "\u2019\u2019", "\u201a", "\u201a\u201a", "\u201b", "\u201b\u201b")

// QuoteArg quotes a value as one literal argument for the shell Bash runs:
// PowerShell on Windows, bash elsewhere.
func QuoteArg(s string) string { return quoteArg(s, runtime.GOOS == "windows") }

func quoteArg(s string, windows bool) string {
	if windows {
		return "'" + powerShellQuotes.Replace(s) + "'"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ExpandPlaceholders replaces each {name} in one pass, so a substituted value is
// never read as another placeholder.
func ExpandPlaceholders(template string, values map[string]string) string {
	pairs := make([]string, 0, 2*len(values))
	for _, name := range slices.Sorted(maps.Keys(values)) {
		pairs = append(pairs, "{"+name+"}", values[name])
	}
	return strings.NewReplacer(pairs...).Replace(template)
}
