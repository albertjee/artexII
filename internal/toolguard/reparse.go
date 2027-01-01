package toolguard

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

var (
	// A quoted literal, a separator of commands, or a bare word.
	templateToken = regexp.MustCompile("[" + singleQuotes + "][^" + singleQuotes + "]*[" + singleQuotes + "]|" +
		"[" + doubleQuotes + "][^" + doubleQuotes + "]*[" + doubleQuotes + "]|" +
		"[;|&\n\r]+|[^\\s;|&(){}<>=`" + singleQuotes + doubleQuotes + "]+")
	shellCommandFlag = regexp.MustCompile(`^-[A-Za-z]*c[A-Za-z]*$`)
	// Values no interpreter gives a meaning to. PowerShell, unlike bash, also
	// takes a backslash as it is.
	plainValue           = regexp.MustCompile(`^([A-Za-z0-9._/:+-][A-Za-z0-9._/:@+-]*)?$`)
	plainPowerShellValue = regexp.MustCompile(`^([A-Za-z0-9._/\\:+-][A-Za-z0-9._/\\:@+-]*)?$`)
)

// reader names what reads a command's arguments a second time, as code.
type reader struct {
	name           string
	onlyPowerShell bool
	encoded        bool
}

func (r reader) plain(value string) bool {
	if isNetworkPath(value) {
		return false
	}
	if r.onlyPowerShell {
		return plainPowerShellValue.MatchString(value)
	}
	return plainValue.MatchString(value)
}

// Tools that take "ssh" as the name of a protocol.
var protocolTools = []string{"hydra", "medusa", "ncrack", "nxc", "netexec", "crackmapexec", "cme"}

type token struct {
	text  string
	at    int
	piped bool // the command it belongs to reads a pipe
	// an earlier word of the command is a tool that takes a protocol name
	protocol bool
}

// programName is the file name of a command word, without ".exe".
func programName(word string) string {
	lower := strings.ToLower(word)
	return strings.TrimSuffix(lower[strings.LastIndexAny(lower, `\/`)+1:], ".exe")
}

// secondReader looks for a second interpreter anywhere in a command: a value
// can reach it through a variable or a pipe as well as directly. code is the
// template without its placeholders and firstValue where the first one was.
// invoked are the command words that values are part of.
func secondReader(code string, firstValue int, invoked, values []string, windows bool) reader {
	var words []token
	piped, protocol := false, false
	for _, at := range templateToken.FindAllStringIndex(code, -1) {
		text := code[at[0]:at[1]]
		first, size := utf8.DecodeRuneInString(text)
		switch {
		case strings.ContainsRune(";|&\n\r", first):
			piped, protocol = text == "|" || text == "|&", false
			continue
		case strings.ContainsRune(singleQuotes+doubleQuotes, first):
			_, last := utf8.DecodeLastRuneInString(text)
			text = text[size : len(text)-last]
		}
		words = append(words, token{text, at[0], piped, protocol})
		protocol = protocol || slices.Contains(protocolTools, programName(text))
	}
	// Flags may come from the template or from a value.
	all := slices.Clone(values)
	for _, w := range words {
		all = append(all, w.text)
	}
	shellFlag := slices.ContainsFunc(all, shellCommandFlag.MatchString) ||
		strings.Contains(code, "<<<") || strings.Contains(code, "<(")

	found := reader{onlyPowerShell: true}
	add := func(name string, powerShell bool) {
		if found.name == "" {
			found.name = name
		}
		found.onlyPowerShell = found.onlyPowerShell && powerShell
	}
	check := func(w token, i int, atCommand bool) {
		if strings.Contains(w.text, "://") {
			return
		}
		name := programName(w.text)
		switch name {
		case "iex", "invoke-expression", "start-process":
			add(name, true)
		case "saps", "start":
			if windows && atCommand {
				add("Start-Process", true)
			}
		case "powershell", "pwsh":
			if slices.ContainsFunc(all, isEncodedFlag) {
				found.encoded = true
			}
			if found.encoded || i < 0 || !runsScriptFile(words[i+1:], firstValue) {
				add(name, true)
			}
		case "ssh":
			if !w.protocol {
				add(name, false)
			}
		case "wsl", "plink", "eval":
			add(name, false)
		case "bash", "sh", "dash", "zsh", "ksh", "su":
			if shellFlag || w.piped {
				add(name, false)
			}
		}
	}
	for i, w := range words {
		check(w, i, invokes.MatchString(code[:w.at]))
	}
	for _, w := range invoked {
		check(token{text: w}, -1, true)
	}
	lower := strings.ToLower(code)
	for _, api := range []string{"scriptblock]::create", "expandstring", "invokescript"} {
		if strings.Contains(lower, api) {
			add("PowerShell", true)
		}
	}
	return found
}

// flagName reports whether word is an abbreviation of PowerShell's option.
func flagName(word, option string) bool {
	word = strings.ToLower(word)
	if strings.HasPrefix(word, "/") {
		word = "-" + word[1:]
	}
	return len(word) > 1 && strings.HasPrefix(option, word)
}

func isEncodedFlag(word string) bool {
	return flagName(word, "-encodedcommand") || strings.EqualFold(word, "-ec")
}

// runsScriptFile reports "-File script.ps1" ahead of every value: what follows
// it is passed to the script as it is.
func runsScriptFile(words []token, firstValue int) bool {
	for i, w := range words {
		switch {
		case flagName(w.text, "-command") || isEncodedFlag(w.text):
			return false
		case flagName(w.text, "-file"):
			return i+1 < len(words) && words[i+1].at < firstValue &&
				strings.HasSuffix(strings.ToLower(words[i+1].text), ".ps1")
		}
	}
	return false
}
