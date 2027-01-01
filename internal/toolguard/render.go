package toolguard

import (
	"encoding/json"
	"fmt"
	"maps"
	"os/exec"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// RefusedError says why a command tool call cannot be built safely. Its text
// names the parameter and the rule, never the value.
type RefusedError struct{ reason string }

func (e *RefusedError) Error() string { return e.reason }

func refusef(format string, args ...any) error { return &RefusedError{fmt.Sprintf(format, args...)} }

// ParamText is the text of a parameter value: scalars as they are, arrays and
// objects as compact JSON.
func ParamText(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return fmt.Sprintf("%g", x)
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// RenderCommand fills each {name} of a command tool's template with that
// parameter as one literal argument of the shell Bash runs. It returns a
// *RefusedError when the quoting would not hold for the template or a value.
// The approval gate and the executor both call it.
func RenderCommand(template string, params map[string]any) (string, error) {
	return renderCommand(template, params, runtime.GOOS == "windows", exec.LookPath)
}

// Where the scan of a template is, in the shell's own terms.
const (
	inCode = iota
	inSingle
	inDouble
	inANSI     // bash $'...'
	inBacktick // bash command substitution
	inLineComment
	inBlockComment
)

const (
	singleQuotes = "'\u2018\u2019\u201a\u201b" // PowerShell's
	doubleQuotes = "\"\u201c\u201d\u201e"
)

var (
	// An expansion inside double quotes that cannot hold a nested quote.
	plainExpansion = regexp.MustCompile("^\\$(\\([^()`'\"\u2018-\u201e]*\\)|\\{\\w*\\})")
	hereString     = regexp.MustCompile("^@[" + singleQuotes + doubleQuotes + "][ \t]*[\r\n]")
	// Text after which the next word is run as a command.
	invokes = regexp.MustCompile(`(?i)(^\s*|[;|&({\n\r]\s*|(^|\s)[.=]\s+|\b(start-process|saps|start)(\s+-filepath)?\s+)$`)
	// invokeOp is what makes the following value itself a command.
	invokeOp = regexp.MustCompile(`(?i)(&|(^|[;|({\n\r])\s*(\.|saps|start)|\bstart-process)(\s+-filepath)?\s*$`)
	// A variable run as a command, and an assignment that fills one.
	invokesVariable = regexp.MustCompile(`(?i)(&|(^|[;|({\n\r])\s*(\.|saps|start)|\bstart-process)(\s+-filepath)?\s*\$`)
	assigned        = regexp.MustCompile(`\$[\w:]+\s*=\s*$`)
	// Places where bash keeps a word in a variable, and where it may later
	// evaluate what a variable holds.
	bashStores = regexp.MustCompile(`((^|[\s;&|(])[A-Za-z_]\w*(\[[^\]]*\])?\+?=|\bfor\s+\w+\s+in\s[^;|&\n]*|<<<\s*|` +
		`(^|[;|&(\n])\s*set\s[^;|&\n]*|\bprintf\s+-v\s+\w+\s[^;|&\n]*)$`)
	bashReads = regexp.MustCompile(`\(\(|\$\[|\[\[\s|\$\{[#!]?\w+(\[|:[^-=+?}])|\w\[|\bdeclare\s+-[A-Za-z]*i|(^|[\s;|&(])let\s`)
	// Text after which bash evaluates a word even though it is quoted: a
	// substring offset, a subscript, or a name given to a builtin.
	bashEvaluates = regexp.MustCompile(`(\$\{[^}]*\[[^}]*|\$\{[#!]?\w+:([^-=+?}][^}]*)?|(^|[\s;|&(])[A-Za-z_]\w*\[[^\]\s]*|` +
		`(^|[;|&(\n]|\bthen\b|\bdo\b)\s*(let\s+[^;|&\n]*|(declare|typeset|local)\s+([^;|&\n]*-[A-Za-z]*i[^;|&\n]*|[^;|&\n]*\s)?|(read|unset)\s+([^<;|&\n]*\s)?)|` +
		`(^|[\s;|&(])(printf|test|\[)\s+([^;|&\n]*\s)?-v\s+)$`)
	quoted   = regexp.MustCompile("[" + singleQuotes + "]([^" + singleQuotes + "]*)[" + singleQuotes + "]|[" + doubleQuotes + "]([^" + doubleQuotes + "]*)[" + doubleQuotes + "]")
	bareWord = regexp.MustCompile(`[^\s;|&(){}<>]+`)
)

type scanner struct {
	windows  bool
	template string
	state    int
	unsure   string // set once the rest of the template cannot be followed
	escaped  int    // where the text after the last escape pair starts
	// bash only: open parentheses of (( )), brackets of $[ ], and inside [[ ]].
	parens, brackets int
	condition        bool
}

func renderCommand(template string, params map[string]any, windows bool, lookPath func(string) (string, error)) (string, error) {
	names := slices.Sorted(maps.Keys(params))
	placeholder := func(s string) (string, bool) {
		for _, name := range names {
			if strings.HasPrefix(s, "{"+name+"}") {
				return name, true
			}
		}
		return "", false
	}
	sc := &scanner{windows: windows, template: template}
	var out, fixed strings.Builder // fixed is the template without its placeholders
	var filled []string            // names whose value became shell input
	var valueCommands []string     // command words that a value is or completes
	var valueStrings []string      // values in a position that may name a command
	lastEnd, used, firstValue := -1, false, 0
	for i := 0; i < len(template); {
		name, ok := placeholder(template[i:])
		if !ok {
			n := sc.step(i, placeholder)
			out.WriteString(template[i : i+n])
			fixed.WriteString(template[i : i+n])
			i += n
			continue
		}
		end := i + len(name) + 2
		used = true
		value := ParamText(params[name])
		switch {
		case sc.unsure != "":
			return "", refusef("the command template uses %s, so the quoting of {%s} cannot be checked", sc.unsure, name)
		case sc.parens > 0 || sc.brackets > 0 || sc.condition:
			return "", refusef("the command template has {%s} inside (( )), $[ ] or [[ ]], where bash evaluates it", name)
		case sc.state == inLineComment || sc.state == inBlockComment:
			return "", refusef("the command template has {%s} in a comment: remove it", name)
		case sc.state != inCode:
			return "", refusef("the command template puts {%s} inside quotes: remove them, values are quoted automatically", name)
		default:
			_, followed := placeholder(template[end:])
			if err := sc.checkPlace(name, i, end, i == lastEnd || followed); err != nil {
				return "", err
			}
			if !windows && bashEvaluates.MatchString(template[:i]) {
				return "", refusef("the command template has {%s} where bash evaluates it even when quoted", name)
			}
			stored := !windows && bashStores.MatchString(template[:i])
			if stored && bashReads.MatchString(template) && !plainValue.MatchString(value) {
				return "", refusef("parameter %q is kept in a variable that bash may evaluate, so it may only hold letters, digits and . _ - / : @ + (no spaces)", name)
			}
			if windows {
				if err := checkWindowsValue(name, params[name], template, i, end); err != nil {
					return "", err
				}
			}
			filled = append(filled, name)
			start := strings.LastIndexFunc(template[:i], endsWord) + 1
			head, word := template[:start], template[start:i]+value+cutWord(template[end:])
			prefix := template[start:i]
			kept := stored || assigned.MatchString(template[:i])
			// Text glued before a value can make the word an expression.
			expression := strings.Contains(prefix, "=") || strings.HasPrefix(prefix, "[") ||
				strings.HasPrefix(prefix, "$") && !invokeOp.MatchString(head)
			switch {
			case kept && (!windows || invokesVariable.MatchString(template)):
				valueCommands = append(valueCommands, value)
			case prefix == "" && invokeOp.MatchString(head),
				prefix != "" && !expression && invokes.MatchString(head),
				!windows && invokes.MatchString(head):
				valueCommands = append(valueCommands, word)
			case kept || invokes.MatchString(head):
				valueStrings = append(valueStrings, value)
			}
		}
		if firstValue == 0 {
			firstValue = fixed.Len()
		}
		out.WriteString(quoteArg(value, windows))
		fixed.WriteByte(' ')
		i, lastEnd = end, end
	}
	if used && (sc.state == inSingle || sc.state == inDouble || sc.state == inANSI || sc.state == inBacktick) {
		return "", refusef("the command template has an unterminated quote")
	}
	if len(filled) == 0 {
		return out.String(), nil
	}
	name, program, ok := valueAsCode(template, params, windows)
	if !ok {
		return "", refusef("the command template has a quote that does not end, so its parameters cannot be checked")
	}
	if name != "" {
		return "", refusef("parameter %q would be part of the code that %s runs: pass it as a separate argument that the code reads (such as sys.argv), or use a script tool", name, program)
	}
	values := make([]string, len(filled))
	for i, name := range filled {
		values[i] = ParamText(params[name])
	}
	if reader := secondReader(fixed.String(), firstValue, valueCommands, values, windows); reader.name != "" {
		if reader.encoded {
			return "", refusef("the command template passes a parameter to an encoded PowerShell command: use a script tool")
		}
		for i, name := range filled {
			if !reader.plain(values[i]) {
				return "", refusef("parameter %q is read a second time by %s, so it may only hold letters, digits and . _ - / : @ + (no spaces): for other values use a script tool", name, reader.name)
			}
		}
	}
	if windows && runsBatch(fixed.String(), valueCommands, valueStrings, lookPath) {
		for i, name := range filled {
			// cmd.exe reads the line again, and also splits on , ; and =.
			if strings.ContainsAny(values[i], "&|<>^%!(),;=\r\n") {
				return "", refusef("parameter %q has a line break or one of & | < > ^ %% ! ( ) , ; = and this command runs through cmd.exe or a batch file", name)
			}
		}
	}
	return out.String(), nil
}

// runsBatch reports whether a command line may reach cmd.exe. Only words of the
// template are looked up: a value could name a host to be contacted.
func runsBatch(fixed string, valueCommands, valueStrings []string, lookPath func(string) (string, error)) bool {
	words := strings.FieldsFunc(fixed, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(";|&(){}"+singleQuotes+doubleQuotes, r)
	})
	literals, commands := splitCommand(fixed)
	return slices.ContainsFunc(append(append(words, literals...), commands...), func(w string) bool { return isBatch(w, lookPath) }) ||
		// A command given as a relative or network path is not looked at.
		slices.ContainsFunc(commands, isUnseenScript) ||
		slices.ContainsFunc(valueStrings, isBatchName) ||
		// What a value names is unknown unless it says it is a program.
		slices.ContainsFunc(valueCommands, func(w string) bool { return isBatchName(w) || !isProgram(w) })
}

// step reads template text at i that is not a placeholder, updates the state and
// returns how many bytes it read. It never reads into a placeholder.
func (sc *scanner) step(i int, placeholder func(string) (string, bool)) int {
	rest := sc.template[i:]
	r, size := utf8.DecodeRuneInString(rest)
	// pair is the length of an escape together with what it escapes.
	pair := func() int {
		if _, ok := placeholder(rest[size:]); ok || len(rest) == size {
			return size
		}
		_, next := utf8.DecodeRuneInString(rest[size:])
		sc.escaped = i + size + next
		return size + next
	}
	prev := ' '
	if i > 0 {
		prev, _ = utf8.DecodeLastRuneInString(sc.template[:i])
	}
	if sc.windows {
		return sc.stepPowerShell(rest, r, size, prev, pair)
	}
	return sc.stepBash(rest, r, size, prev, pair)
}

func (sc *scanner) stepPowerShell(rest string, r rune, size int, prev rune, pair func() int) int {
	single, double := strings.ContainsRune(singleQuotes, r), strings.ContainsRune(doubleQuotes, r)
	next, nextSize := utf8.DecodeRuneInString(rest[size:])
	// An escaped space or separator is part of a word, not the end of one.
	at := len(sc.template) - len(rest)
	startsToken := (at == 0 || at != sc.escaped) && (unicode.IsSpace(prev) || strings.ContainsRune(";|&(", prev))
	switch sc.state {
	case inCode:
		switch {
		case r == '`':
			return pair()
		case r == '#' && (strings.HasSuffix(sc.template[:at], "`\n") || strings.HasSuffix(sc.template[:at], "`\r\n")):
			sc.unsure = "a '#' after a line continuation"
		case hereString.MatchString(rest):
			sc.unsure = "a here-string"
		case single:
			sc.state = inSingle
		case double:
			sc.state = inDouble
		case strings.HasPrefix(rest, "--%"):
			sc.unsure = "--%"
		case startsToken && strings.HasPrefix(rest, "<#"):
			sc.state = inBlockComment
			return 2
		case r == '#' && startsToken:
			sc.state = inLineComment
		case r == '#' && !unicode.IsLetter(prev) && !unicode.IsDigit(prev) && !strings.ContainsRune(`_-./\:?%`, prev):
			sc.unsure = "a '#' that may or may not start a comment"
		}
	case inSingle:
		if single {
			if strings.ContainsRune(singleQuotes, next) {
				return size + nextSize
			}
			sc.closeLiteral(prev)
		}
	case inDouble:
		switch {
		case r == '`':
			return pair()
		case double:
			if strings.ContainsRune(doubleQuotes, next) {
				return size + nextSize
			}
			sc.closeLiteral(prev)
		case strings.HasPrefix(rest, "$(") && !plainExpansion.MatchString(rest):
			sc.unsure = "a subexpression with quotes inside a quoted string"
		}
	case inLineComment:
		if r == '\n' || r == '\r' {
			sc.state = inCode
		}
	case inBlockComment:
		if strings.HasPrefix(rest, "#>") {
			sc.state = inCode
			return 2
		}
	}
	return size
}

func (sc *scanner) stepBash(rest string, r rune, size int, prev rune, pair func() int) int {
	switch sc.state {
	case inCode:
		switch {
		case r == '\\':
			return pair()
		case r == '#' && strings.HasSuffix(sc.template[:len(sc.template)-len(rest)], "\\\n"):
			sc.unsure = "a '#' after a line continuation"
		case r == '\'':
			sc.state = inSingle
		case r == '"':
			sc.state = inDouble
		case strings.HasPrefix(rest, "$$"):
			return 2
		case strings.HasPrefix(rest, "$'"):
			sc.state = inANSI
			return 2
		case r == '`':
			sc.state = inBacktick
		case sc.parens == 0 && strings.HasPrefix(rest, "(("):
			sc.parens = 2
			return 2
		case sc.parens > 0 && r == '(':
			sc.parens++
		case sc.parens > 0 && r == ')':
			sc.parens--
		case strings.HasPrefix(rest, "$["):
			sc.brackets++
			return 2
		case sc.brackets > 0 && r == '[':
			sc.brackets++
		case sc.brackets > 0 && r == ']':
			sc.brackets--
		case strings.HasPrefix(rest, "[[") && strings.ContainsRune(" \t\n;|&()", prev) && len(rest) > 2 && strings.ContainsRune(" \t\n", rune(rest[2])):
			sc.condition = true
			return 2
		case strings.HasPrefix(rest, "]]") && strings.ContainsRune(" \t\n", prev):
			sc.condition = false
			return 2
		case r == '#' && (len(rest) == len(sc.template) || len(sc.template)-len(rest) != sc.escaped) && strings.ContainsRune(" \t\n;|&()<>", prev):
			sc.state = inLineComment
		case strings.HasPrefix(rest, "<<<"):
			return 3
		case sc.parens == 0 && strings.HasPrefix(rest, "<<"):
			sc.unsure = "a here-document"
			return 2
		}
	case inSingle:
		if r == '\'' {
			sc.state = inCode
		}
	case inANSI, inBacktick:
		switch {
		case r == '\\':
			return pair()
		case sc.state == inANSI && r == '\'', sc.state == inBacktick && r == '`':
			sc.state = inCode
		}
	case inDouble:
		switch {
		case r == '\\':
			return pair()
		case r == '"':
			sc.state = inCode
		case r == '`', (strings.HasPrefix(rest, "$(") || strings.HasPrefix(rest, "${")) && !plainExpansion.MatchString(rest):
			sc.unsure = "a substitution with quotes inside a quoted string"
		}
	case inLineComment:
		if r == '\n' {
			sc.state = inCode
		}
	}
	return size
}

// closeLiteral ends a PowerShell quoted string. PowerShell 5.1 lets a trailing
// backslash escape the quote it adds for the native program, which joins the
// next argument to this one.
func (sc *scanner) closeLiteral(prev rune) {
	sc.state = inCode
	if prev == '\\' {
		sc.unsure = "a quoted string ending in a backslash"
	}
}

func endsWord(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(";|&(){}<>", r) }

// cutWord returns s up to the end of its first word.
func cutWord(s string) string {
	if n := strings.IndexFunc(s, endsWord); n >= 0 {
		return s[:n]
	}
	return s
}

// splitCommand returns the quoted literals of a template, each one word even
// with spaces in it, and the words in command position. Text inside a literal
// is never a command position.
func splitCommand(s string) (literals, commands []string) {
	var masked strings.Builder // s with each literal replaced by _
	last := 0
	for _, m := range quoted.FindAllStringSubmatchIndex(s, -1) {
		content := s[max(m[2], m[4]):max(m[3], m[5])]
		literals = append(literals, content)
		masked.WriteString(s[last:m[0]])
		if invokes.MatchString(masked.String()) {
			commands = append(commands, content)
		}
		masked.WriteString("_")
		last = m[1]
	}
	masked.WriteString(s[last:])
	code := masked.String()
	for _, loc := range bareWord.FindAllStringIndex(code, -1) {
		if invokes.MatchString(code[:loc[0]]) {
			commands = append(commands, code[loc[0]:loc[1]])
		}
	}
	return literals, commands
}

// checkPlace looks at what touches the placeholder template[i:end], which is
// outside quotes: a neighbour can change how the quoted value is read.
func (sc *scanner) checkPlace(name string, i, end int, besidePlaceholder bool) error {
	before, after := sc.template[:i], sc.template[end:]
	prev, _ := utf8.DecodeLastRuneInString(before)
	if !sc.windows {
		if strings.HasSuffix(before, `\`) || strings.HasSuffix(before, "$") {
			return refusef("the command template has \\ or $ right before {%s}: remove it", name)
		}
		return nil
	}
	next, _ := utf8.DecodeRuneInString(after)
	quotes := singleQuotes + doubleQuotes
	hereLike := prev == '@' && (len(before) == 1 || strings.ContainsRune(" \t\r\n;|&(", rune(before[len(before)-2])))
	switch {
	case prev == '`' || hereLike:
		return refusef("the command template has a backtick or @ right before {%s}: remove it", name)
	case besidePlaceholder || strings.ContainsRune(quotes, prev) || strings.ContainsRune(quotes, next):
		return refusef("the command template joins {%s} to a quote or another placeholder: separate them", name)
	}
	return nil
}

// checkWindowsValue refuses what Windows PowerShell does not hand to a native
// program as exactly one argument, however it is quoted.
func checkWindowsValue(name string, raw any, template string, i, end int) error {
	value := ParamText(raw)
	before := template[strings.LastIndexFunc(template[:i], unicode.IsSpace)+1 : i]
	after := template[end:]
	if n := strings.IndexFunc(after, unicode.IsSpace); n >= 0 {
		after = after[:n]
	}
	// The rest of the word, without what ends the argument.
	tail := after
	if n := strings.IndexAny(tail, ";|&)}<>"); n >= 0 {
		tail = tail[:n]
	}
	following := strings.TrimLeft(template[end:], " \t")
	switch {
	case strings.Contains(value, `"`):
		switch raw.(type) {
		case []any, map[string]any:
			return refusef("parameter %q is a list or object, passed as JSON with double quotes, which a Windows command cannot carry: use a script tool, which receives parameters as JSON on stdin", name)
		}
		return refusef("parameter %q has a double quote, which a Windows command cannot carry: leave it out or use a script tool", name)
	case strings.HasSuffix(value, `\`):
		return refusef("parameter %q ends with a backslash: remove the trailing backslash", name)
	case strings.HasSuffix(strings.TrimRight(tail, singleQuotes+doubleQuotes), `\`):
		return refusef("the command template has a backslash at the end of the word with {%s}: remove it", name)
	case value == "--%" || before+value+after == "--%":
		return refusef("parameter %q would be read as the PowerShell --%% token", name)
	case value == "" && before == "" && after == "" && following != "" && !strings.ContainsRune(";|&)}<>#\r\n", rune(following[0])):
		return refusef("parameter %q is empty, and PowerShell drops an empty argument, which shifts the ones after it: give a value", name)
	}
	return nil
}

// isProgram reports a name that cannot be a batch file.
func isProgram(word string) bool {
	switch strings.ToLower(path.Ext(word)) {
	case ".exe", ".com", ".ps1":
		return true
	}
	return false
}

// isNetworkPath reports a path that starts with two slashes of either kind.
func isNetworkPath(word string) bool {
	return len(word) > 1 && strings.IndexByte(`\/`, word[0]) >= 0 && strings.IndexByte(`\/`, word[1]) >= 0
}

// isUnseenScript reports a relative or network command path that may name a
// batch file: the gate does not know the work directory and does not look at
// other hosts.
func isUnseenScript(word string) bool {
	if !strings.ContainsAny(word, `\/`) || strings.Contains(word, "://") || isProgram(word) {
		return false
	}
	rooted := strings.HasPrefix(word, `\`) || strings.HasPrefix(word, "/") || len(word) > 1 && word[1] == ':'
	return isNetworkPath(word) || !rooted
}

// isBatchName reports whether a word says by itself that cmd.exe will run.
func isBatchName(word string) bool {
	lower := strings.ToLower(word)
	if strings.Contains(lower, "comspec") {
		return true
	}
	if strings.Contains(lower, "://") {
		return false
	}
	base := lower[strings.LastIndexAny(lower, `\/`)+1:]
	return base == "cmd" || base == "cmd.exe" || strings.HasSuffix(base, ".cmd") || strings.HasSuffix(base, ".bat")
}

// isBatch reports whether a word of the template is, or would run, cmd.exe.
func isBatch(word string, lookPath func(string) (string, error)) bool {
	if isBatchName(word) {
		return true
	}
	if strings.Contains(word, "://") || isNetworkPath(word) {
		return false
	}
	found, err := lookPath(word)
	return err == nil && isBatchName(found)
}
