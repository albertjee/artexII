package toolguard

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file finds parameters that become the code of another interpreter, as in
// python -c {x} or iex {x}. Quoting keeps such a value one argument, but that
// argument is then run, so no set of characters makes it safe.

// word is one word of a template with its parameters filled in, or a separator:
// ";" between commands, "|" between piped ones, "(" and ")".
type word struct {
	text, sep string
	param     string   // the first parameter that is part of the word
	lead      bool     // the word begins with a parameter
	vars      []string // shell variables it expands
}

var expandedVar = regexp.MustCompile(`\$(?:env:|\{)?([A-Za-z_]\w*)`)

type splitter struct {
	words []word
	cur   word
	open  bool // cur has started
}

func (s *splitter) add(text string, expands bool) {
	s.cur.text += text
	s.open = true
	if expands {
		for _, m := range expandedVar.FindAllStringSubmatch(text, -1) {
			s.cur.vars = append(s.cur.vars, strings.ToLower(m[1]))
		}
	}
}

func (s *splitter) end(sep string) {
	if s.open {
		s.words = append(s.words, s.cur)
		s.cur, s.open = word{}, false
	}
	// "&" at the start of a command calls what follows: "a | & b" stays a pipe.
	atStart := len(s.words) == 0 || s.words[len(s.words)-1].sep == "|"
	if sep != "" && !(sep == ";" && atStart) {
		s.words = append(s.words, word{sep: sep})
	}
}

// readLiteral reads the literal that the quote at the start of rest opens and returns
// its text and length. escape is the character that escapes another inside it,
// or 0. ok is false when the literal does not end.
func readLiteral(rest string, set string, escape rune) (text string, size int, ok bool) {
	var b strings.Builder
	_, i := utf8.DecodeRuneInString(rest)
	for i < len(rest) {
		r, n := utf8.DecodeRuneInString(rest[i:])
		i += n
		switch {
		case r == escape && i < len(rest):
			r, n = utf8.DecodeRuneInString(rest[i:])
			i += n
		case strings.ContainsRune(set, r):
			return b.String(), i, true
		}
		b.WriteRune(r)
	}
	return b.String(), i, false
}

// splitWords reads a command template as words, with quotes and escapes removed
// and each placeholder replaced by its value. ok is false when a quote does not
// end.
func splitWords(template string, params map[string]any, windows bool) (words []word, ok bool) {
	escape := '\\'
	if windows {
		escape = '`'
	}
	ok = true
	var s splitter
	names := make([]string, 0, len(params))
	for name := range params {
		names = append(names, name)
	}
	slices.Sort(names)
	var bare strings.Builder // unquoted text, kept whole so that $name is seen
	flush := func() {
		if bare.Len() > 0 {
			s.add(bare.String(), true)
			bare.Reset()
		}
	}
next:
	for i := 0; i < len(template); {
		rest := template[i:]
		for _, name := range names {
			if strings.HasPrefix(rest, "{"+name+"}") {
				flush()
				s.cur.lead = s.cur.lead || s.cur.text == ""
				s.add(ParamText(params[name]), false)
				if s.cur.param == "" {
					s.cur.param = name
				}
				i += len(name) + 2
				continue next
			}
		}
		r, size := utf8.DecodeRuneInString(rest)
		switch {
		case strings.ContainsRune(singleQuotes+doubleQuotes, r):
			set, inside := singleQuotes, rune(0)
			switch {
			case strings.ContainsRune(doubleQuotes, r):
				set, inside = doubleQuotes, escape
			case !windows && strings.HasSuffix(bare.String(), "$"):
				inside = escape // bash $'...'
			}
			flush()
			text, n, closed := readLiteral(rest, set, inside)
			s.add(text, set == doubleQuotes)
			size, ok = n, ok && closed
		case strings.HasPrefix(rest, "\\\n") || strings.HasPrefix(rest, "`\n") || strings.HasPrefix(rest, "`\r\n"):
			flush()
			s.end("")
			size = strings.IndexByte(rest, '\n') + 1
		case r == escape && len(rest) > size:
			_, n := utf8.DecodeRuneInString(rest[size:])
			bare.WriteString(rest[size : size+n])
			size += n
		case windows && !s.open && bare.Len() == 0 && strings.HasPrefix(rest, "<#"):
			if size = strings.Index(rest, "#>") + 2; size < 2 {
				size = len(rest)
			}
		case r == '#' && !s.open && bare.Len() == 0:
			if size = strings.IndexByte(rest, '\n'); size < 0 {
				size = len(rest)
			}
		case strings.HasPrefix(rest, "${"):
			if n := strings.IndexByte(rest, '}'); n > 0 {
				size = n + 1
			}
			bare.WriteString(rest[:size])
		case r == '&' && (strings.HasSuffix(bare.String(), ">") || strings.HasPrefix(rest, "&>")):
			bare.WriteRune(r)
		case strings.ContainsRune(";&|\n\r(){}", r):
			flush()
			sep := ";"
			if r == '(' || r == ')' || r == '|' && !strings.HasPrefix(rest, "||") {
				sep = string(r)
			} else if strings.HasPrefix(rest, "||") {
				size = 2
			}
			s.end(sep)
		case unicode.IsSpace(r):
			flush()
			s.end("")
		default:
			bare.WriteString(rest[:size])
		}
		i += size
	}
	flush()
	s.end("")
	return s.words, ok
}

// interpreter is how one language takes code on its command line.
type interpreter struct {
	name     *regexp.Regexp
	code     *regexp.Regexp // the option that holds code; group 1 is attached to it
	loads    *regexp.Regexp // the option that names code to load; group 1 likewise
	module   *regexp.Regexp // the option that runs a module; group 1 likewise
	takesArg []string       // options followed by a value of their own
	switches *regexp.Regexp // options that take nothing
	more     bool           // options are still read after the code
}

var interpreters = []interpreter{
	{
		name:     regexp.MustCompile(`^(?:pythonw?[0-9.]*|pyw?)$`),
		code:     regexp.MustCompile(`(?s)^-[^-WXmc]*c(.*)$`),
		module:   regexp.MustCompile(`(?s)^-[bBdEiIOPqRsSuvx]*m(.*)$`),
		takesArg: []string{"-W", "-X", "--check-hash-based-pycs"},
		switches: regexp.MustCompile(`^-[bBdEhiIOPqRsSuvVx]+$|^-[23](\.[0-9]+)?(-32|-64)?$`),
	},
	{
		name:     regexp.MustCompile(`^node(?:js)?$`),
		code:     regexp.MustCompile(`(?s)^(?:-e|-p|-pe|--eval|--print)(=.*)?$`),
		loads:    regexp.MustCompile(`(?s)^(?:-r|--require|--import|--loader|--experimental-loader)(=.*)?$`),
		takesArg: []string{"-C", "--conditions", "--env-file"},
		switches: regexp.MustCompile(`^--(?:no-|trace-|enable-)[\w-]+$|^-[ci]$`),
		more:     true,
	},
	{
		name:     regexp.MustCompile(`^perl[0-9.]*$`),
		code:     regexp.MustCompile(`(?s)^-[^-MmIieE]*[eE](.*)$`),
		loads:    regexp.MustCompile(`(?s)^-[wWtTcnpls0-9]*[Mm](.*)$`),
		takesArg: []string{"-I"},
		switches: regexp.MustCompile(`^-[wWtTcnplsaUufX]+$|^-0[0-7]*$`),
		more:     true,
	},
	{
		name:     regexp.MustCompile(`^ruby[0-9.]*w?$`),
		code:     regexp.MustCompile(`(?s)^-[^-IrCEe]*e(.*)$`),
		loads:    regexp.MustCompile(`(?s)^-[wWdvnplacsy]*r(.*)$`),
		takesArg: []string{"-I", "-C", "-E", "--encoding"},
		switches: regexp.MustCompile(`^-[wWdvnplacsy]+$`),
		more:     true,
	},
	{
		name:     regexp.MustCompile(`^php[0-9.]*$`),
		code:     regexp.MustCompile(`(?s)^(?:-[^-dcfztrRBE]*[rRBE]|--run|--process-begin|--process-code|--process-end)(.*)$`),
		module:   regexp.MustCompile(`(?s)^-f(.*)$`),
		takesArg: []string{"-d", "-c", "-z", "-t", "-S"},
		switches: regexp.MustCompile(`^-[naqleh]+$`),
		more:     true,
	},
}

var (
	assignment = regexp.MustCompile(`(?s)^\$?(?:env:)?([A-Za-z_]\w*)(\+?=.*)?$`)
	redirect   = regexp.MustCompile(`(?s)^[0-9]?(?:>>?|<)(.*)$`)
	splatted   = regexp.MustCompile(`^@([A-Za-z_]\w*)$`)
	// A word with one of these names is the script, whatever option precedes it.
	scriptFile = regexp.MustCompile(`(?i)\.(?:pyw?|[cm]?js|ts|pl|pm|rb|php|phar)$`)
	// A word that may stand between a command and the program it runs.
	beforeProgram = regexp.MustCompile(`(?s)^(?:-.*|[A-Za-z_]\w*=.*|[0-9]+(?:\.[0-9]+)?[smhd]?)$`)
	// Words that run the command after them.
	launchers = []string{"sudo", "doas", "env", "nohup", "nice", "time", "timeout", "command", "exec", "xargs",
		"setsid", "stdbuf", "run", "then", "do", "else", "!", "start-process", "saps", "start"}
	// Commands whose later words are again a command line.
	remoteShells = []string{"ssh", "plink", "wsl", "cmd"}
)

// codeReader looks for code that a parameter is part of. It returns the
// parameter and the program that runs it, or two empty strings.
type codeReader struct {
	words   []word
	params  map[string]any
	tainted map[string]string // variable name -> the parameter it holds
}

// holds returns the parameter that words[i] carries, directly or in a variable.
func (c *codeReader) holds(i int) string {
	if c.words[i].param != "" {
		return c.words[i].param
	}
	for _, v := range c.words[i].vars {
		if p := c.tainted[v]; p != "" {
			return p
		}
	}
	return ""
}

// expression returns the parameter in the word at i, including a (...) group
// that starts there, and the index after it.
func (c *codeReader) expression(i int) (string, int) {
	found, depth := "", 0
	for ; i < len(c.words); i++ {
		w := c.words[i]
		switch {
		case w.sep == "(":
			depth++
		case w.sep == ")":
			depth--
		case w.sep == "":
			if found == "" {
				found = c.holds(i)
			}
		}
		opens := i+1 < len(c.words) && c.words[i+1].sep == "(" && strings.HasSuffix(w.text, "$")
		if depth <= 0 && !opens {
			return found, i + 1
		}
	}
	return found, i
}

// upstream returns the parameter anywhere in the pipeline that feeds words[i].
func (c *codeReader) upstream(i int) string {
	piped := false
	for i--; i >= 0 && c.words[i].sep != ";"; i-- {
		piped = piped || c.words[i].sep == "|"
		if p := c.holds(i); piped && p != "" {
			return p
		}
	}
	return ""
}

// assignments records the variables that are given a parameter.
func (c *codeReader) assignments() {
	start := 0
	for i := 0; i <= len(c.words); i++ {
		if i < len(c.words) && c.words[i].sep != ";" && c.words[i].sep != "|" {
			continue
		}
		first := start
		if first < i && c.words[first].text == "export" {
			first++
		}
		start = i + 1
		if first >= i {
			continue
		}
		m := assignment.FindStringSubmatch(c.words[first].text)
		if m == nil || m[2] == "" && (first+1 >= i || !strings.HasSuffix(c.words[first+1].text, "=")) {
			continue
		}
		for j := first; j < i; j++ {
			if p := c.holds(j); p != "" {
				c.tainted[strings.ToLower(m[1])] = p
				break
			}
		}
	}
}

// expressionArgument checks iex, which runs its argument.
func (c *codeReader) expressionArgument(i int) string {
	j := i + 1
	if j < len(c.words) && strings.HasPrefix(c.words[j].text, "-") {
		if !flagName(c.words[j].text, "-command") {
			// Which word is the code cannot be told, so none may be a value.
			for ; j < len(c.words) && c.words[j].sep != ";" && c.words[j].sep != "|"; j++ {
				if p := c.holds(j); p != "" {
					return p
				}
			}
			return c.upstream(i)
		}
		j++
	}
	p, _ := c.expression(j)
	if p == "" {
		p = c.upstream(i)
	}
	return p
}

// atCommand reports that words[i] is where a program goes: first in its
// command, or after words that run what follows them.
func (c *codeReader) atCommand(i int) bool {
	for j := i - 1; j >= 0 && c.words[j].sep == ""; j-- {
		text := c.words[j].text
		switch {
		case slices.Contains(launchers, programName(text)), strings.HasSuffix(text, "="),
			text == "--", text == "-exec", text == "-execdir":
			return true
		case beforeProgram.MatchString(text):
		case j > 0 && strings.HasPrefix(c.words[j-1].text, "-"): // an option's value
		default:
			for j > 0 && c.words[j-1].sep == "" {
				j--
			}
			return slices.Contains(remoteShells, programName(c.words[j].text))
		}
	}
	return true
}

// asOption returns the parameter that makes words[i] an option: one that begins
// the word with "-", or a variable that may add words of its own.
func (c *codeReader) asOption(i int) string {
	w := c.words[i]
	if m := splatted.FindStringSubmatch(w.text); m != nil {
		return c.tainted[strings.ToLower(m[1])]
	}
	if w.lead && strings.HasPrefix(w.text, "-") {
		return w.param
	}
	if strings.HasPrefix(w.text, "$") {
		if p := c.holds(i); p != "" && strings.HasPrefix(ParamText(c.params[p]), "-") {
			return p
		}
	}
	return ""
}

// rest returns the first parameter in the command from words[i] on.
func (c *codeReader) rest(i int) string {
	for ; i < len(c.words) && c.words[i].sep != ";" && c.words[i].sep != "|"; i++ {
		if p := c.holds(i); p != "" {
			return p
		}
	}
	return ""
}

// optionValue returns the parameter in the value of the option at i, attached
// to it or in the words after it, and the index after that value.
func (c *codeReader) optionValue(i int, attached string) (string, int) {
	if attached != "" {
		return c.holds(i), i + 1
	}
	return c.expression(i + 1)
}

// options reads an interpreter's options up to its script, as it would.
func (c *codeReader) options(i int, in interpreter) string {
	fromStdin := true
	unsure := false // the last option may take the next word as its value
	for j := i + 1; j < len(c.words); j++ {
		w := c.words[j]
		if w.sep != "" {
			fromStdin = fromStdin && w.sep != "("
			break
		}
		if m := redirect.FindStringSubmatch(w.text); m != nil && w.param == "" {
			if strings.HasPrefix(w.text, "<<<") {
				p, _ := c.expression(j + 1)
				return p
			}
			if m[1] == "" {
				j++
			}
			continue
		}
		if p := c.asOption(j); p != "" {
			return p
		}
		if m, loads := codeOption(in, w.text); m != nil {
			p, after := c.optionValue(j, m[1])
			if p != "" || !loads && !in.more {
				return p
			}
			fromStdin, unsure, j = fromStdin && loads, false, after-1
			continue
		}
		if in.module != nil {
			if m := in.module.FindStringSubmatch(w.text); m != nil {
				return c.moduleCode(j, m[1])
			}
		}
		switch {
		case slices.Contains(in.takesArg, w.text):
			unsure, j = false, j+1
			continue
		case w.text == "--":
			fromStdin = j+1 >= len(c.words)
		case w.text != "-" && strings.HasPrefix(w.text, "-"):
			// A short option with text attached, or "--name=value", is complete.
			unsure = !in.switches.MatchString(w.text) &&
				(len(w.text) == 2 || strings.HasPrefix(w.text, "--") && !strings.Contains(w.text, "="))
			continue
		case w.text != "-" && unsure && !scriptFile.MatchString(w.text):
			fromStdin, unsure = false, false
			continue
		case w.text != "-":
			fromStdin = false
		}
		break
	}
	if fromStdin {
		return c.upstream(i)
	}
	return ""
}

// codeOption matches an option that holds code or names code to load.
func codeOption(in interpreter, text string) (match []string, loads bool) {
	if m := in.code.FindStringSubmatch(text); m != nil {
		return m, false
	}
	if in.loads != nil {
		return in.loads.FindStringSubmatch(text), true
	}
	return nil, false
}

// moduleCode checks the module or file named at i. timeit runs its arguments.
func (c *codeReader) moduleCode(i int, attached string) string {
	name, after := attached, i+1
	if name == "" && after < len(c.words) {
		name, after = c.words[after].text, after+1
	}
	if name == "timeit" {
		return c.rest(after)
	}
	return ""
}

// valueAsCode returns the parameter that another interpreter would run as code,
// with that interpreter's name, or two empty strings. ok is false when the
// template cannot be read as words.
func valueAsCode(template string, params map[string]any, windows bool) (param, program string, ok bool) {
	words, ok := splitWords(template, params, windows)
	if !ok {
		return "", "", false
	}
	c := &codeReader{words: words, params: params, tainted: map[string]string{}}
	c.assignments()
	for i, w := range c.words {
		name := programName(w.text)
		if !c.atCommand(i) {
			continue
		}
		if name == "iex" || name == "invoke-expression" {
			if p := c.expressionArgument(i); p != "" {
				return p, name, true
			}
			continue
		}
		for _, in := range interpreters {
			if !in.name.MatchString(name) {
				continue
			}
			if p := c.options(i, in); p != "" {
				return p, name, true
			}
		}
	}
	return "", "", true
}
