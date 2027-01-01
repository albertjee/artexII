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
	code     *regexp.Regexp // the option; group 1 is code attached to it
	takesArg []string       // options followed by a value of their own
	script   *regexp.Regexp // options after which the rest are not options
	more     bool           // options are still read after the code
}

var interpreters = []interpreter{
	{
		name:     regexp.MustCompile(`^(?:pythonw?[0-9.]*|pyw?)$`),
		code:     regexp.MustCompile(`(?s)^-[bBdEhiIOPqRsSuvVx]*c(.*)$`),
		takesArg: []string{"-W", "-X", "--check-hash-based-pycs"},
		script:   regexp.MustCompile(`^-[bBdEiIOPqRsSuvx]*m`),
	},
	{
		name:     regexp.MustCompile(`^node(?:js)?$`),
		code:     regexp.MustCompile(`(?s)^(?:-e|-p|-pe|--eval|--print)(=.*)?$`),
		takesArg: []string{"-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions", "--env-file"},
		more:     true,
	},
	{
		name:     regexp.MustCompile(`^perl[0-9.]*$`),
		code:     regexp.MustCompile(`(?s)^-[acnpstTuUwWXlf0-9]*[eE](.*)$`),
		takesArg: []string{"-I", "-M", "-m"},
		more:     true,
	},
	{
		name:     regexp.MustCompile(`^ruby[0-9.]*w?$`),
		code:     regexp.MustCompile(`(?s)^-[adhlnpswvWy0-9]*e(.*)$`),
		takesArg: []string{"-I", "-r", "-C", "-E", "--encoding"},
		more:     true,
	},
	{
		name:     regexp.MustCompile(`^php[0-9.]*$`),
		code:     regexp.MustCompile(`(?s)^(?:-r|-B|-R|-E|--run|--process-begin|--process-code|--process-end)(.*)$`),
		takesArg: []string{"-d", "-c", "-z", "-t", "-S"},
		script:   regexp.MustCompile(`^-f`),
		more:     true,
	},
}

var (
	assignment = regexp.MustCompile(`(?s)^\$?(?:env:)?([A-Za-z_]\w*)(\+?=.*)?$`)
	redirect   = regexp.MustCompile(`(?s)^[0-9]?(?:>>?|<)(.*)$`)
	// Words that run the command after them.
	wrappers = []string{"sudo", "env", "nohup", "nice", "time", "timeout", "command", "exec"}
)

// codeReader looks for code that a parameter is part of. It returns the
// parameter and the program that runs it, or two empty strings.
type codeReader struct {
	words   []word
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

// atCommand reports that words[i] is the program its command runs.
func (c *codeReader) atCommand(i int) bool {
	return i == 0 || c.words[i-1].sep != "" || slices.Contains(wrappers, programName(c.words[i-1].text))
}

// options reads an interpreter's options up to its script, as it would.
func (c *codeReader) options(i int, in interpreter) string {
	fromStdin := true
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
		if m := in.code.FindStringSubmatch(w.text); m != nil {
			p, after := c.holds(j), j+1
			if m[1] == "" {
				p, after = c.expression(j + 1)
			}
			if p != "" || !in.more {
				return p
			}
			fromStdin, j = false, after-1
			continue
		}
		switch {
		case w.text == "-":
		case slices.Contains(in.takesArg, w.text):
			j++
			continue
		case strings.HasPrefix(w.text, "-") && w.text != "--" && (in.script == nil || !in.script.MatchString(w.text)):
			continue
		default:
			fromStdin = w.text == "--" && j+1 >= len(c.words)
		}
		break
	}
	if fromStdin && c.atCommand(i) {
		return c.upstream(i)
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
	c := &codeReader{words: words, tainted: map[string]string{}}
	c.assignments()
	for i, w := range c.words {
		name := programName(w.text)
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
