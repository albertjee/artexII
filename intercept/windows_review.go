package intercept

import (
	"path/filepath"
	"strings"
	"unicode"

	"mvdan.cc/sh/v3/syntax"
)

// The common parser is used only for the command structure. PowerShell words
// used for evidence must also match their original source text. Unsupported
// structure cannot supply a working directory or a file snapshot.
type windowsReviewWords struct {
	command    string
	powershell bool
}

func (w windowsReviewWords) word(word *syntax.Word) (string, bool) {
	if !w.powershell {
		return staticWord(word)
	}
	if word == nil || len(word.Parts) != 1 {
		return "", false
	}
	start, end := int(word.Pos().Offset()), int(word.End().Offset())
	if start < 0 || end <= start || end > len(w.command) {
		return "", false
	}
	raw := w.command[start:end]
	switch part := word.Parts[0].(type) {
	case *syntax.Lit:
		return raw, raw == part.Value &&
			!strings.HasPrefix(raw, "~") && // the home directory; elsewhere in a name ~ is literal
			!strings.ContainsAny(raw, "\"'‘’“”$(){}<>|;,&@*?[]") &&
			strings.IndexByte(raw, 0x60) < 0 &&
			strings.IndexFunc(raw, unicode.IsSpace) < 0
	case *syntax.SglQuoted:
		return part.Value, !part.Dollar && raw == "'"+part.Value+"'" && !strings.ContainsAny(part.Value, "'‘’")
	case *syntax.DblQuoted:
		if raw == "\"\"" && !part.Dollar {
			return "", true
		}
		if part.Dollar || len(part.Parts) != 1 {
			return "", false
		}
		literal, ok := part.Parts[0].(*syntax.Lit)
		if !ok {
			return "", false
		}
		value := literal.Value
		return value, raw == "\""+value+"\"" && !strings.HasSuffix(value, "\\") &&
			!strings.ContainsAny(value, "\"$“”") && strings.IndexByte(value, 0x60) < 0
	default:
		return "", false
	}
}

// Arguments that neither select a file nor change the working directory can
// contain ordinary data syntax. Executable expansions are still uncertain.
func (w windowsReviewWords) argumentMayRunCode(word *syntax.Word) bool {
	if w.powershell {
		for _, part := range word.Parts {
			if literal, ok := part.(*syntax.Lit); ok && (literal.Value == "--%" || strings.ContainsAny(literal.Value, "{}()")) {
				return true
			}
		}
	}
	if _, known := w.word(word); known {
		return false
	}
	unsafe := false
	syntax.Walk(word, func(node syntax.Node) bool {
		switch part := node.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ArithmExp:
			unsafe = true
		case *syntax.Lit:
			if w.powershell && (strings.IndexByte(part.Value, 0x60) >= 0 || strings.ContainsAny(part.Value, "‘’“”")) {
				unsafe = true
			}
		}
		return !unsafe
	})
	return unsafe
}

func (w windowsReviewWords) literalArguments(args []*syntax.Word) ([]string, bool) {
	values := make([]string, len(args))
	for i, arg := range args {
		value, known := w.word(arg)
		if !known {
			return nil, false
		}
		values[i] = value
	}
	return values, true
}

func (w windowsReviewWords) resolve(dir, path string) (string, string) {
	if w.powershell {
		return resolveWindowsReviewPath(dir, path)
	}
	return resolveNestedWindowsReviewPath(dir, path)
}

type windowsScriptReview struct {
	dir         string
	refs        []scriptReference
	writes      map[string]bool
	opaqueWrite bool
	remaining   int
}

func windowsScriptReferences(command, dir string) []scriptReference {
	review := windowsScriptReview{dir: dir, writes: make(map[string]bool), remaining: maxInlineParses}
	review.scan(windowsReviewWords{command: command, powershell: true}, 0)
	return review.refs
}

func (r *windowsScriptReview) problem(message string) {
	r.refs = append(r.refs, scriptReference{problem: message})
}

func (r *windowsScriptReview) uncertainDirectory(message string) {
	r.dir = ""
	r.problem(message)
}

func (r *windowsScriptReview) uncertainStatement() {
	r.opaqueWrite = true
	r.uncertainDirectory("cannot establish the script files or working directory of an unsupported Shell statement")
}

func (r *windowsScriptReview) scan(words windowsReviewWords, depth int) {
	tree, problem := parseReviewShell(words.command, depth, &r.remaining)
	if problem != "" {
		r.problem(problem)
		r.opaqueWrite = true
		return
	}
	for _, stmt := range tree.Stmts {
		r.statement(words, stmt, depth, false, len(tree.Stmts) > 1)
	}
}

func (r *windowsScriptReview) statement(words windowsReviewWords, stmt *syntax.Stmt, depth int, pipeline, sequence bool) {
	if stmt.Background || stmt.Negated || stmt.Coprocess {
		r.uncertainStatement()
		return
	}
	switch cmd := stmt.Cmd.(type) {
	case *syntax.BinaryCmd:
		if cmd.Op != syntax.Pipe || len(stmt.Redirs) != 0 {
			r.uncertainStatement()
			return
		}
		first := len(r.refs)
		r.statement(words, cmd.X, depth, true, sequence)
		r.statement(words, cmd.Y, depth, true, sequence)
		if !pipeline {
			for i := first; i < len(r.refs); i++ {
				r.markWritten(&r.refs[i])
			}
		}
	case *syntax.CallExpr:
		r.call(words, stmt, cmd, depth, pipeline, sequence)
	default:
		r.uncertainStatement()
	}
}

func (r *windowsScriptReview) call(words windowsReviewWords, stmt *syntax.Stmt, cmd *syntax.CallExpr, depth int, pipeline, sequence bool) {
	if len(cmd.Args) == 0 || len(cmd.Assigns) != 0 {
		r.uncertainStatement()
		return
	}
	name, known := words.word(cmd.Args[0])
	if !known || name == "" {
		r.uncertainStatement()
		return
	}
	if words.powershell {
		if _, bareName := cmd.Args[0].Parts[0].(*syntax.Lit); !bareName {
			r.uncertainStatement()
			return
		}
	}
	args := cmd.Args[1:]
	for _, word := range args {
		if words.argumentMayRunCode(word) {
			r.uncertainStatement()
			return
		}
	}
	if !r.redirects(words, stmt.Redirs) {
		r.uncertainStatement()
		return
	}
	if location := windowsLocationCommand(name); words.powershell && location != "" {
		values, known := words.literalArguments(args)
		if !known {
			r.uncertainDirectory("cannot resolve the working directory of a dynamic location change")
			return
		}
		r.changeDirectory(location, values, pipeline || len(stmt.Redirs) != 0)
		return
	}
	if !words.powershell && (name == "cd" || name == "pushd" || name == "popd") {
		r.uncertainDirectory("cannot establish the Windows working directory after a nested Shell location change")
		return
	}
	builtin := strings.ToLower(name)
	if words.powershell {
		builtin = powershellBuiltinName(builtin)
	}
	if r.fileCommand(words, builtin, args) {
		return
	}
	if words.powershell && strings.ContainsAny(name, "/\\") {
		if builtin != strings.ToLower(name) {
			// A module-qualified cmdlet is never a filesystem command.
			switch builtin {
			case "get-content", "get-item", "get-childitem", "write-output", "write-host":
			default:
				r.uncertainStatement()
			}
			return
		}
		if !explicitWindowsCommandPath(name) {
			r.uncertainStatement()
			return
		}
		if _, problem := resolveWindowsReviewPath(r.dir, name); problem != "" {
			r.problem(problem)
			return
		}
	}
	base := strings.ToLower(filepath.Base(name))
	switch base {
	case ".", "source", "powershell", "powershell.exe", "pwsh", "pwsh.exe", "cmd", "cmd.exe",
		"invoke-command", "invoke-expression", "iex", "start-process", "saps",
		"set-alias", "new-alias", "import-alias", "sal", "nal", "ipal", "import-module", "ipmo",
		"exec", "command", "builtin", "env", "timeout", "sudo", "xargs":
		r.uncertainStatement()
		return
	}
	if scriptInterpreter.MatchString(strings.TrimSuffix(base, ".exe")) || base == "py" || base == "py.exe" {
		r.interpreter(words, strings.TrimSuffix(base, ".exe"), args, depth, pipeline || sequence)
		return
	}
	if knownScriptExtension(name) || strings.ContainsAny(name, "/\\") {
		r.addFile(words, name, true)
	}
}

func powershellBuiltinName(name string) string {
	for _, module := range []string{"microsoft.powershell.management\\", "microsoft.powershell.utility\\", "microsoft.powershell.core\\"} {
		if base, ok := strings.CutPrefix(name, module); ok {
			return base
		}
	}
	return name
}

func explicitWindowsCommandPath(name string) bool {
	return windowsReviewDrive(name) || windowsReviewSeparator(name[0]) ||
		strings.HasPrefix(name, ".\\") || strings.HasPrefix(name, "..\\") ||
		strings.HasPrefix(name, "./") || strings.HasPrefix(name, "../")
}

func windowsLocationCommand(name string) string {
	name = strings.TrimPrefix(strings.ToLower(name), "microsoft.powershell.management\\")
	switch name {
	case "cd", "chdir", "sl", "set-location":
		return "set"
	case "pushd", "push-location", "popd", "pop-location":
		return "stack"
	}
	if len(name) == 2 && windowsReviewDrive(name) {
		return "drive"
	}
	return ""
}

func (r *windowsScriptReview) changeDirectory(location string, args []string, compound bool) {
	var path string
	literal := false
	if location == "set" && !compound {
		switch {
		case len(args) == 1 && !strings.HasPrefix(args[0], "-"):
			path = args[0]
		case len(args) == 2 && (strings.EqualFold(args[0], "-Path") || strings.EqualFold(args[0], "-LiteralPath")):
			path, literal = args[1], strings.EqualFold(args[0], "-LiteralPath")
		}
	}
	if path == "" || strings.HasPrefix(path, "~") {
		r.uncertainDirectory("cannot resolve the working directory of an unsupported PowerShell location change")
		return
	}
	if !literal && strings.ContainsAny(path, "*?[]") {
		r.uncertainDirectory("cannot resolve a PowerShell provider wildcard to a working directory")
		return
	}
	dir, problem := resolveWindowsReviewPath(r.dir, path)
	if problem != "" {
		r.uncertainDirectory(problem)
		return
	}
	r.dir = dir
}

func (r *windowsScriptReview) redirects(words windowsReviewWords, redirects []*syntax.Redirect) bool {
	for _, redir := range redirects {
		value, ok := words.word(redir.Word)
		if !ok {
			return false
		}
		switch redir.Op {
		case syntax.DplOut:
			if redir.N == nil || redir.N.Value != "2" || value != "1" {
				return false
			}
		case syntax.RdrOut, syntax.AppOut, syntax.RdrAll:
			if !r.recordWrite(words, value) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (r *windowsScriptReview) fileCommand(words windowsReviewWords, name string, args []*syntax.Word) bool {
	if !words.powershell {
		switch name {
		case "cp", "mv", "rm", "touch", "mkdir", "rmdir", "dd", "tee", "sed":
			r.opaqueWrite = true
			return true
		default:
			return false
		}
	}
	switch name {
	case "out-file", "set-content", "add-content", "clear-content", "tee-object", "sc", "ac", "clc", "tee":
	case "copy-item", "move-item", "new-item", "remove-item", "rename-item", "set-item", "clear-item",
		"copy", "cp", "cpi", "move", "mv", "mi", "new-itemproperty", "ni", "mkdir", "md",
		"del", "erase", "rd", "ri", "rm", "rmdir", "ren", "rni", "si", "cli":
		r.opaqueWrite = true
		return true
	default:
		return false
	}
	values, known := words.literalArguments(args)
	if !known {
		r.opaqueWrite = true
		r.problem("cannot resolve a PowerShell output file path")
		return true
	}
	path, literal := windowsOutputOperand(values)
	if path == "" || (!literal && strings.ContainsAny(path, "*?[]")) || !r.recordWrite(words, path) {
		r.opaqueWrite = true
		r.problem("cannot resolve a PowerShell output file path")
	}
	return true
}

// Track a single output path from known literal argument forms. Unmodeled or
// abbreviated parameters may affect PowerShell binding.
func windowsOutputOperand(args []string) (path string, literal bool) {
	for i := 0; i < len(args); i++ {
		arg := strings.ToLower(args[i])
		switch arg {
		case "-filepath", "-path", "-literalpath":
			if path != "" || i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return "", false
			}
			i++
			path, literal = args[i], arg == "-literalpath"
		case "-encoding", "-width", "-value", "-inputobject":
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return "", false
			}
			i++
		case "-append", "-force", "-nonewline", "-noclobber":
			continue
		default:
			if path != "" || strings.HasPrefix(arg, "-") {
				return "", false
			}
			path = args[i]
		}
	}
	return path, literal
}

func (r *windowsScriptReview) recordWrite(words windowsReviewWords, path string) bool {
	resolved, problem := words.resolve(r.dir, path)
	if problem != "" {
		return false
	}
	r.writes[strings.ToLower(resolved)] = true
	return true
}

func (r *windowsScriptReview) markWritten(ref *scriptReference) {
	if ref.path != "" && ref.problem == "" && (r.opaqueWrite || r.writes[strings.ToLower(ref.path)]) {
		ref.problem = "the script may be written inside the command; the current file cannot be confirmed"
	}
}

func (r *windowsScriptReview) addFile(words windowsReviewWords, name string, direct bool) {
	path, problem := words.resolve(r.dir, name)
	ref := scriptReference{path: path, direct: direct, problem: problem}
	r.markWritten(&ref)
	r.refs = append(r.refs, ref)
}

func (r *windowsScriptReview) interpreter(words windowsReviewWords, name string, args []*syntax.Word, depth int, externalInput bool) {
	shell := name == "bash" || name == "sh" || name == "zsh" || name == "fish"
	python := strings.HasPrefix(name, "python") || name == "py"
	for i := 0; i < len(args); i++ {
		value, known := words.word(args[i])
		if !known {
			r.problem("cannot establish the script selected by the interpreter argument")
			return
		}
		switch {
		case interpreterInfoOnly(name, value):
			return
		case shell && (value == "-c" || value == "--command"):
			if i+1 >= len(args) {
				r.problem("Shell inline execution is missing the command content")
				return
			}
			inline, known := words.word(args[i+1])
			if !known {
				r.uncertainStatement()
				return
			}
			dir := r.dir
			r.scan(windowsReviewWords{command: inline}, depth+1)
			r.dir = dir
			return
		case !shell && (value == "-c" || value == "-e" || value == "--eval" || value == "--print"):
			return
		case python && value == "-m":
			r.problem("cannot confirm Python module source and environment in the Windows Shell command")
			return
		case value == "-":
			r.problem("the interpreter executes code from external standard input; no file snapshot can be taken")
			return
		case value == "--":
			if i+1 < len(args) {
				file, known := words.word(args[i+1])
				if !known {
					r.problem("cannot establish the script selected by the interpreter argument")
					return
				}
				r.addInterpreterFile(words, file, shell)
				return
			}
		case python && (value == "-W" || value == "-X"):
			if i+1 >= len(args) {
				r.problem("cannot establish the script selected by the interpreter option")
				return
			}
			if _, known := words.word(args[i+1]); !known {
				r.problem("cannot establish the script selected by the interpreter option")
				return
			}
			i++
		case python && pythonReviewFlag(value):
			continue
		case strings.HasPrefix(value, "-"):
			r.problem("cannot establish the script selected by the interpreter option")
			return
		default:
			r.addInterpreterFile(words, value, shell)
			return
		}
	}
	if len(args) != 0 || externalInput {
		r.problem("the interpreter executes code from external standard input; no file snapshot can be taken")
	}
}

func pythonReviewFlag(value string) bool {
	switch value {
	case "-B", "-E", "-I", "-O", "-OO", "-P", "-q", "-s", "-S", "-u", "-v", "-i":
		return true
	}
	return false
}

func (r *windowsScriptReview) addInterpreterFile(words windowsReviewWords, path string, shell bool) {
	if shell {
		words.powershell = false
	}
	r.addFile(words, path, false)
}
