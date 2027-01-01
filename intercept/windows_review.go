package intercept

import (
	"path/filepath"
	"regexp"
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
			!strings.ContainsAny(raw, "\"'‘’‚‛“”„$(){}<>|;,&@*?[]") &&
			strings.IndexByte(raw, 0x60) < 0 &&
			strings.IndexFunc(raw, unicode.IsSpace) < 0
	case *syntax.SglQuoted:
		return part.Value, !part.Dollar && raw == "'"+part.Value+"'" && !strings.ContainsAny(part.Value, "'‘’‚‛")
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
			!strings.ContainsAny(value, "\"$“”„") && strings.IndexByte(value, 0x60) < 0
	default:
		return "", false
	}
}

var powershellVariable = regexp.MustCompile(`^\$[A-Za-z_][A-Za-z0-9_]*$`)

// A quote inside a bare word can mean different things to the two parsers. This
// form, as in --name="a b", does not.
var quotedOptionValue = regexp.MustCompile(`^--?[A-Za-z][A-Za-z0-9_-]*=('[^'\r\n]*'|"[^"\r\n]*")$`)

// Arguments that neither select a file nor change the working directory can
// contain ordinary data. In PowerShell only forms that both shells read as one
// argument are data. Anything else may hide a statement from the shared parser.
func (w windowsReviewWords) argumentMayRunCode(word *syntax.Word) bool {
	if !w.powershell {
		if _, known := w.word(word); known {
			return false
		}
		unsafe := false
		syntax.Walk(word, func(node syntax.Node) bool {
			switch node.(type) {
			case *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ArithmExp:
				unsafe = true
			}
			return !unsafe
		})
		return unsafe
	}
	source := w.source(word)
	if source == "" || strings.HasPrefix(source, "--%") || strings.HasPrefix(source, "@") {
		return true
	}
	if len(word.Parts) > 1 && strings.ContainsAny(source, "'\"") && !quotedOptionValue.MatchString(source) {
		return true
	}
	for _, part := range word.Parts {
		raw := w.source(part)
		switch part := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(raw, "\"'‘’‚‛“”„(){}<>|;&") || strings.IndexByte(raw, 0x60) >= 0 ||
				strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
				return true
			}
		case *syntax.SglQuoted:
			if part.Dollar || strings.ContainsAny(part.Value, "‘’‚‛") {
				return true
			}
		case *syntax.DblQuoted:
			if part.Dollar || strings.ContainsAny(raw, "“”„") || strings.IndexByte(raw, 0x60) >= 0 ||
				strings.Contains(raw, "$(") || strings.Contains(raw, "\\\"") {
				return true
			}
		case *syntax.ParamExp:
			if !powershellVariable.MatchString(raw) {
				return true
			}
		default:
			return true
		}
	}
	return false
}

func (w windowsReviewWords) source(node syntax.Node) string {
	start, end := int(node.Pos().Offset()), int(node.End().Offset())
	if start < 0 || end <= start || end > len(w.command) {
		return ""
	}
	return w.command[start:end]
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
	runs        int // programs that could have changed any file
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
	if words.powershell {
		// PowerShell ends a statement at a bare CR, and a backslash does not
		// continue a line.
		words.command = strings.ReplaceAll(words.command, "\r\n", "\n")
		if strings.ContainsRune(words.command, '\r') || strings.Contains(words.command, "\\\n") {
			r.uncertainStatement()
			return
		}
	} else if strings.ContainsRune(words.command, '"') {
		// Windows PowerShell removes inner double quotes from native arguments.
		r.uncertainStatement()
		return
	}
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
		second, runs := len(r.refs), r.runs
		r.statement(words, cmd.Y, depth, true, sequence)
		if r.runs > runs {
			for i := first; i < second; i++ {
				r.refs[i].caution = earlierProgramCaution
			}
		}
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
	if words.powershell && powershellKeyword(name) {
		if values, literal := words.literalArguments(args); !literal || len(values) > 1 || (len(values) == 1 && strings.Trim(values[0], "0123456789") != "") {
			r.uncertainStatement()
		}
		return
	}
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
			r.runs++
			return
		}
		if filepath.Ext(name) == "" {
			r.problem("the command path has no extension; PowerShell may select a different file")
			r.runs++
			return
		}
	}
	base := strings.ToLower(filepath.Base(name))
	program := strings.TrimSuffix(base, ".exe")
	if windowsReviewLaunchers[program] {
		r.uncertainStatement()
		return
	}
	if scriptInterpreter.MatchString(program) || program == "py" {
		if len(args) == 1 {
			if value, known := words.word(args[0]); known && interpreterInfoOnly(program, value) {
				return
			}
		}
		r.interpreter(words, program, args, depth, pipeline || sequence)
		r.runs++
		return
	}
	if windowsReviewReadOnly[builtin] {
		return
	}
	defer func() { r.runs++ }()
	switch {
	case strings.ContainsAny(name, "/\\"):
		if extension := filepath.Ext(base); !words.powershell || (extension != ".exe" && extension != ".com") {
			r.addFile(words, name)
		}
		return
	case windowsReviewScriptName(name):
		r.problem("PowerShell selects a command without a path from PATH; the script cannot be confirmed")
		return
	}
	if words.runsHelper(program, args) {
		r.uncertainStatement()
		return
	}
	if downloader, writes := words.writesFiles(program, args); downloader {
		r.opaqueWrite = r.opaqueWrite || writes
		return
	}
	for _, arg := range args {
		if windowsReviewScriptName(strings.Trim(words.source(arg), "\"'")) {
			r.problem("another program may run the script named in its arguments; the script cannot be confirmed")
			return
		}
	}
}

const earlierProgramCaution = "another program in this command may change the script before it runs; the content shown is the current file"

// These start other commands or scripts in ways that are not analyzed.
var windowsReviewLaunchers = reviewNames(`. source powershell pwsh cmd invoke-command icm invoke-expression iex
	start-process saps start start-job sajb start-threadjob invoke-item ii invoke-cimmethod invoke-wmimethod
	register-scheduledtask register-scheduledjob schtasks set-alias new-alias import-alias sal nal ipal import-module ipmo
	cscript wscript mshta rundll32 regsvr32 msbuild pythonw pyw uv uvx pipx npx bunx wsl conhost forfiles
	foreach-object %
	exec command builtin env timeout sudo xargs nohup eval nice setsid time trap alias`)

// These neither change files nor run programs, given arguments that are data.
var windowsReviewReadOnly = reviewNames(`get-content gc cat type get-childitem gci ls dir get-item gi get-location gl pwd
	get-command gcm get-date get-process gps ps get-service get-filehash get-member gm get-help get-variable test-path
	resolve-path join-path split-path select-string sls select-object where-object sort-object group-object measure-object
	compare-object format-table ft format-list fl format-wide out-string out-null out-host oh write-output echo write write-host
	write-error write-warning write-verbose start-sleep sleep convertto-json convertfrom-json convertto-csv convertfrom-csv
	resolve-dnsname test-connection test-netconnection cls clear-host grep head tail where.exe whoami hostname true false`)

func reviewNames(names string) map[string]bool {
	set := make(map[string]bool)
	for _, name := range strings.Fields(names) {
		set[name] = true
	}
	return set
}

func powershellKeyword(name string) bool {
	switch strings.ToLower(name) {
	case "return", "exit", "throw", "break", "continue", "trap", "try", "catch", "finally", "foreach", "switch", "do",
		"data", "param", "begin", "process", "end", "class", "enum", "using", "filter", "dynamicparam", "workflow",
		"parallel", "sequence", "inlinescript", "configuration", "elseif", "else", "if", "while", "until", "for", "function", "in":
		return true
	}
	return false
}

func windowsReviewScriptName(name string) bool {
	if strings.Contains(name, "://") {
		return false
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".bat", ".cmd", ".vbs", ".vbe", ".jse", ".wsf", ".wsh", ".hta", ".psm1", ".psd1", ".pyw", ".pyz",
		".go", ".java", ".jar", ".groovy", ".kts", ".csx", ".fsx", ".r", ".awk", ".tcl", ".nse", ".ahk":
		return true
	}
	return knownScriptExtension(name)
}

// runsHelper reports git and tar commands whose arguments may start a program.
func (w windowsReviewWords) runsHelper(program string, args []*syntax.Word) bool {
	if program != "git" && program != "tar" {
		return false
	}
	for i, arg := range args {
		value := strings.Trim(w.source(arg), "'\"")
		if strings.Contains(value, "\"") {
			return true // the program may receive several arguments
		}
		if program == "tar" {
			if strings.HasPrefix(value, "--") || ((i == 0 || strings.HasPrefix(value, "-")) && strings.ContainsAny(value, "IF")) {
				return true
			}
			continue
		}
		if i == 0 && !gitFileCommand.MatchString(value) {
			return true
		}
		if value == "-c" || strings.HasPrefix(value, "--config") || strings.Contains(value, "exec") ||
			strings.HasPrefix(value, "--upload") || strings.HasPrefix(value, "-u") || strings.Contains(value, "::") {
			return true
		}
	}
	return false
}

var gitFileCommand = regexp.MustCompile(`^(--version|status|log|diff|show|add|branch|checkout|switch|restore|reset|clone|fetch|pull|init|ls-files|rev-parse|remote|tag|stash)$`)

var outputOption = regexp.MustCompile(`(?i)^['"]?(-[a-z]*o|--output|--remote-name|-k|--config)`)

// writesFiles recognizes programs that download or unpack files. They do not
// run the files they name.
func (w windowsReviewWords) writesFiles(program string, args []*syntax.Word) (known, writes bool) {
	switch program {
	case "git", "tar", "wget", "unzip", "7z", "expand-archive", "robocopy", "xcopy", "certutil", "bitsadmin", "start-bitstransfer":
		return true, true
	case "curl", "invoke-webrequest", "iwr", "invoke-restmethod", "irm":
		for _, arg := range args {
			if outputOption.MatchString(w.source(arg)) {
				return true, true
			}
		}
		return true, false
	}
	return false, false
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
	case "pushd", "push-location", "popd", "pop-location", "cd..", "cd\\":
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
		if words.powershell && redir.Op == syntax.RdrOut && strings.EqualFold(words.source(redir.Word), "$null") {
			continue
		}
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

// Items on these drives define commands or change how commands are found.
var powershellCommandDrive = regexp.MustCompile(`(?i)(alias|function|env|variable):`)

func commandDriveArgument(words windowsReviewWords, args []*syntax.Word) bool {
	for _, arg := range args {
		if powershellCommandDrive.MatchString(words.source(arg)) {
			return true
		}
	}
	return false
}

func (r *windowsScriptReview) fileCommand(words windowsReviewWords, name string, args []*syntax.Word) bool {
	if words.powershell && commandDriveArgument(words, args) {
		switch name {
		case "mkdir", "md", "copy-item", "move-item", "new-item", "remove-item", "rename-item", "set-item", "clear-item",
			"copy", "cp", "cpi", "move", "mv", "mi", "ni", "del", "erase", "rd", "ri", "rm", "rmdir", "ren", "rni", "si", "cli":
			r.uncertainStatement()
			return true
		}
	}
	if name == "mkdir" || name == "md" {
		return true // creates directories only
	}
	if !words.powershell {
		switch name {
		case "cp", "mv", "rm", "touch", "rmdir", "dd", "tee", "sed":
			r.opaqueWrite = true
			return true
		default:
			return false
		}
	}
	switch name {
	case "out-file", "set-content", "add-content", "clear-content", "tee-object", "sc", "ac", "clc", "tee":
	case "copy-item", "move-item", "new-item", "remove-item", "rename-item", "set-item", "clear-item",
		"copy", "cp", "cpi", "move", "mv", "mi", "new-itemproperty", "ni",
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

func (r *windowsScriptReview) addFile(words windowsReviewWords, name string) {
	path, problem := words.resolve(r.dir, name)
	ref := scriptReference{path: path, problem: problem}
	if r.runs > 0 {
		ref.caution = earlierProgramCaution
	}
	r.markWritten(&ref)
	r.refs = append(r.refs, ref)
}

// nativeArgument is word for an argument that a program receives unchanged.
// Windows PowerShell drops empty arguments and does not escape double quotes or
// a backslash before the closing quote it adds. Earlier arguments cannot be
// changed by later ones.
func (w windowsReviewWords) nativeArgument(word *syntax.Word) (string, bool) {
	value, known := w.word(word)
	if w.powershell && (value == "" || strings.Contains(value, "\"") || strings.HasSuffix(value, "\\")) {
		return "", false
	}
	return value, known
}

func (r *windowsScriptReview) interpreter(words windowsReviewWords, name string, args []*syntax.Word, depth int, externalInput bool) {
	shell := name == "bash" || name == "sh" || name == "zsh" || name == "fish"
	python := strings.HasPrefix(name, "python") || name == "py"
	for i := 0; i < len(args); i++ {
		value, known := words.nativeArgument(args[i])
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
			inline, known := words.nativeArgument(args[i+1])
			if !known {
				r.uncertainStatement()
				return
			}
			dir := r.dir
			r.scan(windowsReviewWords{command: inline}, depth+1)
			r.dir = dir
			return
		case interpreterInlineCode(name, value):
			if !python {
				// Later options such as node -r can still load a file.
				for _, arg := range args[i+1:] {
					if option, known := words.nativeArgument(arg); !known || strings.HasPrefix(option, "-") {
						r.problem("cannot establish the files loaded by options after inline interpreter code")
						return
					}
				}
			}
			return
		case python && value == "-m":
			r.problem("cannot confirm Python module source and environment in the Windows Shell command")
			return
		case value == "-":
			r.problem("the interpreter executes code from external standard input; no file snapshot can be taken")
			return
		case value == "--":
			if i+1 < len(args) {
				file, known := words.nativeArgument(args[i+1])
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
			if _, known := words.nativeArgument(args[i+1]); !known {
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
	r.addFile(words, path)
}

func interpreterInlineCode(name, option string) bool {
	switch {
	case strings.HasPrefix(name, "python") || name == "py":
		return option == "-c"
	case name == "node" || name == "nodejs":
		return option == "-e" || option == "--eval" || option == "-p" || option == "--print"
	case name == "ruby" || name == "perl":
		return option == "-e"
	case name == "php":
		return option == "-r"
	}
	return false
}
