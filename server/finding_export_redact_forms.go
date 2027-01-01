package server

// Location rules for command line passwords, YAML name/value pairs and cookie
// values. See finding_export_redact.go for the redactor itself.

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

var (
	// --password X and --db-passwd X. The --name=value form is a pair already.
	flagPasswordRE = regexp.MustCompile("(?i)(?:^|[\\s\"'`])--(?:[a-z0-9]+[-_])*(?:[a-z0-9]*(?:password|passwd|passphrase)|pass|pwd)[ \t]+")
	// DB_PASSWORD X, as in a Dockerfile ENV line.
	envPasswordRE = regexp.MustCompile(`\b[A-Z][A-Z0-9_]*_(?:PASSWORD|PASSWD|PASS|PWD)[ \t]+`)
	// The programs whose -p is a password. For others it is mostly a port.
	passwordToolRE = regexp.MustCompile("(?:^|[\\s\"'`/\\\\;|&(])(mysql|mysqldump|mysqladmin|mariadb|mariadb-dump|sshpass|hydra|medusa|nxc|netexec|crackmapexec|cme|evil-winrm|smbmap|certipy|certipy-ad|bloodhound-python)(?:\\.exe)?[ \t]")
	// One piece of a command line: blank space, a quoted part or a bare word.
	commandPieceRE = regexp.MustCompile("^(?:(?:[ \t]|\\\\\r?\n)+|\"[^\"\n]*\"|'[^'\n]*'|[^\\s\"';|&`]+)")
	shellVarRE     = regexp.MustCompile(`^\$(?:\{\w+\}|\w+)$`)
	targetRE       = regexp.MustCompile(`://|^\d{1,3}(?:\.\d{1,3}){3}(?:[/-]\d+)?[.,:)]?$`) // address or URL
	hostNameRE     = regexp.MustCompile(`^(?:[A-Za-z0-9-]+\.)+[A-Za-z]+[.,:)]?$`)
	portMappingRE  = regexp.MustCompile(`^\d+:\d+(?:/(?:tcp|udp))?$`)
	// Another program, whose options follow its name. nxc, hydra and medusa take
	// "ssh" as a module, so there it counts only with a port and a host after it.
	otherCommandRE = regexp.MustCompile(`^(?:(?:nmap|masscan)[ \t]|(?:docker|podman)[ \t]+(?:run|exec)[ \t]|(?:ssh|scp)[ \t]+-[pP][ \t]*\d{1,5}[ \t]+[^\s-])`)

	// "name:" and "value:" lines, in either order, and the same keys in {...}.
	// Blank lines and comments may come between them.
	yamlNameRE       = regexp.MustCompile("(?m)^[ \t]*(?:-[ \t]+)?name:[ \t]*[\"']?([A-Za-z0-9_.-]+)[\"']?[ \t]*(?:#[^\n]*)?\r?\n" + yamlGap + "([ \t]*)value:[ \t]+")
	yamlValueFirstRE = regexp.MustCompile("(?m)^([ \t]*(?:-[ \t]+)?)value:[ \t]+([^\r\n]+)\r?\n" + yamlGap + "([ \t]*)name:[ \t]*[\"']?([A-Za-z0-9_.-]+)")
	flowNameRE       = regexp.MustCompile("[{,]\\s*name:\\s*[\"']?([A-Za-z0-9_.-]+)[\"']?\\s*[,}]")
	flowValueRE      = regexp.MustCompile(`[{,]\s*value:[ \t]*`)
)

const yamlGap = `(?:[ \t]*(?:#[^\n]*)?\r?\n)*`

// proseWords follow a password flag or variable name in a sentence about it.
var proseWords = map[string]bool{"a": true, "an": true, "and": true, "argument": true, "are": true, "as": true, "at": true,
	"be": true, "by": true, "can": true, "env": true, "environment": true, "field": true, "flag": true, "for": true,
	"from": true, "has": true, "have": true, "if": true, "in": true, "is": true, "must": true, "not": true, "of": true,
	"on": true, "option": true, "or": true, "parameter": true, "setting": true, "should": true, "that": true, "the": true,
	"this": true, "against": true, "to": true, "value": true, "var": true, "variable": true, "was": true, "were": true, "when": true,
	"which": true, "will": true, "with": true}

// maxCommandPieces bounds how far after a program name its -p is looked for.
const maxCommandPieces = 64

// What makes a cookie value look like a token.
const (
	minTokenLen  = 10
	tokenRunLen  = 24
	tokenChanges = 4
)

// hideWord hides a value that may just as well be prose: a short plain word is
// removed where it is only, so that it does not blank the same word elsewhere.
func (r *exportRedactor) hideWord(word string) string {
	if len(word) < 12 && strings.Trim(word, "abcdefghijklmnopqrstuvwxyz") == "" {
		return redactedMark
	}
	return r.hide(word)
}

// argument reads the command line argument at the start of rest and returns its
// opening quote and its value.
func argument(rest string) (open, value string) {
	slashes := len(rest) - len(strings.TrimLeft(rest, `\`))
	if slashes < len(rest) && strings.IndexByte("\"'`", rest[slashes]) >= 0 {
		open = rest[:slashes+1]
		return open, rest[len(open) : len(open)+quotedEnd(rest[len(open):], open)]
	}
	end := strings.IndexAny(rest, " \t\r\n\"'`<>|&;")
	if end < 0 {
		end = len(rest)
	}
	return "", strings.TrimRight(rest[:end], `\`)
}

// hideArgument hides the argument at the start of rest. Variables, placeholders
// and the next flag are not passwords.
func (r *exportRedactor) hideArgument(rest string) (int, string) {
	open, value := argument(rest)
	if value == "" || strings.HasPrefix(value, "[REDACTED") ||
		(open == "" && strings.ContainsAny(value[:1], "-$<{=:#")) ||
		(strings.HasSuffix(open, `"`) && shellVarRE.MatchString(value)) {
		return 0, ""
	}
	// Punctuation ending a sentence is not part of the value elsewhere.
	if trimmed := strings.TrimRight(value, ".,:)"); open == "" && trimmed != value && trimmed != "" {
		r.hideWord(trimmed)
	}
	return len(open) + len(value), open + r.hideWord(value)
}

// namedPassword handles the value after a password flag or variable name, unless
// the words read as a sentence, as in "DB_PASSWORD is unset".
func (r *exportRedactor) namedPassword(m []string, rest string) (int, string) {
	if strings.Contains(m[0], "--no-") {
		return 0, ""
	}
	if open, value := argument(rest); open == "" && proseWords[strings.ToLower(strings.TrimRight(value, ".,:)"))] {
		return 0, ""
	}
	return r.hideArgument(rest)
}

// commandPasswords handles -p after the programs where it means a password.
func (r *exportRedactor) commandPasswords(s string) string {
	var out strings.Builder
	last := 0
	// hide redacts the argument at start and returns where it ends.
	hide := func(start int, localOnly bool) int {
		open, value := argument(s[start:])
		end, repl := r.hideArgument(s[start:])
		if localOnly && end > 0 {
			repl = open + redactedMark
		}
		if end > 0 {
			out.WriteString(s[last:start])
			out.WriteString(repl)
			last = start + end
		}
		// The closing quote, and a value that an earlier pass already removed.
		return min(len(s), start+2*len(open)+len(value))
	}
	for _, loc := range passwordToolRE.FindAllStringSubmatchIndex(s, -1) {
		tool := s[loc[2]:loc[3]]
		// mysql takes the password attached: in "-p name" the name is a database.
		attached := strings.HasPrefix(tool, "my") || strings.HasPrefix(tool, "maria")
		// sshpass runs the command that follows it, ssh included.
		wraps := tool == "sshpass"
		at := loc[1]
		for range maxCommandPieces {
			rest := s[at:]
			if n := passwordFlag(tool, rest); n > 0 && strings.ContainsAny(s[at-1:at], " \t\n") {
				value := rest[n:]
				if !attached {
					value = strings.TrimLeft(value, " \t")
				}
				start := at + len(rest) - len(value)
				// A quote before a separator closes the command, as in {"cmd":"mysql -p"}.
				closing := value == `"` || len(value) > 1 && value[0] == '"' && strings.IndexByte(" ,}]\r\n", value[1]) >= 0
				if start < last || closing || value == "" || strings.ContainsAny(value[:1], " \t\r\n") {
					break
				}
				if _, v := argument(value); attached && portMappingRE.MatchString(v) {
					break
				}
				end := hide(start, false)
				// nxc and its predecessors take a list of passwords.
				if tool == "nxc" || tool == "netexec" || tool == "crackmapexec" || tool == "cme" {
					morePasswords(s, end, hide)
				}
				break
			}
			piece := commandPieceRE.FindString(rest)
			name := piece[strings.LastIndexByte(piece, '/')+1:]
			switch name {
			case "ssh", "scp", "nmap", "masscan", "docker", "podman":
				if wraps || otherCommandRE.MatchString(rest[len(piece)-len(name):]) {
					piece = ""
				}
			}
			if piece == "" {
				break
			}
			at += len(piece)
		}
	}
	out.WriteString(s[last:])
	return out.String()
}

// passwordFlag returns the length of the password option that rest starts with.
func passwordFlag(tool, rest string) int {
	if !strings.HasPrefix(rest, "-p") {
		return 0
	}
	// certipy has -pfx and the like, and never attaches the value.
	if strings.HasPrefix(tool, "certipy") {
		for _, flag := range []string{"-p", "-password"} {
			if after, ok := strings.CutPrefix(rest, flag); ok && after != "" && (after[0] == ' ' || after[0] == '\t') {
				return len(flag)
			}
		}
		return 0
	}
	return len("-p")
}

// morePasswords hides the arguments after the first one of a password list, which
// ends at the next option, at a target, or where the line reads as a sentence or
// a redirect.
func morePasswords(s string, at int, hide func(start int, localOnly bool) int) {
	for range maxCommandPieces {
		next := strings.TrimLeft(s[at:], " \t")
		if next == "" || len(next) == len(s[at:]) || next[0] == '-' {
			return
		}
		open, value := argument(next)
		if value == "" || proseWords[strings.ToLower(strings.TrimRight(value, ".,:)"))] || targetRE.MatchString(value) {
			return
		}
		if after := next[len(open)+len(value):]; open == "" && after != "" && (after[0] == '<' || after[0] == '>') {
			return
		}
		// A word of letters may be the start of a sentence, and a name may be a
		// target: remove those here only.
		words := strings.IndexFunc(value, func(c rune) bool { return !unicode.IsLetter(c) }) < 0
		at = hide(len(s)-len(next), words || hostNameRE.MatchString(value))
	}
}

// yamlValue handles a "name:" line naming a credential, followed by "value:".
func (r *exportRedactor) yamlValue(m []string, rest string) (int, string) {
	if !sensitiveName(m[1]) {
		return 0, ""
	}
	line, _, _ := strings.Cut(rest, "\n")
	if block := strings.TrimSpace(line); block != "" && (block[0] == '|' || block[0] == '>') {
		return r.yamlBlock(rest, m[2])
	}
	return r.yamlScalar(line)
}

// yamlScalar hides the value written on one line.
func (r *exportRedactor) yamlScalar(line string) (int, string) {
	// Read a quoted value first: a "#" inside it does not start a comment.
	if line != "" && (line[0] == '"' || line[0] == '\'') {
		if end := closingQuote(line[1:], line[:1]); end > 0 {
			return end + 2, line[:1] + r.hideWord(line[1:1+end]) + line[:1]
		}
	}
	if comment := strings.Index(line, " #"); comment >= 0 {
		line = line[:comment]
	}
	line = strings.TrimRight(line, " \t\r")
	if line == "" || strings.HasPrefix(line, "[REDACTED") {
		return 0, ""
	}
	return len(line), r.hideWord(line)
}

// yamlValueFirst handles a "value:" line followed by the "name:" of the same
// item, which stands in the same column and starts no item of its own.
func (r *exportRedactor) yamlValueFirst(m []string) (string, bool) {
	if len(m[1]) != len(m[3]) || !sensitiveName(m[4]) {
		return "", false
	}
	end, repl := r.yamlScalar(m[2])
	if end <= 0 {
		return "", false
	}
	return repl + m[2][end:], true
}

// flowMapping handles {name: PASSWORD, value: x}.
func (r *exportRedactor) flowMapping(object string) string {
	if m := flowNameRE.FindStringSubmatch(object); m == nil || !sensitiveName(m[1]) {
		return object
	}
	return replaceValues(object, flowValueRE, func(_ []string, rest string) (int, string) {
		if rest != "" && (rest[0] == '"' || rest[0] == '\'') {
			return r.yamlScalar(rest)
		}
		end := strings.IndexAny(rest, ",}\r\n")
		if end < 0 {
			end = len(rest)
		}
		value := strings.TrimRight(rest[:end], " \t")
		if value == "" || strings.HasPrefix(value, "[REDACTED") {
			return 0, ""
		}
		return len(value), r.hideWord(value)
	})
}

// yamlBlock hides the indented lines of a "value: |" or "value: >" block. rest
// starts at the "|" or ">", and indent is that of the "value:" line.
func (r *exportRedactor) yamlBlock(rest, indent string) (int, string) {
	lines := strings.Split(rest, "\n")
	end, length := 0, len(lines[0])
	var content []string
	for _, line := range lines[1:] {
		length += 1 + len(line)
		if strings.TrimSpace(line) == "" {
			continue
		}
		if !strings.HasPrefix(line, indent+" ") {
			break
		}
		end = length - (len(line) - len(strings.TrimRight(line, "\r")))
		content = append(content, strings.TrimSpace(line))
	}
	if len(content) == 0 || strings.HasPrefix(content[0], "[REDACTED") {
		return 0, ""
	}
	if len(content) == 1 {
		r.add(content[0])
	}
	return end, strings.TrimRight(lines[0], "\r") + "\n" + indent + "  " + redactedMark
}

// looksSecret reports whether v reads as a generated token. The test is for what
// a token has, not for what words lack: a long run of letters and digits, many
// changes between kinds of characters in such runs, or the signs of base64.
func looksSecret(v string) bool {
	if decoded, err := url.PathUnescape(v); err == nil {
		v = decoded
	}
	v = strings.TrimSpace(v)
	if len(v) < minTokenLen || strings.IndexFunc(v, func(c rune) bool { return c <= ' ' || c > unicode.MaxASCII }) >= 0 {
		return false
	}
	all, mixed := 0, 0 // changes in every run, and in the runs holding a digit
	for _, run := range strings.FieldsFunc(v, func(c rune) bool { return !unicode.IsLetter(c) && !unicode.IsDigit(c) }) {
		changes, previous := 0, rune(0)
		for _, c := range run {
			// A capital followed by small letters is how words are written.
			if previous != 0 && (unicode.IsDigit(previous) != unicode.IsDigit(c) || unicode.IsLower(previous) && unicode.IsUpper(c)) {
				changes++
			}
			previous = c
		}
		all += changes
		// Letters alone are a word or a code identifier, however long.
		if strings.ContainsAny(run, "0123456789") {
			if len(run) >= tokenRunLen {
				return true
			}
			mixed += changes
		}
	}
	base64Signs := strings.Contains(v, "+") || strings.HasSuffix(v, "=")
	return mixed >= tokenChanges || base64Signs && all > 0
}

// hideCookie hides a cookie value. The target chooses these, and the client sends
// them back, so only what looks generated is removed everywhere: otherwise the
// target could blank words, paths or ratings of a report. Each decoded form is
// judged by itself.
func (r *exportRedactor) hideCookie(value string) string {
	if strings.TrimSpace(value) == "" {
		return value
	}
	forms := []string{value}
	if decoded, err := url.QueryUnescape(value); err == nil {
		forms = append(forms, decoded)
	}
	if decoded, err := url.PathUnescape(value); err == nil {
		forms = append(forms, decoded)
	}
	var unquoted string
	if strings.Contains(value, `\`) && json.Unmarshal([]byte(`"`+value+`"`), &unquoted) == nil {
		forms = append(forms, unquoted)
	}
	for _, form := range forms {
		if looksSecret(form) {
			r.add(form)
		}
	}
	return redactedMark
}

// cookieAttribute reports whether a part after the first of Set-Cookie would be
// read as a credential, so that it is handled as the cookie it came with.
func cookieAttribute(part string) bool {
	name, _, _ := strings.Cut(part, "=")
	name = strings.TrimSpace(name)
	return sensitiveName(name) || strings.EqualFold(name, "key")
}
