package server

// Location rules for command line passwords, YAML name/value pairs and cookie
// values. See finding_export_redact.go for the redactor itself.

import (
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
	portMappingRE  = regexp.MustCompile(`^\d+:\d+(?:/(?:tcp|udp))?$`)
	yamlNameRE     = regexp.MustCompile("(?m)^[ \t]*(?:-[ \t]+)?name:[ \t]*[\"']?([A-Za-z0-9_.-]+)[\"']?[ \t]*(?:#[^\n]*)?\r?\n([ \t]*)value:[ \t]+")
)

// proseWords follow a password flag or variable name in a sentence about it.
var proseWords = map[string]bool{"a": true, "an": true, "and": true, "argument": true, "are": true, "as": true, "at": true,
	"be": true, "by": true, "can": true, "env": true, "environment": true, "field": true, "flag": true, "for": true,
	"from": true, "has": true, "have": true, "if": true, "in": true, "is": true, "must": true, "not": true, "of": true,
	"on": true, "option": true, "or": true, "parameter": true, "setting": true, "should": true, "that": true, "the": true,
	"this": true, "to": true, "value": true, "var": true, "variable": true, "was": true, "were": true, "when": true,
	"which": true, "will": true, "with": true}

// maxCommandPieces bounds how far after a program name its -p is looked for.
const maxCommandPieces = 64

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
	for _, loc := range passwordToolRE.FindAllStringSubmatchIndex(s, -1) {
		tool := s[loc[2]:loc[3]]
		// mysql takes the password attached: in "-p name" the name is a database.
		attached := strings.HasPrefix(tool, "my") || strings.HasPrefix(tool, "maria")
		at := loc[1]
		for range maxCommandPieces {
			rest := s[at:]
			if strings.HasPrefix(rest, "-p") && strings.ContainsAny(s[at-1:at], " \t\n") {
				value := rest[2:]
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
				if end, repl := r.hideArgument(value); end > 0 {
					out.WriteString(s[last:start])
					out.WriteString(repl)
					last = start + end
				}
				break
			}
			piece := commandPieceRE.FindString(rest)
			switch piece[strings.LastIndexByte(piece, '/')+1:] {
			case "ssh", "scp", "nmap", "masscan", "docker", "podman":
				// Another program's options follow its name.
				piece = ""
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

// yamlValue handles a "name:" line naming a credential, followed by "value:".
func (r *exportRedactor) yamlValue(m []string, rest string) (int, string) {
	if !sensitiveName(m[1]) {
		return 0, ""
	}
	line, _, _ := strings.Cut(rest, "\n")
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
	if line[0] == '|' || line[0] == '>' {
		return r.yamlBlock(rest, m[2])
	}
	return len(line), r.hideWord(line)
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

// ordinaryWords reports whether v reads as text, such as a word, a phrase or a
// host name, rather than as a generated token.
func ordinaryWords(v string) bool {
	if len(v) < 8 {
		return true
	}
	notWordRune := func(c rune) bool { return !unicode.IsLetter(c) && !unicode.IsDigit(c) }
	if strings.IndexFunc(v, func(c rune) bool { return notWordRune(c) && !strings.ContainsRune(" -_./:,'", c) }) >= 0 {
		return false
	}
	for _, word := range strings.FieldsFunc(v, notWordRune) {
		letters, digits, changes, previous := 0, 0, 0, rune(0)
		for _, c := range word {
			if unicode.IsDigit(c) {
				digits++
				continue
			}
			letters++
			if previous != 0 && unicode.IsUpper(c) != unicode.IsUpper(previous) {
				changes++
			}
			previous = c
		}
		// JavaScript changes case three times; a random token changes it more.
		if (letters > 0 && digits > 0) || digits >= 10 || letters > 20 || changes >= 4 {
			return false
		}
	}
	return true
}

// hideCookie hides a cookie value. The target chooses these, and the client sends
// them back, so one that reads as ordinary words is removed only where it is:
// replacing it everywhere would let the target blank words of a report.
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
	for _, form := range forms {
		if ordinaryWords(strings.TrimSpace(form)) {
			return redactedMark
		}
	}
	return r.hide(value)
}

// cookieAttribute reports whether a part after the first of Set-Cookie would be
// read as a credential, so that it is handled as the cookie it came with.
func cookieAttribute(part string) bool {
	name, _, _ := strings.Cut(part, "=")
	name = strings.TrimSpace(name)
	return sensitiveName(name) || strings.EqualFold(name, "key")
}
