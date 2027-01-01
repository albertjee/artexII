package intercept

import (
	"regexp"
	"strings"
)

// This file masks the credentials written into a custom tool's code, URL and
// body before they are reviewed. The patterns are narrow on purpose: a judge or
// approver has to keep seeing what a call does, so only text that cannot be a
// command is hidden.

// KnownToken matches the token formats that are recognisable on their own.
var KnownToken = regexp.MustCompile(`(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|\bsk-[A-Za-z0-9_-]{16,}|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bAIza[0-9A-Za-z_-]{30,}|\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,})`)

const (
	secretName = `(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|secret[_-]?key|authorization|cookie|session(?:id)?)`
	// One word with no room for a command: no spaces, brackets or pipes.
	secretWord = `[A-Za-z0-9._~+/=@!%^*?,:$&-]{3,}`
)

var (
	privateKeyBlock = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[A-Za-z0-9+/=]|\\[rn]|\r?\n[ \t]*)+-----END [A-Z ]*PRIVATE KEY-----`)
	authToken       = regexp.MustCompile(`(?i)\b(?:bearer|basic)[ \t]+([A-Za-z0-9_+=-][A-Za-z0-9._~+/=-]{7,})`)
	urlUserinfo     = regexp.MustCompile("://([^/\\s\"'`<>()?#|;\\\\]+)@")
	curlPassword    = regexp.MustCompile("(?:^|\\s)(?:-u|--user)(?:=|[ \t]+)[\"']?[^\\s\"':{}]+:([^\\s\"'{}()<>|;&`]+)")
	// Text between the placeholders of a user name and password.
	userinfoText = regexp.MustCompile(`\{\w+\}|[^{}:]+`)
	longHex      = regexp.MustCompile(`^[0-9a-fA-F]{32,}$`)

	// A value given to a name that says it is secret: after a flag, quoted,
	// joined with "=" as in a query or form, or in a header.
	namedSecrets = []*regexp.Regexp{
		regexp.MustCompile(`(?i)--[\w-]*` + secretName + `(?:=|[ \t]+)([A-Za-z0-9_+=@!%^*][A-Za-z0-9._~+/=@!%^*:,-]{2,})`),
		regexp.MustCompile(`(?i)` + secretName + `(?:\\*["'])?[ \t]*(?::=|=>|[:=])[ \t]*\\*["'](` + secretWord + `)\\*["']`),
		regexp.MustCompile("(?i)" + secretName + `=([A-Za-z0-9._~+/=@!%^*$:,-]{3,})(?:$|[\s&#;"'{])`),
		regexp.MustCompile(`(?i)` + secretName + `:[ \t]*(` + secretWord + `)["']`),
	}
)

// maskGroup replaces the first group of every match with what hide returns.
func maskGroup(s string, re *regexp.Regexp, hide func(string) string) string {
	var out strings.Builder
	last := 0
	for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
		out.WriteString(s[last:m[2]])
		out.WriteString(hide(s[m[2]:m[3]]))
		last = m[3]
	}
	out.WriteString(s[last:])
	return out.String()
}

// hideValue masks a value unless it may be what the call acts on: a path, an
// address, a variable or a shell trick.
func hideValue(v string) string {
	for _, prefix := range []string{"/", "./", "../", "~", "$"} {
		if strings.HasPrefix(v, prefix) {
			return v
		}
	}
	if strings.Contains(v, "://") || strings.Contains(v, "$IFS") || strings.Trim(v, "*") == "" {
		return v
	}
	return "***"
}

// looksRandom reports that a value can hardly be a name or a command: long
// hexadecimal, or a long mix of lower case, upper case and digits that keeps
// changing between them.
func looksRandom(v string) bool {
	if longHex.MatchString(v) {
		return true
	}
	if len(v) < 16 || strings.ContainsAny(v, `./\,:&$*?%`) {
		return false
	}
	runs, kinds, last := 0, 0, 0
	for _, r := range v {
		kind := 8
		switch {
		case r >= 'a' && r <= 'z':
			kind = 1
		case r >= 'A' && r <= 'Z':
			kind = 2
		case r >= '0' && r <= '9':
			kind = 4
		}
		if kind != last {
			runs++
		}
		kinds, last = kinds|kind, kind
	}
	return kinds&7 == 7 && 2*runs >= len(v)
}

// hideCodeValue is for code, where a value may also be what the call runs or
// removes: when in doubt it is shown.
func hideCodeValue(v string) string {
	if looksRandom(v) {
		return "***"
	}
	return v
}

func hideUserinfo(userinfo string) string {
	if !strings.Contains(userinfo, "{") {
		return "***"
	}
	return userinfoText.ReplaceAllStringFunc(userinfo, func(part string) string {
		if strings.HasPrefix(part, "{") {
			return part
		}
		return "***"
	})
}

func hideAll(string) string { return "***" }

// maskCredentials masks the credentials recognised in a URL or body, which are
// only sent. Placeholders stay.
func maskCredentials(s string) string { return maskWith(s, hideValue) }

// maskCode does the same for a script.
func maskCode(s string) string { return maskWith(s, hideCodeValue) }

// maskWith masks the recognised credentials, asking hide about a value that is
// only known by the name it is given to.
func maskWith(s string, hide func(string) string) string {
	s = privateKeyBlock.ReplaceAllString(s, "***")
	s = KnownToken.ReplaceAllString(s, "***")
	s = maskGroup(s, authToken, hide)
	s = maskGroup(s, urlUserinfo, hideUserinfo)
	s = maskGroup(s, curlPassword, hide)
	for _, re := range namedSecrets {
		s = maskGroup(s, re, hide)
	}
	return s
}
