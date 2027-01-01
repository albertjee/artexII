package server

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/intercept"
	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

const (
	redactedMark       = "[REDACTED]"
	screenshotOmitted  = "[screenshot omitted from redacted export]"
	maxRedactBodyBytes = 4 << 20
	// Shorter values are removed where they are found, but not replaced
	// everywhere else: that would mangle unrelated text.
	minGlobalSecretLen = 6
)

const redactionReadme = `This is a redacted export for sharing.

- Cookie values, authorization headers, API keys, tokens and password fields are replaced with [REDACTED].
- Raw .bin bodies and screenshots are omitted: they cannot be redacted.
- Compressed bodies are shown decoded. Binary, undecodable and oversized bodies are omitted.
- Hashes and lengths in the manifests describe the original evidence, not the files in this archive.

Redaction works by recognising where secrets usually appear. Read the content before you share it.
`

// exportRedactor removes credentials from one export. Secrets are recognised by
// where they appear (scan), then every value found anywhere in the export is
// replaced everywhere in it. It only works on copies: stored evidence and
// findings are never changed.
type exportRedactor struct {
	ctx      context.Context
	store    *evidence.Store // where the bodies are read from
	secrets  map[string]bool
	replacer *strings.Replacer
	scanned  map[string]bool // bodies already scanned
	// unreadable holds the hashes of bodies whose stored copy is lost or damaged.
	unreadable map[string]bool
}

func newExportRedactor(ctx context.Context, store *evidence.Store) *exportRedactor {
	return &exportRedactor{ctx: ctx, store: store, secrets: map[string]bool{}, scanned: map[string]bool{}, unreadable: map[string]bool{}}
}

// notSecrets are words that commonly follow a sensitive name without being the
// secret itself; replacing them everywhere would damage the report.
var notSecrets = map[string]bool{
	"basic": true, "bearer": true, "digest": true, "string": true, "password": true, "undefined": true,
	"missing": true, "required": true, "optional": true, "invalid": true, "expired": true, "present": true,
	"absent": true, "enabled": true, "disabled": true, "httponly": true, "secure": true,
}

func (r *exportRedactor) add(value string) {
	value = strings.TrimSpace(value)
	if len(value) < minGlobalSecretLen || strings.Contains(value, "[REDACTED") || notSecrets[strings.ToLower(value)] || r.secrets[value] {
		return
	}
	r.secrets[value] = true
	r.replacer = nil
}

// hide records a secret and returns what to write in its place.
func (r *exportRedactor) hide(value string) string {
	if strings.TrimSpace(value) == "" {
		return value
	}
	r.add(value)
	if scheme, credential, ok := strings.Cut(value, " "); ok {
		switch strings.ToLower(scheme) {
		case "bearer", "basic", "token", "digest":
			r.add(credential)
			if decoded, isBasic := decodeBasic(credential); isBasic && strings.EqualFold(scheme, "basic") {
				r.basicCredential(decoded)
			}
		}
	}
	if decoded, err := url.QueryUnescape(value); err == nil {
		r.add(decoded)
	}
	if decoded, err := url.PathUnescape(value); err == nil {
		r.add(decoded)
	}
	var unquoted string
	if strings.Contains(value, `\`) && json.Unmarshal([]byte(`"`+value+`"`), &unquoted) == nil {
		r.add(unquoted)
	}
	return redactedMark
}

var percentEscape = regexp.MustCompile(`%[0-9A-F]{2}`)

// secretForms lists the encodings under which one value can appear.
func secretForms(v string) []string {
	query := url.QueryEscape(v)
	forms := []string{v, query, strings.ReplaceAll(query, "+", "%20"), url.PathEscape(v), html.EscapeString(v)}
	for _, f := range forms[1:4] {
		forms = append(forms, percentEscape.ReplaceAllStringFunc(f, strings.ToLower))
	}
	for _, escapeHTML := range []bool{true, false} {
		var out bytes.Buffer
		enc := json.NewEncoder(&out)
		enc.SetEscapeHTML(escapeHTML)
		if enc.Encode(v) == nil {
			quoted := strings.TrimSpace(out.String())
			inner := quoted[1 : len(quoted)-1]
			forms = append(forms, inner, strings.ReplaceAll(inner, "/", `\/`))
		}
	}
	return forms
}

func (r *exportRedactor) replaceKnown(s string) string {
	if len(r.secrets) == 0 {
		return s
	}
	if r.replacer == nil {
		seen := map[string]bool{}
		var forms []string
		for secret := range r.secrets {
			for _, form := range secretForms(secret) {
				if len(form) >= minGlobalSecretLen && !seen[form] {
					seen[form] = true
					forms = append(forms, form)
				}
			}
		}
		// Longest first, so a secret containing another is removed whole.
		slices.SortFunc(forms, func(a, b string) int {
			if len(a) != len(b) {
				return len(b) - len(a)
			}
			return strings.Compare(a, b)
		})
		pairs := make([]string, 0, 2*len(forms))
		for _, form := range forms {
			pairs = append(pairs, form, redactedMark)
		}
		r.replacer = strings.NewReplacer(pairs...)
	}
	return r.replacer.Replace(s)
}

// text returns s without any known or recognisable secret.
func (r *exportRedactor) text(s string) string {
	if s == "" {
		return s
	}
	// Replace again: the location rules may have just found one that also
	// appears elsewhere in s.
	return db.RedactFindingSecrets(r.replaceKnown(r.scrub(r.replaceKnown(s))))
}

// scan records the secrets recognisable in s.
func (r *exportRedactor) scan(s string) {
	if s != "" {
		r.scrub(s)
	}
}

func sensitiveName(name string) bool {
	if decoded, err := url.QueryUnescape(name); err == nil {
		name = decoded
	}
	// Custom auth headers such as X-Custom-Auth. Any "auth" suffix would take oauth too.
	if lower := strings.ToLower(name); strings.HasPrefix(lower, "x-") && strings.HasSuffix(lower, "-auth") {
		return true
	}
	name = strings.Map(func(c rune) rune {
		if c == '-' || c == '_' || c == '.' || c == ' ' {
			return -1
		}
		return c
	}, strings.ToLower(name))
	// a[password] and user[session][token] are judged by their innermost key.
	if parts := strings.FieldsFunc(name, func(c rune) bool { return c == '[' || c == ']' }); len(parts) > 0 {
		name = parts[len(parts)-1]
	}
	switch name {
	case "auth", "xauth", "pass", "pw", "sid", "sig", "otp", "pin", "jwt":
		return true
	}
	// laravel_session, _myapp_session and the like.
	if strings.HasSuffix(name, "session") {
		return true
	}
	for _, part := range []string{"password", "passwd", "passphrase", "passcode", "userpass", "pwd", "secret", "token", "apikey", "accesskey",
		"privatekey", "authkey", "authorization", "authentication", "connectsid", "cookie", "credential", "sessionid", "sessid", "signature", "csrf", "xsrf"} {
		if strings.Contains(name, part) {
			return true
		}
	}
	return false
}

// quotedEnd is closingQuote for a value that may have been cut off: without the
// closing delimiter the rest of the line is the value.
func quotedEnd(s, delim string) int {
	if end := closingQuote(s, delim); end >= 0 {
		return end
	}
	if end := strings.IndexByte(s, '\n'); end >= 0 {
		return len(strings.TrimRight(s[:end], "\r"))
	}
	return len(s)
}

// replaceGroup rewrites capture group n of every match of re.
func replaceGroup(s string, re *regexp.Regexp, n int, fn func(m []string) (string, bool)) string {
	var out strings.Builder
	last := 0
	for _, loc := range re.FindAllStringSubmatchIndex(s, -1) {
		if loc[2*n] < last {
			continue
		}
		m := make([]string, len(loc)/2)
		for i := range m {
			if loc[2*i] >= 0 {
				m[i] = s[loc[2*i]:loc[2*i+1]]
			}
		}
		if repl, ok := fn(m); ok {
			out.WriteString(s[last:loc[2*n]])
			out.WriteString(repl)
			last = loc[2*n+1]
		}
	}
	out.WriteString(s[last:])
	return out.String()
}

// replaceValues handles "name<separator>value" forms: nameRE matches up to the
// value, and end reports how much of the rest belongs to it.
func replaceValues(s string, nameRE *regexp.Regexp, fn func(m []string, rest string) (end int, repl string)) string {
	var out strings.Builder
	last := 0
	for _, loc := range nameRE.FindAllStringSubmatchIndex(s, -1) {
		if loc[1] < last {
			continue
		}
		m := make([]string, len(loc)/2)
		for i := range m {
			if loc[2*i] >= 0 {
				m[i] = s[loc[2*i]:loc[2*i+1]]
			}
		}
		end, repl := fn(m, s[loc[1]:])
		if end <= 0 {
			continue
		}
		out.WriteString(s[last:loc[1]])
		out.WriteString(repl)
		last = loc[1] + end
	}
	out.WriteString(s[last:])
	return out.String()
}

// closingQuote returns the index of the delimiter that ends a quoted value,
// skipping backslash-escaped ones, or -1.
func closingQuote(s, delim string) int {
	for i := 0; i < len(s) && s[i] != '\n'; i++ {
		if strings.HasPrefix(s[i:], delim) {
			return i
		}
		if s[i] == '\\' && delim[0] != '\\' {
			i++
		}
	}
	return -1
}

var (
	imagePattern     = regexp.MustCompile(`!\[[^\]]*\]\([^)\n]*\)|(?i:<img\b[^>]*(?:findings/screenshots|data:image)[^>]*>)|data:image/[^;,\s]+;base64,[A-Za-z0-9+/=]+`)
	privateKeyRE     = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)`)
	headerNameRE     = regexp.MustCompile("(?m)(^[ \t>*+-]*|[\"'`]|\\\\r\\\\n|\\\\n)([A-Za-z][A-Za-z0-9_-]*)[ \t]*:[ \t]*")
	quotedKeyRE      = regexp.MustCompile(`\\*["']([A-Za-z0-9_.\[\] -]+?)\\*["'][ \t\r\n]*(?::|=>)[ \t\r\n]*`)
	pairNameRE       = regexp.MustCompile(`([A-Za-z0-9_.%\[\]-]+)=`)
	labelNameRE      = regexp.MustCompile("(?i)(?:password|passwd|passphrase|passcode|pwd|secret|token|api[_ -]?key)[A-Za-z0-9_-]*[*_`]*[ \t]*(?::=|==|[:=])")
	formShapeRE      = regexp.MustCompile(`^[A-Za-z0-9_.%+\[\]-]+=[^\r\n]*$`)
	xmlElementRE     = regexp.MustCompile(`<([A-Za-z0-9_.:-]+)(\s[^<>]*)?>((?:<!\[CDATA\[(?s:.*?)\]\]>|[^<])+)</`)
	htmlTagRE        = regexp.MustCompile(`<[A-Za-z][^<>]*>`)
	htmlNameRE       = regexp.MustCompile(`(?i)\s(?:name|id|type|property|key)\s*=\s*["']?([A-Za-z0-9_.:\[\]-]+)`)
	htmlValueRE      = regexp.MustCompile(`(?i)\s(?:value|content)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
	multipartRE      = regexp.MustCompile(`(?i)\bname="([^"\r\n]*)"[^\r\n]*\r?\n(?:[A-Za-z-]+:[^\r\n]*\r?\n)*\r?\n`)
	userinfoRE       = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://([^/\s"'<>?#]+)@`)
	curlUserRE       = regexp.MustCompile(`(?:\s-u|--user)[ =]+["']?([^\s"':]+:[^\s"']+)`)
	bearerRE         = regexp.MustCompile(`(?i)\bbearer[ \t]+([A-Za-z0-9._~+/=-]{8,})`)
	basicRE          = regexp.MustCompile(`(?i)\bbasic[ \t]+([A-Za-z0-9+/]{8,}={0,2})`)
	knownTokenRE     = intercept.KnownToken
	nonLetterInToken = regexp.MustCompile(`[0-9._~+/=]`)

	encodedRE      = regexp.MustCompile("[^\\s&=?#\"'<>`]*%[0-9A-Fa-f]{2}[^\\s&=?#\"'<>`]*")
	percentByteRE  = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	curlCookieRE   = regexp.MustCompile(`(?m)(?:^|[ \t])(?:-b|--cookie)(?:=|[ \t]+)`)
	inlineCookieRE = regexp.MustCompile("(?i)(set-)?cookie[*_`\"']*[ \t]*:[ \t]*[*_`]*")
	cookieValueRE  = regexp.MustCompile("^([A-Za-z0-9_.\\[\\]-]+)=([^;\\s\"'<>`\\\\]*)")
	inlineAuthRE   = regexp.MustCompile("(?i)(?:authorization|authentication)[*_`\"']*[ \t]*[:=][ \t]*[*_`]*")
	authSchemeRE   = regexp.MustCompile(`(?i)^(?:(?:bearer|basic|token|apikey|api-key|api_key|key|digest|jwt|oauth|sso-key|splunk)[ \t]+)?`)
	// A path, a URL, a CVE number or a severity rating.
	notCellSecretRE = regexp.MustCompile(`(?i)^(?:\.{0,2}/\S*|https?://\S*|CVE-\d{4}-\d+|critical|high|medium|low|info|informational)$`)
	objectRE        = regexp.MustCompile(`\{[^{}]*\}`)
	nameMemberRE    = regexp.MustCompile(`(?i)\b(?:name|key|header|field)\\*["']?[ \t\r\n]*(?::|=>)[ \t\r\n]*\\*["']([A-Za-z0-9_.\[\] -]+)\\*["']`)
	valueMemberRE   = regexp.MustCompile(`(?i)\bvalue\\*["']?[ \t\r\n]*(?::|=>)[ \t\r\n]*`)
)

// maxDecodeDepth bounds how often a value that was percent-encoded repeatedly is decoded.
const maxDecodeDepth = 3

// scrub applies the location rules.
func (r *exportRedactor) scrub(s string) string { return r.scrubAt(s, 0) }

func (r *exportRedactor) scrubAt(s string, depth int) string {
	s = privateKeyRE.ReplaceAllStringFunc(s, r.hide)
	s = replaceValues(s, headerNameRE, r.headerValue)
	s = replaceValues(s, inlineCookieRE, r.inlineCookie)
	s = replaceValues(s, curlCookieRE, r.curlCookie)
	// After the cookie rules: what a cookie value decodes to is the target's choice.
	if depth < maxDecodeDepth && strings.Contains(s, "%") {
		s = encodedRE.ReplaceAllStringFunc(s, func(v string) string { return r.encodedValue(v, depth) })
	}
	s = replaceValues(s, inlineAuthRE, r.inlineAuth)
	// These are skipped where they cannot match: each is another pass over s.
	if strings.Contains(s, "--") {
		s = replaceValues(s, flagPasswordRE, r.namedPassword)
	}
	if strings.Contains(s, "_P") {
		s = replaceValues(s, envPasswordRE, r.namedPassword)
	}
	if strings.Contains(s, "-p") {
		s = r.commandPasswords(s)
	}
	if strings.Contains(s, "value:") {
		s = replaceValues(s, yamlNameRE, r.yamlValue)
		s = replaceGroup(s, yamlValueFirstRE, 2, r.yamlValueFirst)
		s = objectRE.ReplaceAllStringFunc(s, r.flowMapping)
	}
	if strings.Contains(s, "|") {
		s = r.tables(s)
	}
	s = objectRE.ReplaceAllStringFunc(s, r.nameValueObject)
	s = replaceValues(s, quotedKeyRE, r.quotedKeyValue)
	s = replaceValues(s, pairNameRE, r.pairValue)
	s = replaceValues(s, labelNameRE, r.labelValue)
	s = replaceGroup(s, xmlElementRE, 3, func(m []string) (string, bool) {
		// The element is named for the secret, or its attributes are, as in
		// <entry key="password">x</entry>.
		sensitive := sensitiveName(m[1][strings.LastIndex(m[1], ":")+1:])
		for _, attr := range htmlNameRE.FindAllStringSubmatch(m[2], -1) {
			sensitive = sensitive || sensitiveName(attr[1])
		}
		if !sensitive || strings.TrimSpace(m[3]) == "" {
			return "", false
		}
		if inner, ok := strings.CutPrefix(m[3], "<![CDATA["); ok {
			return "<![CDATA[" + r.hide(strings.TrimSuffix(inner, "]]>")) + "]]>", true
		}
		return r.hide(m[3]), true
	})
	s = htmlTagRE.ReplaceAllStringFunc(s, r.htmlTag)
	s = replaceValues(s, multipartRE, func(m []string, rest string) (int, string) {
		if !sensitiveName(m[1]) {
			return 0, ""
		}
		end := strings.Index(rest, "\n--")
		if end < 0 {
			end = len(rest)
		}
		end = len(strings.TrimRight(rest[:end], "\r\n"))
		return end, r.hide(rest[:end])
	})
	s = replaceGroup(s, userinfoRE, 1, func(m []string) (string, bool) {
		if _, password, ok := strings.Cut(m[1], ":"); ok {
			r.hide(password)
		}
		return r.hide(m[1]), true
	})
	s = replaceGroup(s, curlUserRE, 1, func(m []string) (string, bool) {
		r.basicCredential(m[1])
		return r.hide(m[1]), true
	})
	s = replaceGroup(s, bearerRE, 1, func(m []string) (string, bool) {
		// "bearer authentication" is prose.
		if len(m[1]) < 20 && !nonLetterInToken.MatchString(m[1]) {
			return "", false
		}
		return r.hide(m[1]), true
	})
	s = replaceGroup(s, basicRE, 1, func(m []string) (string, bool) {
		decoded, ok := decodeBasic(m[1])
		if !ok {
			return "", false
		}
		r.basicCredential(decoded)
		return r.hide(m[1]), true
	})
	return replaceGroup(s, knownTokenRE, 1, func(m []string) (string, bool) { return r.hide(m[1]), true })
}

func decodeBasic(token string) (string, bool) {
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(token, "="))
	if err != nil || !utf8.Valid(raw) || !strings.Contains(string(raw), ":") {
		return "", false
	}
	return string(raw), true
}

func (r *exportRedactor) basicCredential(userPass string) {
	r.add(userPass)
	if _, password, ok := strings.Cut(userPass, ":"); ok {
		r.hide(password)
	}
}

// encodedValue looks inside a percent-encoded value, such as a JSON document in
// a form field or a redirect target carrying a token.
func (r *exportRedactor) encodedValue(v string, depth int) string {
	decoded := percentByteRE.ReplaceAllStringFunc(strings.ReplaceAll(v, "+", " "), func(e string) string {
		b, _ := strconv.ParseUint(e[1:], 16, 8)
		return string([]byte{byte(b)})
	})
	if decoded == v || !strings.ContainsAny(decoded, "=:<{|%") {
		return v
	}
	out := r.scrubAt(decoded, depth+1)
	if out == decoded {
		return v
	}
	return strings.ReplaceAll(url.QueryEscape(out), url.QueryEscape(redactedMark), redactedMark)
}

// inlineCookie handles "Cookie: a=b; c=d" in the middle of a line.
func (r *exportRedactor) inlineCookie(m []string, rest string) (int, string) {
	var out strings.Builder
	end := 0
	for {
		loc := cookieValueRE.FindStringSubmatchIndex(rest[end:])
		if loc == nil {
			break
		}
		out.WriteString(rest[end : end+loc[4]])
		// What follows the first pair of Set-Cookie is attributes.
		if value := rest[end+loc[4] : end+loc[5]]; m[1] == "" || end == 0 || cookieAttribute(rest[end+loc[2]:end+loc[3]]) {
			out.WriteString(r.hideCookie(value))
		} else {
			out.WriteString(value)
		}
		end += loc[1]
		next := end
		for next < len(rest) && (rest[next] == ';' || rest[next] == ' ') {
			next++
		}
		if next == end || !cookieValueRE.MatchString(rest[next:]) {
			break
		}
		out.WriteString(rest[end:next])
		end = next
	}
	return end, out.String()
}

// curlCookie handles the argument of curl -b and --cookie. Without "=" it names
// a cookie file and is left alone.
func (r *exportRedactor) curlCookie(_ []string, rest string) (int, string) {
	quote, value := "", rest
	if rest != "" && (rest[0] == '"' || rest[0] == '\'') {
		quote = rest[:1]
		value = rest[1 : 1+quotedEnd(rest[1:], quote)]
	} else if end := strings.IndexAny(rest, " \t\r\n"); end >= 0 {
		value = rest[:end]
	}
	if !strings.Contains(value, "=") {
		return 0, ""
	}
	parts := strings.Split(value, ";")
	for i, part := range parts {
		parts[i] = r.cookiePair(part)
	}
	return len(quote) + len(value), quote + strings.Join(parts, ";")
}

// inlineAuth handles "Authorization: ApiKey x" in the middle of a sentence.
func (r *exportRedactor) inlineAuth(_ []string, rest string) (int, string) {
	scheme := authSchemeRE.FindString(rest)
	value := rest[len(scheme):]
	// Checked first: a value already removed must not be read again to the end
	// of the line.
	if strings.HasPrefix(value, "[REDACTED") {
		return 0, ""
	}
	if end := strings.IndexAny(value, " \t\r\n\"'<>`,;&\\"); end >= 0 {
		value = value[:end]
	}
	value = strings.TrimRight(value, ".:)]}*_")
	if value == "" {
		return 0, ""
	}
	// A short lowercase word may well be prose, so it is not removed elsewhere.
	// Without a scheme before it, it is not taken for a secret at all.
	prose := len(value) < 20 && strings.Trim(value, "abcdefghijklmnopqrstuvwxyz") == ""
	if scheme == "" && (prose || len(value) < 8) {
		return 0, ""
	}
	if !prose {
		r.hide(value)
		if decoded, ok := decodeBasic(value); ok && strings.EqualFold(strings.TrimSpace(scheme), "basic") {
			r.basicCredential(decoded)
		}
	}
	return len(scheme) + len(value), scheme + redactedMark
}

// tables handles Markdown tables: a sensitive column heading covers the cells
// below it, and a cell naming a credential covers the cell after it.
func (r *exportRedactor) tables(s string) string {
	lines := strings.Split(s, "\n")
	var columns map[int]bool
	for i, line := range lines {
		if !strings.HasPrefix(strings.TrimSpace(line), "|") {
			columns = nil
			continue
		}
		if tableRule(line) {
			continue
		}
		cells := strings.Split(line, "|")
		if i+1 < len(lines) && tableRule(lines[i+1]) {
			columns = map[int]bool{}
			for j, cell := range cells {
				columns[j] = sensitiveCell(cell)
			}
			continue
		}
		for j := range cells {
			if columns[j] {
				cells[j] = r.hideCell(cells[j])
			}
		}
		// A row of two cells reads as "name | value". Wider rows, and values that
		// are plainly a reference or a rating, describe a weakness instead.
		if first, last := dataCells(cells); last == first+1 && !columns[last] && sensitiveCell(cells[first]) &&
			!notCellSecretRE.MatchString(strings.Trim(cells[last], " \t\r*_`")) {
			cells[last] = r.hideCell(cells[last])
		}
		lines[i] = strings.Join(cells, "|")
	}
	return strings.Join(lines, "\n")
}

// dataCells returns the indexes of the first and last cell of a row, without the
// empty pieces outside its outer pipes.
func dataCells(cells []string) (first, last int) {
	first, last = 0, len(cells)-1
	if strings.TrimSpace(cells[first]) == "" {
		first++
	}
	if last > first && strings.TrimSpace(cells[last]) == "" {
		last--
	}
	return first, last
}

// tableRule reports whether line is the |---|:--:| row under a table heading.
func tableRule(line string) bool {
	line = strings.TrimSpace(line)
	return strings.HasPrefix(line, "|") && strings.Contains(line, "-") && strings.Trim(line, "|-: \t") == ""
}

func sensitiveCell(cell string) bool {
	cell = strings.Trim(cell, " \t\r*_`")
	return len(strings.Fields(cell)) <= 3 && sensitiveName(cell)
}

func (r *exportRedactor) hideCell(cell string) string {
	value := strings.Trim(cell, " \t\r*_`")
	if value == "" || strings.HasPrefix(value, "[REDACTED") {
		return cell
	}
	// Words and phrases are as likely to be description as secret: remove them
	// here only.
	mark := redactedMark
	if !strings.ContainsAny(value, " \t") && (len(value) >= 12 || strings.Trim(value[1:], "abcdefghijklmnopqrstuvwxyz") != "") {
		mark = r.hide(value)
	}
	return strings.Replace(cell, value, mark, 1)
}

// nameValueObject handles objects such as {"name": "password", "value": "x"}.
func (r *exportRedactor) nameValueObject(object string) string {
	for _, m := range nameMemberRE.FindAllStringSubmatch(object, -1) {
		if sensitiveName(m[1]) {
			return replaceValues(object, valueMemberRE, r.memberValue)
		}
	}
	return object
}

// valueEnd finds where a header value stops: at a line break, real or written as
// \r\n, or at the quote that opened the argument holding it. It looks no further,
// so that a line repeating a header name is still read only once.
func valueEnd(s, quote string, escapedLines bool) int {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\r' || c == '\n' || (quote != "" && c == quote[0]):
			return i
		case c == '\\' && i+1 < len(s):
			if strings.HasPrefix(s[i:], `\r\n`) || (escapedLines && s[i+1] == 'n') {
				return i
			}
			if quote != "" {
				i++
			}
		}
	}
	return len(s)
}

// headerValue handles "Name: value" lines, as captured or pasted into text.
func (r *exportRedactor) headerValue(m []string, rest string) (int, string) {
	prefix, name := m[1], strings.ToLower(m[2])
	// A "...-Key" header, such as Ocp-Apim-Subscription-Key, carries a credential.
	if !sensitiveName(name) && !strings.HasSuffix(name, "-key") {
		return 0, ""
	}
	// Inside a quoted argument, such as curl -H '...', stop at the closing quote.
	quote := ""
	if prefix == `"` || prefix == "'" || prefix == "`" {
		quote = prefix
	}
	end := valueEnd(rest, quote, prefix == `\n`)
	value := rest[:end]
	lead := value[:len(value)-len(strings.TrimLeft(value, "* \t"))]
	value = strings.TrimRight(value[len(lead):], " \t")
	if value == "" {
		return 0, ""
	}
	end = len(lead) + len(value)
	switch {
	case name == "cookie":
		parts := strings.Split(value, ";")
		for i, part := range parts {
			parts[i] = r.cookiePair(part)
		}
		return end, lead + strings.Join(parts, ";")
	case name == "set-cookie":
		parts := strings.Split(value, ";")
		for i, part := range parts {
			if i == 0 || cookieAttribute(part) {
				parts[i] = r.cookiePair(part)
			}
		}
		return end, lead + strings.Join(parts, ";")
	case strings.HasSuffix(name, "authorization"), strings.HasSuffix(name, "authentication"):
		scheme, credential, ok := strings.Cut(value, " ")
		if ok && len(scheme) <= 16 {
			if decoded, isBasic := decodeBasic(credential); isBasic && strings.EqualFold(scheme, "basic") {
				r.basicCredential(decoded)
			}
			return end, lead + scheme + " " + r.hide(credential)
		}
	}
	// A quoted value, as in YAML or a pasted config.
	if q := value[:1]; (q == `"` || q == "'") && len(value) > 1 {
		if i := closingQuote(value[1:], q); i >= 0 {
			return len(lead) + i + 2, lead + q + r.hide(value[1:1+i]) + q
		}
	}
	return end, lead + r.hide(value)
}

func (r *exportRedactor) cookiePair(pair string) string {
	name, value, ok := strings.Cut(pair, "=")
	if !ok || strings.TrimSpace(value) == "" {
		return pair
	}
	return name + "=" + r.hideCookie(strings.Trim(value, "\" `"))
}

// quotedKeyValue handles JSON and similar "name": value text, also when the
// quotes are themselves escaped inside another string.
func (r *exportRedactor) quotedKeyValue(m []string, rest string) (int, string) {
	if !sensitiveName(m[1]) {
		return 0, ""
	}
	return r.memberValue(m, rest)
}

// memberValue hides the value at the start of rest.
func (r *exportRedactor) memberValue(_ []string, rest string) (int, string) {
	if rest == "" {
		return 0, ""
	}
	slashes := len(rest) - len(strings.TrimLeft(rest, `\`))
	if slashes < len(rest) && (rest[slashes] == '"' || rest[slashes] == '\'') {
		delim := rest[:slashes+1]
		end := quotedEnd(rest[len(delim):], delim)
		if end == 0 {
			return 0, ""
		}
		return len(delim) + end, delim + r.hide(rest[len(delim):len(delim)+end])
	}
	end := strings.IndexAny(rest, ",}] \t\r\n")
	if end < 0 {
		end = len(rest)
	}
	if end == 0 || rest[0] == '{' || rest[0] == '[' {
		return 0, ""
	}
	switch rest[:end] {
	case "null", "true", "false":
		return 0, ""
	}
	return end, r.hide(rest[:end])
}

// pairValue handles name=value in query strings, form bodies and cookies.
func (r *exportRedactor) pairValue(m []string, rest string) (int, string) {
	// "key" alone is too common a JSON member to count everywhere, but as a URL
	// or form field it usually carries an API key.
	if !(sensitiveName(m[1]) || strings.EqualFold(m[1], "key")) || rest == "" {
		return 0, ""
	}
	if q := rest[:1]; q == `"` || q == "'" {
		end := quotedEnd(rest[1:], q)
		if end == 0 {
			return 0, ""
		}
		// In <add key="ApiKey" value="x"/> the key names the setting.
		after := rest[min(len(rest), 2+end):]
		if strings.EqualFold(m[1], "key") && (sensitiveName(rest[1:1+end]) ||
			strings.HasPrefix(strings.TrimLeft(after[:min(len(after), 16)], " \t"), "value=")) {
			return 0, ""
		}
		return 1 + end, q + r.hide(rest[1:1+end])
	}
	end := strings.IndexAny(rest, "& \t\r\n\"'<>`\\")
	if end < 0 {
		end = len(rest)
	}
	// ";" separates pairs only before a space or at the end; "#" may be part of
	// a password typed unencoded.
	for end > 0 && rest[end-1] == ';' {
		end--
	}
	if end == 0 {
		return 0, ""
	}
	// The value may instead be followed by another pair or a fragment.
	if i := strings.IndexAny(rest[:end], ";#"); i > 0 {
		r.add(rest[:i])
	}
	return end, r.hide(rest[:end])
}

// labelValue handles credentials written out in prose, Markdown or code, such as
// "**Password**: x" or "token = x".
func (r *exportRedactor) labelValue(_ []string, rest string) (int, string) {
	lead := rest[:len(rest)-len(strings.TrimLeft(rest, "*_ \t"))]
	value := rest[len(lead):]
	if value == "" || strings.HasPrefix(value, "[REDACTED") {
		return 0, ""
	}
	if q := value[:1]; q == `"` || q == "'" || q == "`" {
		end := quotedEnd(value[1:], q)
		if end == 0 {
			return 0, ""
		}
		return len(lead) + 1 + end, lead + q + r.hide(value[1:1+end])
	}
	end := strings.IndexAny(value, " \t\r\n\"'<>`&")
	if end < 0 {
		end = len(value)
	}
	word := strings.TrimRight(value[:end], ".,;:)]}*_")
	if word == "" {
		return 0, ""
	}
	return len(lead) + len(word), lead + r.hideWord(word)
}

// formBody redacts an urlencoded body field by field. Only "&" separates fields,
// so a value sent without percent-encoding is removed whole. It reports false
// when the text is not such a body or holds nothing sensitive.
func (r *exportRedactor) formBody(body string) (string, bool) {
	line := strings.TrimRight(body, "\r\n")
	if !formShapeRE.MatchString(line) {
		return "", false
	}
	found := false
	parts := strings.Split(line, "&")
	for i, part := range parts {
		name, value, ok := strings.Cut(part, "=")
		if ok && value != "" && (sensitiveName(name) || strings.EqualFold(name, "key")) {
			parts[i] = name + "=" + r.hide(value)
			found = true
		}
	}
	return strings.Join(parts, "&"), found
}

func (r *exportRedactor) htmlTag(tag string) string {
	sensitive := false
	for _, m := range htmlNameRE.FindAllStringSubmatch(tag, -1) {
		sensitive = sensitive || sensitiveName(m[1])
	}
	if !sensitive {
		return tag
	}
	for n := 1; n <= 3; n++ {
		tag = replaceGroup(tag, htmlValueRE, n, func(m []string) (string, bool) {
			if m[n] == "" {
				return "", false
			}
			return r.hide(m[n]), true
		})
	}
	return tag
}

// jsonBody records and removes the values a JSON document holds under sensitive
// keys, including nested ones. It reports false when there are none; the caller
// still applies the text rules to the result.
func (r *exportRedactor) jsonBody(body string) (string, bool) {
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	var doc any
	if dec.Decode(&doc) != nil {
		return "", false
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", false
	}
	found := false
	var walk func(v any, secret bool) any
	walk = func(v any, secret bool) any {
		switch value := v.(type) {
		case map[string]any:
			// {"name": "password", "value": "x"}
			named := false
			for _, key := range []string{"name", "key", "header", "field"} {
				name, ok := value[key].(string)
				named = named || (ok && sensitiveName(name))
			}
			for key, item := range value {
				value[key] = walk(item, secret || sensitiveName(key) || (named && key == "value"))
			}
		case []any:
			for i, item := range value {
				value[i] = walk(item, secret)
			}
		case string:
			if secret && value != "" {
				found = true
				return r.hide(value)
			}
		case json.Number:
			if secret {
				found = true
				return r.hide(value.String())
			}
		}
		return v
	}
	doc = walk(doc, false)
	if !found {
		return "", false
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if enc.Encode(doc) != nil {
		return "", false
	}
	return out.String(), true
}

func (r *exportRedactor) body(text string) string {
	if out, ok := r.jsonBody(text); ok {
		text = out
	} else if out, ok := r.formBody(text); ok {
		text = out
	}
	return r.text(text)
}

// scanFindings records the secrets in the findings and in their evidence.
func (r *exportRedactor) scanFindings(fs []*db.DBFinding) error {
	for _, f := range fs {
		if err := r.ctx.Err(); err != nil {
			return err
		}
		for _, field := range []string{f.Name, f.VulnClass, f.Summary, f.Evidence, f.Report, f.Remark, f.TaskDescription} {
			r.scan(field)
		}
		for _, b := range f.TrafficBindings {
			for _, field := range []string{b.Note, b.Snapshot.URL, b.Snapshot.ReqHead, b.Snapshot.RespHead, b.Snapshot.ContentType} {
				r.scan(field)
			}
			for _, side := range []string{"request", "response"} {
				if err := r.scanBody(b.Snapshot, side); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// scanBody records the secrets of one captured body, as far as it can be read,
// whether or not the body itself can be included.
func (r *exportRedactor) scanBody(snapshot db.TrafficEvidenceSnapshot, side string) error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	hash, head := snapshot.ReqHash, snapshot.ReqHead
	if side == "response" {
		hash, head = snapshot.RespHash, snapshot.RespHead
	}
	key := hash + "\x00" + contentEncoding(head)
	if r.scanned[key] {
		return nil
	}
	data, omitted := readRedactableBody(r.store, snapshot, side)
	if omitted == unreadableBody {
		r.unreadable[hash] = true
	}
	text := string(data)
	r.jsonBody(text)
	r.formBody(text)
	r.scan(text)
	r.scanned[key] = true
	return nil
}

const unreadableBody = "could not be read: the stored copy is missing or damaged"

// readRedactableBody returns the decoded bytes of one captured body and, when
// they cannot be included in a redacted export, why not.
func readRedactableBody(store *evidence.Store, snapshot db.TrafficEvidenceSnapshot, side string) (data []byte, omitted string) {
	head := snapshot.ReqHead
	if side == "response" {
		head = snapshot.RespHead
	}
	raw, omitted := readStoredBody(store, snapshot, side)
	if omitted != "" {
		return nil, omitted
	}
	return redactableBody(raw, contentEncoding(head))
}

// readStoredBody returns the captured bytes of one body, at most one byte more
// than the size limit, or why they cannot be read.
func readStoredBody(store *evidence.Store, snapshot db.TrafficEvidenceSnapshot, side string) (raw []byte, omitted string) {
	f, _, err := store.OpenBody(snapshot, side)
	if err == nil {
		defer f.Close()
		raw, err = io.ReadAll(io.LimitReader(f, maxRedactBodyBytes+1))
	}
	if err != nil {
		log.Printf("[export] %s body of snapshot %s left out: %v", side, snapshot.ID, err)
		return nil, unreadableBody
	}
	return raw, ""
}

// redactableBody decodes a captured body and reports why it cannot be included
// in a redacted export, if it cannot.
func redactableBody(raw []byte, encoding string) (data []byte, omitted string) {
	data = raw
	if encoding != "" {
		decoded, err := decodeBody(raw, encoding)
		switch {
		case err == nil:
			data = decoded
		case !isText(raw):
			// Some recordings keep the header of a body that was already decoded,
			// so readable text is still used.
			omitted = "could not be decoded from " + strconv.Quote(encoding)
		}
	}
	if len(raw) > maxRedactBodyBytes || len(data) > maxRedactBodyBytes {
		return data[:min(len(data), maxRedactBodyBytes)], fmt.Sprintf("larger than %d bytes", maxRedactBodyBytes)
	}
	if omitted == "" && !isText(data) {
		omitted = "binary content"
	}
	return data, omitted
}

func contentEncoding(head string) string {
	var values []string
	for _, line := range strings.Split(head, "\n") {
		name, value, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(name), "Content-Encoding") {
			for _, v := range strings.Split(value, ",") {
				if v = strings.ToLower(strings.TrimSpace(v)); v != "" && v != "identity" {
					values = append(values, v)
				}
			}
		}
	}
	return strings.Join(values, ",")
}

// decodeBody undoes the listed encodings, keeping at most one byte more than the
// size limit so that an oversized result is recognised.
func decodeBody(data []byte, encodings string) ([]byte, error) {
	list := strings.Split(encodings, ",")
	for i := len(list) - 1; i >= 0; i-- {
		var src io.Reader
		var err error
		switch list[i] {
		case "gzip", "x-gzip":
			src, err = gzip.NewReader(bytes.NewReader(data))
		case "deflate":
			if src, err = zlib.NewReader(bytes.NewReader(data)); err != nil {
				src, err = flate.NewReader(bytes.NewReader(data)), nil
			}
		case "br":
			src = brotli.NewReader(bytes.NewReader(data))
		case "zstd":
			var dec *zstd.Decoder
			if dec, err = zstd.NewReader(bytes.NewReader(data), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(64<<20)); err == nil {
				defer dec.Close()
				src = dec
			}
		default:
			err = fmt.Errorf("unsupported content encoding %q", list[i])
		}
		if err != nil {
			return nil, err
		}
		if data, err = io.ReadAll(io.LimitReader(src, maxRedactBodyBytes+1)); err != nil {
			return nil, err
		}
	}
	return data, nil
}

func isText(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	for _, c := range data {
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' && c != '\f' {
			return false
		}
	}
	return true
}

// note redacts written text, which may also embed screenshots.
func (r *exportRedactor) note(s string) string {
	return r.text(imagePattern.ReplaceAllString(s, screenshotOmitted))
}

// findings returns redacted copies; the IDs, hashes and lengths that locate the
// original evidence are left as they are.
func (r *exportRedactor) findings(fs []*db.DBFinding) []*db.DBFinding {
	out := make([]*db.DBFinding, len(fs))
	for i, f := range fs {
		c := *f
		for _, field := range []*string{&c.Name, &c.VulnClass, &c.Summary, &c.Evidence, &c.Report, &c.Remark, &c.TaskDescription} {
			*field = r.note(*field)
		}
		c.TrafficBindings = slices.Clone(f.TrafficBindings)
		for j := range c.TrafficBindings {
			b := &c.TrafficBindings[j]
			b.Note = r.note(b.Note)
			for _, side := range []struct{ name, hash string }{{"request", b.Snapshot.ReqHash}, {"response", b.Snapshot.RespHash}} {
				if r.unreadable[side.hash] {
					b.Note = strings.TrimSpace(b.Note + " [" + side.name + " body could not be read and was left out]")
				}
			}
			for _, field := range []*string{&b.Snapshot.URL, &b.Snapshot.Method, &b.Snapshot.ContentType,
				&b.Snapshot.SourceTrafficID, &b.Snapshot.ReqHead, &b.Snapshot.RespHead} {
				*field = r.text(*field)
			}
		}
		out[i] = &c
	}
	return out
}

// noteUnreadable puts the omission notes in the remarks, for a format that does
// not carry the binding notes. fs must be redacted copies.
func (r *exportRedactor) noteUnreadable(fs []*db.DBFinding) {
	for _, f := range fs {
		for _, b := range f.TrafficBindings {
			for _, side := range []struct{ name, hash string }{{"request", b.Snapshot.ReqHash}, {"response", b.Snapshot.RespHash}} {
				if r.unreadable[side.hash] {
					f.Remark = strings.TrimSpace(fmt.Sprintf("%s [evidence #%d: %s body could not be read and was left out]", f.Remark, b.ID, side.name))
				}
			}
		}
	}
}

// manifest describes a redacted binding. The hashes and lengths are kept under
// their own key because they do not match the redacted files.
func (r *exportRedactor) manifest(b db.FindingTrafficBinding, omitted map[string]string) map[string]any {
	s := b.Snapshot
	return map[string]any{
		"redacted": true,
		"note":     "original_evidence describes the stored, unredacted evidence; its hashes do not match the files here",
		"id":       strconv.FormatInt(b.ID, 10), "finding_id": strconv.FormatInt(b.FindingID, 10),
		"role": b.Role, "note_text": b.Note, "position": b.Position, "created_at": b.CreatedAt,
		"snapshot": map[string]any{
			"url": s.URL, "method": s.Method, "status": s.Status, "content_type": s.ContentType,
			"captured_at": s.CapturedAt, "created_at": s.CreatedAt, "req_head": s.ReqHead, "resp_head": s.RespHead,
		},
		"original_evidence": map[string]any{
			"snapshot_id": b.SnapshotID, "req_hash": s.ReqHash, "resp_hash": s.RespHash, "req_len": s.ReqLen, "resp_len": s.RespLen,
		},
		"omitted_bodies": omitted,
	}
}
