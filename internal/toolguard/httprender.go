package toolguard

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// HTTPRequest is the part of an HTTP tool's definition that parameters fill.
type HTTPRequest struct {
	URL, Body string
	Headers   map[string]string
}

// encoder returns what to write for the value of one placeholder. out is the
// text filled in so far and rest the template after the placeholder.
type encoder func(name, value, out, rest string) (string, error)

// expand fills each {name} of the parameters in one pass through encode.
// literal, when set, sees the template text between placeholders.
func expand(template string, values map[string]string, literal func(string), encode encoder) (string, error) {
	var out strings.Builder
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	slices.Sort(names)
	last := 0
next:
	for i := 0; i < len(template); i++ {
		if template[i] != '{' {
			continue
		}
		for _, name := range names {
			if !strings.HasPrefix(template[i:], "{"+name+"}") {
				continue
			}
			out.WriteString(template[last:i])
			if literal != nil {
				literal(template[last:i])
			}
			last = i + len(name) + 2
			v, err := encode(name, values[name], out.String(), template[last:])
			if err != nil {
				return "", err
			}
			out.WriteString(v)
			i = last - 1
			continue next
		}
	}
	out.WriteString(template[last:])
	return out.String(), nil
}

// RenderHTTP fills an HTTP tool's templates, encoding each value for the place
// it lands in, so that it stays one piece of data there. It returns a
// *RefusedError for a value that cannot. The approval gate and the executor both
// call it.
func RenderHTTP(t HTTPRequest, params map[string]any) (HTTPRequest, error) {
	values := make(map[string]string, len(params))
	for name, v := range params {
		values[name] = ParamText(v)
	}
	out := HTTPRequest{Headers: make(map[string]string, len(t.Headers))}
	var err error
	if out.URL, err = renderURL(t.URL, values); err != nil {
		return HTTPRequest{}, err
	}
	contentType := ""
	for _, name := range slices.Sorted(maps.Keys(t.Headers)) {
		out.Headers[name], err = expand(t.Headers[name], values, nil, headerValue)
		if err != nil {
			return HTTPRequest{}, err
		}
		if strings.EqualFold(name, "Content-Type") {
			contentType = strings.ToLower(out.Headers[name])
		}
	}
	if out.Body, err = renderBody(t.Body, contentType, values); err != nil {
		return HTTPRequest{}, err
	}
	return out, nil
}

func headerValue(name, value, _, _ string) (string, error) {
	if strings.ContainsAny(value, "\r\n\x00") {
		return "", refusef("parameter %q has a line break or NUL, which a request header cannot carry", name)
	}
	return value, nil
}

var schemeName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*$`)

// renderURL encodes by what the text filled in so far says the position is. A
// placeholder that is the whole URL, or its base, scheme or host, is written as
// it is, provided it cannot reach past that part.
func renderURL(template string, values map[string]string) (string, error) {
	afterValue := false // the placeholder follows another one directly
	previous := 0
	return expand(template, values,
		func(literal string) { afterValue = literal == "" && previous > 0; previous++ },
		func(name, value, out, rest string) (string, error) {
			switch {
			case strings.TrimSpace(template) == "{"+name+"}":
				return value, nil
			case strings.HasPrefix(rest, "://"):
				if !schemeName.MatchString(value) {
					return "", refusef("parameter %q is the scheme of the URL, such as https", name)
				}
				return value, nil
			case out == "":
				if strings.ContainsAny(value, "?#") {
					return "", refusef("parameter %q starts the URL, so it may not hold ? or #: put a query in the template", name)
				}
				return value, nil
			}
			scheme, authority, found := strings.Cut(out, "://")
			if found && !strings.ContainsAny(scheme, "/?#") && !strings.ContainsAny(authority, "/?#") {
				before := template[:len(template)-len(rest)-len(name)-2]
				end := strings.IndexAny(rest, "/?#")
				if end < 0 {
					end = len(rest)
				}
				return authorityValue(name, value, authority, writtenHost(before, values), writtenHost(rest, values),
					afterValue, strings.Contains(rest[:end], "@"))
			}
			if i := strings.IndexAny(out, "?#"); i >= 0 && out[i] == '?' && !strings.Contains(out, "#") {
				return queryEscape(value), nil
			}
			return pathEscape(value), nil
		})
}

var (
	portNumber = regexp.MustCompile(`^[0-9]*$`)
	portSuffix = regexp.MustCompile(`^(:[0-9]*)?$`)
	hostLabel  = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)
)

// writtenHost returns the host text that a piece of the URL template spells out:
// without placeholders, the scheme and user information, up to the path. After a
// placeholder, that is the host text which is still to follow it.
func writtenHost(piece string, values map[string]string) string {
	for name := range values {
		piece = strings.ReplaceAll(piece, "{"+name+"}", "")
	}
	if _, after, found := strings.Cut(piece, "://"); found {
		piece = after
	}
	if end := strings.IndexAny(piece, "/?#"); end >= 0 {
		piece = piece[:end]
	}
	return piece[strings.LastIndex(piece, "@")+1:]
}

// extends reports whether a value that ends the host would change which one the
// template names: only a port, or a label the template asks for, may follow.
func extends(value, before string) bool {
	switch {
	case before == "" || portSuffix.MatchString(value):
		return false
	case strings.HasSuffix(before, ":"):
		return !portNumber.MatchString(value)
	case strings.HasSuffix(before, ".") || strings.HasSuffix(before, "-"):
		return !hostLabel.MatchString(value)
	}
	return true
}

// authorityValue checks a value written between "://" and the path. before and
// after are the host text the template has around it.
func authorityValue(name, value, authority, before, after string, afterValue, userInfo bool) (string, error) {
	// A path may follow a host that is already there.
	if strings.HasPrefix(value, "/") && (authority != "" || afterValue) {
		return pathEscape(value), nil
	}
	if userInfo {
		return queryEscape(value), nil // user name or password
	}
	if strings.ContainsAny(value, `/\?#@`) || strings.ContainsFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return "", refusef("parameter %q is part of the host, so it may only hold a host name or port", name)
	}
	if host, _, _ := strings.Cut(after, ":"); host == "" && extends(value, before) {
		return "", refusef("parameter %q follows the host of the URL, so it may only add a path or a port", name)
	}
	return value, nil
}

func queryEscape(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }

// pathEscape keeps "/", so that a value can name several segments.
func pathEscape(s string) string { return strings.ReplaceAll(queryEscape(s), "%2F", "/") }

var (
	onePlaceholder = regexp.MustCompile(`^\{[^{}"]*\}$`)
	formShape      = regexp.MustCompile(`^([\w.\[\]%+-]|\{\w+\})+=[^&\r\n]*(&([\w.\[\]%+-]|\{\w+\})+=[^&\r\n]*)*$`)
)

// renderBody escapes values in a JSON or form body, told by the Content-Type or
// else by the shape of the template. Any other body takes them as they are.
func renderBody(template, contentType string, values map[string]string) (string, error) {
	shape := strings.TrimSpace(template)
	whole := onePlaceholder.MatchString(shape)
	isJSON := strings.Contains(contentType, "json")
	isForm := strings.Contains(contentType, "x-www-form-urlencoded")
	if !isJSON && !isForm && shape != "" {
		first, last := shape[0], shape[len(shape)-1]
		rest := strings.TrimLeft(shape[1:], " \t\r\n")
		isJSON = (first == '{' && last == '}' && rest != "" && strings.IndexByte(`"{}`, rest[0]) >= 0) ||
			(first == '[' && last == ']')
		isForm = !isJSON && contentType == "" && formShape.MatchString(shape)
	}
	switch {
	case whole:
		return expand(template, values, nil, func(_, v, _, _ string) (string, error) { return v, nil })
	case isJSON:
		return renderJSON(template, values)
	case isForm:
		return renderForm(template, values)
	}
	return expand(template, values, nil, func(_, v, _, _ string) (string, error) { return v, nil })
}

// zeroed writes 0 for every placeholder, which keeps the shape of the text.
func zeroed(piece string, values map[string]string) string {
	for name := range values {
		piece = strings.ReplaceAll(piece, "{"+name+"}", "0")
	}
	return piece
}

// expandData is expand for a body that holds data: encode gets the template
// before and after the placeholder, with 0 for the other placeholders.
func expandData(template string, values map[string]string, encode func(name, value, before, after string) (string, error)) (string, error) {
	var before strings.Builder
	return expand(template, values,
		func(literal string) { before.WriteString(literal) },
		func(name, value, _, rest string) (string, error) {
			v, err := encode(name, value, before.String(), zeroed(rest, values))
			before.WriteByte('0')
			return v, err
		})
}

// renderJSON escapes a value inside a string. Elsewhere a value that is not one
// JSON value becomes a string.
func renderJSON(template string, values map[string]string) (string, error) {
	return expandData(template, values, jsonValue)
}

// renderForm encodes each value, after escaping one that lands in JSON that a
// field holds.
func renderForm(template string, values map[string]string) (string, error) {
	return expandData(template, values, func(name, value, before, after string) (string, error) {
		field := before[strings.LastIndex(before, "&")+1:]
		_, field, _ = strings.Cut(field, "=")
		after, _, _ = strings.Cut(after, "&")
		field, after = unescapeForm(field), unescapeForm(after)
		var err error
		if isDocument(field, after) {
			value, err = jsonValue(name, value, field, after)
		}
		return url.QueryEscape(value), err
	})
}

func unescapeForm(s string) string {
	if decoded, err := url.QueryUnescape(s); err == nil {
		return decoded
	}
	return s
}

// isDocument reports that the text around a placeholder is a JSON object or
// array.
func isDocument(before, after string) bool {
	whole := strings.TrimSpace(before + "0" + after)
	return (strings.HasPrefix(whole, "{") || strings.HasPrefix(whole, "[")) && json.Valid([]byte(whole))
}

// jsonValue encodes a value for its place in a JSON document. A string that
// holds a JSON document of its own is encoded for the place in that one first.
func jsonValue(name, value, before, after string) (string, error) {
	inString, open, dangling := jsonPlace(before)
	switch {
	case dangling:
		return "", refusef("parameter %q follows a backslash in the body template: remove the backslash", name)
	case !inString && json.Valid([]byte(value)):
		return value, nil
	case !inString:
		return jsonString(value), nil
	}
	if tail, _, _ := readJSONString(after); isDocument(open, tail) {
		var err error
		if value, err = jsonValue(name, value, open, tail); err != nil {
			return "", err
		}
	}
	quoted := jsonString(value)
	return quoted[1 : len(quoted)-1], nil
}

// jsonPlace reports whether the end of text is inside a string, what that string
// holds so far, and whether it ends in the middle of an escape.
func jsonPlace(text string) (inString bool, open string, dangling bool) {
	for i := 0; i < len(text); i++ {
		if text[i] != '"' {
			continue
		}
		content, n, dangling := readJSONString(text[i+1:])
		if n < 0 {
			return true, content, dangling
		}
		i += n
	}
	return false, "", false
}

// readJSONString decodes s, the inside of a string, up to its closing quote. n
// is the length read with the quote, or -1 when s does not close it.
func readJSONString(s string) (content string, n int, dangling bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '"':
			return b.String(), i + 1, false
		case s[i] != '\\':
			b.WriteByte(s[i])
		case i+1 == len(s):
			return b.String(), -1, true
		default:
			i++
			if s[i] == 'u' && i+4 < len(s) {
				if r, err := strconv.ParseUint(s[i+1:i+5], 16, 16); err == nil {
					b.WriteRune(rune(r))
					i += 4
					continue
				}
			}
			if c := strings.IndexByte("nrtbf", s[i]); c >= 0 {
				b.WriteByte("\n\r\t\b\f"[c])
			} else {
				b.WriteByte(s[i])
			}
		}
	}
	return b.String(), -1, false
}

func jsonString(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a string always encodes
	return strings.TrimSuffix(b.String(), "\n")
}
