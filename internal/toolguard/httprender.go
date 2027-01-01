package toolguard

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/url"
	"regexp"
	"slices"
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
				return authorityValue(name, value, authority, rest, afterValue)
			}
			if i := strings.IndexAny(out, "?#"); i >= 0 && out[i] == '?' && !strings.Contains(out, "#") {
				return queryEscape(value), nil
			}
			return pathEscape(value), nil
		})
}

// authorityValue checks a value written between "://" and the path.
func authorityValue(name, value, authority, rest string, afterValue bool) (string, error) {
	// A path may follow a host that is already there.
	if strings.HasPrefix(value, "/") && (authority != "" || afterValue) {
		return pathEscape(value), nil
	}
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		rest = rest[:end]
	}
	if strings.Contains(rest, "@") {
		return queryEscape(value), nil // user name or password
	}
	if strings.ContainsAny(value, `/\?#@`) || strings.ContainsFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return "", refusef("parameter %q is part of the host, so it may only hold a host name or port", name)
	}
	return value, nil
}

func queryEscape(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }

// pathEscape keeps "/", so that a value can name several segments.
func pathEscape(s string) string { return strings.ReplaceAll(queryEscape(s), "%2F", "/") }

var (
	onePlaceholder = regexp.MustCompile(`^\{[^{}"]*\}$`)
	formShape      = regexp.MustCompile(`^([\w.\[\]%+-]|\{\w+\})+=[^&\s]*(&([\w.\[\]%+-]|\{\w+\})+=[^&\s]*)*$`)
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
		return expand(template, values, nil, func(_, v, _, _ string) (string, error) { return url.QueryEscape(v), nil })
	}
	return expand(template, values, nil, func(_, v, _, _ string) (string, error) { return v, nil })
}

// renderJSON escapes a value inside a string. Elsewhere a value that is not one
// JSON value becomes a string.
func renderJSON(template string, values map[string]string) (string, error) {
	inString, escaped := false, false
	scan := func(literal string) {
		for _, r := range literal {
			switch {
			case escaped:
				escaped = false
			case inString && r == '\\':
				escaped = true
			case r == '"':
				inString = !inString
			}
		}
	}
	return expand(template, values, scan, func(name, value, _, _ string) (string, error) {
		switch {
		case escaped:
			return "", refusef("parameter %q follows a backslash in the body template: remove the backslash", name)
		case inString:
			quoted := jsonString(value)
			return quoted[1 : len(quoted)-1], nil
		case json.Valid([]byte(value)):
			return value, nil
		}
		return jsonString(value), nil
	})
}

func jsonString(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a string always encodes
	return strings.TrimSuffix(b.String(), "\n")
}
