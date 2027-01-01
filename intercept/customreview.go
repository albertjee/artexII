package intercept

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/internal/toolguard"
)

// customDefinition is the part of a custom tool's exec spec that will run.
type customDefinition struct {
	Kind     string `json:"kind"`
	Command  string `json:"command,omitempty"`
	Code     string `json:"code,omitempty"`
	Rendered string `json:"rendered_command,omitempty"`

	// HTTP tools.
	Method            string            `json:"method,omitempty"`
	URL               string            `json:"url,omitempty"`
	Body              string            `json:"body,omitempty"`
	Headers           map[string]string `json:"headers,omitempty"`
	Proxy             string            `json:"proxy,omitempty"`
	UseRecordingProxy *bool             `json:"use_recording_proxy,omitempty"`
}

// renderHTTP fills in the request as the server's runHTTPTool will: run as it
// is sent, shown with configured credentials masked.
func renderHTTP(run, shown *customDefinition, exec []byte, params map[string]any) error {
	var spec struct {
		Method            string            `json:"method"`
		URL               string            `json:"url"`
		Body              string            `json:"body"`
		Headers           map[string]string `json:"headers"`
		Proxy             string            `json:"proxy"`
		UseRecordingProxy bool              `json:"use_recording_proxy"`
	}
	if err := json.Unmarshal(exec, &spec); err != nil {
		return err
	}
	values := make(map[string]string, len(params))
	for name, v := range params {
		values[name] = toolguard.ParamText(v)
	}
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = "GET"
	}
	// The first call refuses what the executor refuses. The second shows the same
	// request with the credentials of the templates masked; parameters stay.
	request := toolguard.HTTPRequest{URL: spec.URL, Body: spec.Body, Headers: spec.Headers}
	sent, err := toolguard.RenderHTTP(request, params)
	if err != nil {
		return err
	}
	request.URL, request.Body = maskCredentials(spec.URL), maskCredentials(spec.Body)
	masked, err := toolguard.RenderHTTP(request, params)
	if err != nil {
		return err
	}
	headers := make(map[string]string, len(spec.Headers))
	for name, template := range spec.Headers {
		headers[name] = maskHeader(name, template, values)
	}
	// The executor takes the proxy as configured, without placeholders.
	proxy := strings.TrimSpace(spec.Proxy)
	run.Method, run.URL, run.Body, run.Headers, run.Proxy = method, sent.URL, sent.Body, sent.Headers, proxy
	shown.Method, shown.URL, shown.Body, shown.Headers, shown.Proxy = method, masked.URL, masked.Body, headers, maskUserinfo(proxy)
	run.UseRecordingProxy, shown.UseRecordingProxy = &spec.UseRecordingProxy, &spec.UseRecordingProxy
	return nil
}

var (
	credentialHeader = regexp.MustCompile(`(?i)auth|cookie|token|secret|passw|session|credential|api[-_]?key|[-_]key$|^key$`)
	authScheme       = regexp.MustCompile(`(?i)^(bearer|basic|token|apikey|digest)$`)
	schemeValue      = regexp.MustCompile(`(?i)\b(bearer|basic)(\s+)[^\s,;]+`)
	nonSpace         = regexp.MustCompile(`\S+`)
)

// maskHeader masks the credentials written in a header template and then fills
// in the parameters, so the approver still sees where each one lands.
func maskHeader(name, template string, values map[string]string) string {
	var holes []string
	for param := range values {
		holes = append(holes, regexp.QuoteMeta("{"+param+"}"))
	}
	slices.Sort(holes)
	var at [][]int
	if len(holes) > 0 {
		at = regexp.MustCompile(strings.Join(holes, "|")).FindAllStringIndex(template, -1)
	}
	var masked strings.Builder
	last := 0
	for _, hole := range append(at, []int{len(template), len(template)}) {
		masked.WriteString(maskLiteral(name, template[last:hole[0]], last > 0))
		masked.WriteString(template[hole[0]:hole[1]])
		last = hole[1]
	}
	return toolguard.ExpandPlaceholders(masked.String(), values)
}

// maskLiteral masks configured text of the header called name. afterValue says
// that a parameter comes right before it.
func maskLiteral(name, text string, afterValue bool) string {
	if !credentialHeader.MatchString(name) {
		return schemeValue.ReplaceAllString(text, "${1}${2}***")
	}
	if !strings.Contains(strings.ToLower(name), "cookie") {
		return nonSpace.ReplaceAllStringFunc(text, func(word string) string {
			if authScheme.MatchString(word) {
				return word
			}
			return "***"
		})
	}
	// Keep cookie names, which show what each value is for.
	pairs := strings.Split(text, ";")
	for i, pair := range pairs {
		trimmed := strings.TrimSpace(pair)
		if trimmed == "" {
			continue
		}
		cookie, value, isPair := strings.Cut(trimmed, "=")
		switch {
		case !isPair || i == 0 && afterValue:
			trimmed = "***"
		case value != "":
			trimmed = cookie + "=***"
		}
		pairs[i] = pair[:len(pair)-len(strings.TrimLeft(pair, " \t"))] + trimmed
	}
	return strings.Join(pairs, ";")
}

// maskUserinfo hides the user and password of a proxy address, including one
// that does not parse or has no scheme.
func maskUserinfo(address string) string {
	at := strings.LastIndex(address, "@")
	if at < 0 {
		return address
	}
	start := 0
	if i := strings.Index(address, "://"); i >= 0 && i+3 <= at {
		start = i + 3
	}
	return address[:start] + "***" + address[at:]
}

// maskHTTPCall shows the request of an active HTTP tool with credentials masked.
// The fields are those the tools read.
func maskHTTPCall(input []byte) ([]byte, error) {
	var call struct {
		URL         string            `json:"url"`
		Method      string            `json:"method,omitempty"`
		Headers     map[string]string `json:"headers,omitempty"`
		Body        string            `json:"body,omitempty"`
		Concurrency int               `json:"concurrency,omitempty"`
	}
	if err := json.Unmarshal(input, &call); err != nil {
		return nil, err
	}
	call.URL, call.Body = maskCredentials(call.URL), maskCredentials(call.Body)
	for name, value := range call.Headers {
		call.Headers[name] = maskHeader(name, value, nil)
	}
	return json.Marshal(call)
}

// ReviewArguments returns a call as rules read it, exactly as it will run, and
// as the judge and the approver see it, with credentials masked. For a custom
// tool both hold the definition together with the parameters it will run with.
// Execution is not affected. An error means the call cannot be reviewed; a
// *toolguard.RefusedError also means it would be refused at execution.
func (i *Interceptor) ReviewArguments(name string, input []byte) (match, shown []byte, err error) {
	if strings.HasPrefix(name, "mcp__") || !customToolKey.MatchString(name) {
		return input, input, nil
	}
	if activeHTTPTools[name] {
		if shown, err = maskHTTPCall(input); err != nil {
			return nil, nil, fmt.Errorf("arguments of %s: %w", name, err)
		}
		return input, shown, nil
	}
	t, err := i.db.GetTool(name)
	if err != nil {
		return nil, nil, err
	}
	if t == nil || t.System || (t.Kind != "command" && t.Kind != "script" && t.Kind != "http") {
		return input, maskDefinitionCall(name, input), nil
	}
	// Only these fields are taken as written: request settings hold credentials
	// and reach the review through renderHTTP alone.
	var spec struct {
		Command string `json:"command"`
		Code    string `json:"code"`
	}
	if err := json.Unmarshal(t.Exec, &spec); err != nil {
		return nil, nil, fmt.Errorf("exec spec of %s: %w", name, err)
	}
	params, err := effectiveParams(t.Schema, input)
	if err != nil {
		return nil, nil, fmt.Errorf("arguments of %s: %w", name, err)
	}
	run := customDefinition{Kind: t.Kind, Command: spec.Command, Code: spec.Code}
	masked := run
	masked.Command, masked.Code = maskCode(spec.Command), maskCode(spec.Code)
	if t.Kind == "command" {
		// The same call the executor makes, so both render or both refuse.
		if run.Rendered, err = toolguard.RenderCommand(spec.Command, params); err != nil {
			return nil, nil, err
		}
		masked.Rendered = maskCode(run.Rendered)
	}
	if t.Kind == "http" {
		if err := renderHTTP(&run, &masked, t.Exec, params); err != nil {
			return nil, nil, fmt.Errorf("exec spec of %s: %w", name, err)
		}
	}
	if match, err = json.Marshal(map[string]any{"custom_tool": run, "params": params}); err != nil {
		return nil, nil, err
	}
	shown, err = json.Marshal(map[string]any{"custom_tool": masked, "params": params})
	return match, shown, err
}

// effectiveParams mirrors the default injection of agent.DecorateTool, which
// runs after the gate: a scalar schema default fills a parameter that is
// missing, null or "".
func effectiveParams(schema, input []byte) (map[string]any, error) {
	var params map[string]any
	if len(input) > 0 {
		if err := json.Unmarshal(input, &params); err != nil {
			return nil, err
		}
	}
	if params == nil {
		params = map[string]any{}
	}
	var doc struct {
		Properties map[string]any `json:"properties"`
	}
	_ = json.Unmarshal(schema, &doc) // no readable schema means no defaults
	for name, raw := range doc.Properties {
		p, _ := raw.(map[string]any)
		switch p["type"] {
		case "string", "integer", "number", "boolean":
		default:
			continue
		}
		if cur := params[name]; p["default"] != nil && (cur == nil || cur == "") {
			params[name] = p["default"]
		}
	}
	return params, nil
}
