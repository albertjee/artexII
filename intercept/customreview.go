package intercept

import (
	"encoding/json"
	"fmt"
	"maps"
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

	// HTTP tools. Header values stay out: they usually hold configured keys.
	Method      string   `json:"method,omitempty"`
	URL         string   `json:"url,omitempty"`
	Body        string   `json:"body,omitempty"`
	HeaderNames []string `json:"header_names,omitempty"`
}

// renderHTTP fills in the request as the server's runHTTPTool will.
func (d *customDefinition) renderHTTP(exec []byte, params map[string]any) error {
	var spec struct {
		Headers map[string]string `json:"headers"`
	}
	if err := json.Unmarshal(exec, &spec); err != nil {
		return err
	}
	values := make(map[string]string, len(params))
	for name, v := range params {
		values[name] = toolguard.ParamText(v)
	}
	d.Method = strings.ToUpper(strings.TrimSpace(d.Method))
	if d.Method == "" {
		d.Method = "GET"
	}
	d.URL = toolguard.ExpandPlaceholders(d.URL, values)
	d.Body = toolguard.ExpandPlaceholders(d.Body, values)
	d.HeaderNames = slices.Sorted(maps.Keys(spec.Headers))
	return nil
}

// ReviewArguments returns what rules, the judge and the approver see for a call.
// For a custom tool that is the definition together with the parameters it will
// run with; every other call is returned unchanged. Execution
// is not affected. An error means the call cannot be reviewed; a
// *toolguard.RefusedError also means it would be refused at execution.
func (i *Interceptor) ReviewArguments(name string, input []byte) ([]byte, error) {
	if strings.HasPrefix(name, "mcp__") || !customToolKey.MatchString(name) {
		return input, nil
	}
	t, err := i.db.GetTool(name)
	if err != nil {
		return nil, err
	}
	if t == nil || t.System || (t.Kind != "command" && t.Kind != "script" && t.Kind != "http") {
		return input, nil
	}
	var def customDefinition
	if err := json.Unmarshal(t.Exec, &def); err != nil {
		return nil, fmt.Errorf("exec spec of %s: %w", name, err)
	}
	params, err := effectiveParams(t.Schema, input)
	if err != nil {
		return nil, fmt.Errorf("arguments of %s: %w", name, err)
	}
	def.Kind, def.Rendered = t.Kind, ""
	if t.Kind == "command" {
		// The same call the executor makes, so both render or both refuse.
		if def.Rendered, err = toolguard.RenderCommand(def.Command, params); err != nil {
			return nil, err
		}
	}
	if t.Kind == "http" {
		if err := def.renderHTTP(t.Exec, params); err != nil {
			return nil, fmt.Errorf("exec spec of %s: %w", name, err)
		}
	}
	return json.Marshal(map[string]any{"custom_tool": def, "params": params})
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
