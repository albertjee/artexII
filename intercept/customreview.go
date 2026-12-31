package intercept

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/internal/toolguard"
)

// customDefinition is the part of a custom tool's exec spec that will run.
type customDefinition struct {
	Kind     string `json:"kind"`
	Command  string `json:"command,omitempty"`
	Code     string `json:"code,omitempty"`
	Rendered string `json:"rendered_command,omitempty"`
}

// ReviewArguments returns what rules, the judge and the approver see for a call.
// For a custom command or script tool that is the definition together with the
// parameters it will run with; every other call is returned unchanged. Execution
// is not affected. An error means the call cannot be reviewed.
func (i *Interceptor) ReviewArguments(name string, input []byte) ([]byte, error) {
	if strings.HasPrefix(name, "mcp__") || !customToolKey.MatchString(name) {
		return input, nil
	}
	t, err := i.db.GetTool(name)
	if err != nil {
		return nil, err
	}
	if t == nil || t.System || (t.Kind != "command" && t.Kind != "script") {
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
		def.Rendered = renderCommand(def.Command, params)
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

// renderCommand mirrors the server's renderTemplate with shell quoting; a server
// test holds the two together.
func renderCommand(template string, params map[string]any) string {
	values := make(map[string]string, len(params))
	for name, v := range params {
		values[name] = toolguard.QuoteArg(paramText(v))
	}
	return toolguard.ExpandPlaceholders(template, values)
}

func paramText(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return fmt.Sprintf("%g", x)
	}
	b, _ := json.Marshal(v)
	return string(b)
}
