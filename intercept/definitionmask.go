package intercept

import (
	"encoding/json"
	"regexp"

	"github.com/Autumn-27/norma/tool"
)

var placeholderHole = regexp.MustCompile(`\{\w+\}`)

// definitionFields are the parts of an exec spec and how each one is masked.
var definitionFields = map[string]func(string) string{
	"command": maskCode,
	"code":    maskCode,
	"url":     maskCredentials,
	"body":    maskCredentials,
	"proxy":   maskUserinfo,
}

// maskDefinitionCall masks the credentials in a call that writes a custom tool's
// definition, the way that definition is masked when it runs. Other calls are
// returned unchanged.
func maskDefinitionCall(name string, input []byte) []byte {
	var doc map[string]any
	if json.Unmarshal(input, &doc) != nil {
		return input
	}
	params := doc
	for name == tool.ExecuteExtraToolName && params != nil {
		name, _ = params["tool_name"].(string)
		params, _ = params["params"].(map[string]any)
	}
	if name != "create_custom_tool" && name != "update_custom_tool" {
		return input
	}
	maskExec(params)
	maskDefaults(params["schema"])
	out, err := json.Marshal(doc)
	if err != nil {
		return input
	}
	return out
}

func maskString(m map[string]any, key string, mask func(string) string) {
	if s, ok := m[key].(string); ok {
		m[key] = mask(s)
	}
}

func maskExec(params map[string]any) {
	if text, ok := params["exec"].(string); ok { // a spec sent as text
		var spec map[string]any
		if json.Unmarshal([]byte(text), &spec) == nil {
			params["exec"] = spec
		} else {
			params["exec"] = maskCode(text)
		}
	}
	exec, _ := params["exec"].(map[string]any)
	for key, mask := range definitionFields {
		maskString(exec, key, mask)
	}
	headers, _ := exec["headers"].(map[string]any)
	for name, v := range headers {
		if template, ok := v.(string); ok {
			// Every placeholder stays as written.
			holes := map[string]string{}
			for _, hole := range placeholderHole.FindAllString(template, -1) {
				holes[hole[1:len(hole)-1]] = hole
			}
			headers[name] = maskHeader(name, template, holes)
		}
	}
}

func maskDefaults(schema any) {
	doc, _ := schema.(map[string]any)
	properties, _ := doc["properties"].(map[string]any)
	for name, raw := range properties {
		p, _ := raw.(map[string]any)
		maskString(p, "default", func(v string) string {
			if credentialHeader.MatchString(name) && looksRandom(v) {
				return "***"
			}
			return maskCode(v)
		})
	}
}
