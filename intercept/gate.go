package intercept

import (
	"regexp"
	"strings"
)

// customToolKey is the shape of a user-defined tool key (server reAgentKey).
var customToolKey = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// customKind returns the kind of a user-defined tool, or "" for any other name.
// It reads the table on every call, so a tool created a moment ago is seen. A
// failed lookup counts as a command tool: an error must not open the gate.
func (i *Interceptor) customKind(name string) string {
	t, err := i.db.GetTool(name)
	if err != nil {
		if customToolKey.MatchString(name) {
			return "command"
		}
		return ""
	}
	if t == nil || t.System {
		return ""
	}
	return t.Kind
}

// isCommandTool reports whether the tool runs a command or script on the host.
func (i *Interceptor) isCommandTool(name string) bool {
	switch name {
	case "Bash", "shell_open", "shell_send", "Monitor":
		return true
	}
	kind := i.customKind(name)
	return kind == "command" || kind == "script"
}

// isExternalTool reports whether the tool is user-defined or served over MCP.
func (i *Interceptor) isExternalTool(name string) bool {
	return strings.HasPrefix(name, "mcp__") || i.customKind(name) != ""
}

// platformChanges outlive the session: servers and tools (an enabled MCP server is
// launched at the next start), skills other agents load, and hard deletes from the
// shared asset library. A rule or a person decides them.
var platformChanges = map[string]bool{
	"create_mcp": true, "update_mcp": true,
	"create_custom_tool": true, "update_custom_tool": true,
	"create_skill": true, "update_skill_file": true,
	"delete_assets_by_host": true,
}

// activeHTTPTools send their own requests to a target. race_http repeats one that
// can change data. Gated whatever the saved tool list says.
var activeHTTPTools = map[string]bool{"race_http": true, "verify_graphql": true}

// needsVerdict reports whether a call to the tool never runs on its own: it
// needs a rule, a model verdict or a person.
func (i *Interceptor) needsVerdict(name string) bool {
	return platformChanges[name] || activeHTTPTools[name] || i.isCommandTool(name) || i.isExternalTool(name)
}

// judgeApplies resolves the three states of llm_judge_enabled. Unset covers
// command, custom, MCP and active HTTP tools; an unreadable setting covers every gated tool.
func (i *Interceptor) judgeApplies(tool string) bool {
	v, set, err := i.db.GetSetting(settingJudgeEnabled)
	if err != nil {
		return true
	}
	if set {
		return v == "true" || v == "1"
	}
	return i.needsVerdict(tool)
}

// HoldUnjudged returns the human-approval decision for a command, custom, MCP,
// active HTTP or platform change tool that no rule or model verdict covered. It always denies on timeout,
// whatever the judge's own ask settings say. Other tools return false.
func (i *Interceptor) HoldUnjudged(tool string) (Decision, bool) {
	if !i.needsVerdict(tool) {
		return Decision{}, false
	}
	return Decision{
		Action:         "ask",
		Message:        "no intercept rule or model verdict covers this call; human approval is required",
		TimeoutEnabled: true,
		TimeoutSeconds: i.judgeConfig().AskTimeoutSeconds,
		TimeoutAction:  "deny",
	}, true
}
