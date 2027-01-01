// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [Built-in] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/toolguard"
	"github.com/Autumn-27/norma/hook"
	"github.com/Autumn-27/norma/tool"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules
	taint       *Taint                 // tracks untrusted-content prompt-injection taint per task/session
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{
		attrib:      map[string]int{},
		interceptor: ic,
		taint:       NewTaint(15*time.Minute, 128),
	}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Taint returns the untrusted-content taint tracker attached to this Guard.
func (g *Guard) Taint() *Taint { return g.taint }

func taintKey(ctx context.Context) string {
	if tid := intercept.TaskIDFromContext(ctx); tid != "" {
		return "task:" + tid
	}
	if cid := intercept.ConvIDFromContext(ctx); cid > 0 {
		return "conv:" + strconv.FormatInt(cid, 10)
	}
	return "default"
}

// taintRuleName labels the approval that a prompt-injection signal asks for.
const taintRuleName = "Untrusted content taint guard"

// isUntrustedOutputTool reports whether a tool's result can carry text written
// by a target or a third party.
func (g *Guard) isUntrustedOutputTool(name string) bool {
	switch name {
	case "Bash", "Monitor", "shell_open", "shell_send", "shell_read", "TaskOutput", "Read", "Grep",
		"WebFetch", "web_search", "deepseek_search", "deepseek_fetch", "traffic_get", "traffic_blob":
		return true
	}
	return strings.HasPrefix(name, "mcp__") || g.needsVerdict(name)
}

// isTaintEscalatedTool reports whether a call needs a person while the task is
// tainted: everything that never runs on its own, and file writes.
func (g *Guard) isTaintEscalatedTool(name string) bool {
	switch name {
	case "Write", "Edit", "MultiEdit":
		return true
	}
	return g.needsVerdict(name)
}

// needsVerdict covers command, custom, MCP, platform-change and active HTTP tools.
func (g *Guard) needsVerdict(name string) bool {
	if g.interceptor == nil {
		return false
	}
	_, held := g.interceptor.HoldUnjudged(name)
	return held
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// Extract the shell-command surface for the audit log: Bash + the interactive-shell
	// tools (shell_open's command, shell_send's text). Destructive/exfil gating is no
	// longer hard-coded here — it now lives in the DB intercept rules, evaluated by
	// applyIntercept below. Other tools record an empty command.
	call := unwrapDeferred(ev)
	var cmd string
	switch call.ToolName {
	case "Bash", "shell_open", "Monitor":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(call.Input, &in)
		cmd = in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(call.Input, &in)
		cmd = in.Text
	}
	g.record(call.ToolName, "allow", "", cmd)
	return g.applyIntercept(ctx, ev)
}

// unwrapDeferred returns the call that ExecuteExtraTool will actually run. The
// SDK invokes a deferred tool directly, without a second PreToolUse, so the gate
// has to evaluate the inner name and parameters.
func unwrapDeferred(ev hook.Event) hook.Event {
	for ev.ToolName == tool.ExecuteExtraToolName {
		var in struct {
			ToolName string          `json:"tool_name"`
			Params   json.RawMessage `json:"params"`
		}
		if json.Unmarshal(ev.Input, &in) != nil || in.ToolName == "" {
			break // the SDK rejects the same input before running anything
		}
		ev.ToolName, ev.Input = in.ToolName, in.Params
		if len(ev.Input) == 0 {
			ev.Input = json.RawMessage("{}")
		}
	}
	return ev
}

// decide evaluates the rules, then the prompt-injection taint of the task, then
// the model judge, then the human-approval fallback for command, MCP and custom
// HTTP tools. false means the call may run unreviewed.
func (g *Guard) decide(ctx context.Context, name string, input, shown []byte) (intercept.Decision, bool) {
	if dec, ok := g.interceptor.Match(name, input); ok {
		return dec, true
	}
	if g.isTaintEscalatedTool(name) {
		if active, reason := g.taint.Active(taintKey(ctx)); active {
			return intercept.Decision{
				RuleName:       taintRuleName,
				Action:         "ask",
				Message:        "Suspected prompt injection detected in earlier tool output (" + reason + "); confirm this call is intentional.",
				TimeoutEnabled: true,
				TimeoutSeconds: 300,
				TimeoutAction:  "deny",
			}, true
		}
	}
	if dec, ok := g.interceptor.Judge(ctx, name, shown); ok {
		return dec, true
	}
	return g.interceptor.HoldUnjudged(name)
}

// applyIntercept evaluates user-configured intercept rules against the tool call.
// Rules receive the complete tool input; the fallback judge and the stored
// records receive it with credentials masked.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event) hook.Result {
	if g.interceptor == nil {
		return hook.Result{}
	}
	call := unwrapDeferred(ev)
	if !g.interceptor.IsToolEnabled(call.ToolName) {
		return hook.Result{}
	}
	// Correlate on the event as the SDK traced it; review the call that will run.
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	input, shown, err := g.interceptor.ReviewArguments(call.ToolName, call.Input)
	if err != nil {
		log.Printf("[guard] cannot review %s: %v", call.ToolName, err)
		// A refusal says what to fix; other errors may hold internal details.
		reason := "the tool definition could not be loaded for review"
		if refused := (*toolguard.RefusedError)(nil); errors.As(err, &refused) {
			reason = refused.Error()
		}
		return g.block(call.ToolName, systemBlockMessage(reason), "")
	}
	ev = call
	ev.Input = shown
	dec, matched := g.decide(ctx, ev.ToolName, input, shown)
	if !matched {
		return hook.Result{}
	}
	switch dec.Action {
	case "deny":
		// Observability: a deny hit does not block on approval; record a denied row directly (visible on the history / task intercept pages).
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed")
		return hook.Result{}
	case "ask":
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("work was cancelled; platform security control blocked execution"), "")
		}
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("human approval was not granted (user rejected or approval timed out)"), "")
		}
		if dec.RuleID == 0 && dec.RuleName == taintRuleName {
			g.taint.Clear(taintKey(ctx))
		}
		return hook.Result{}
	}
	return hook.Result{}
}

// systemBlockMessage frames an intercept block as an ARTEX platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("this tool is prohibited" / "user rejected") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "[ARTEX platform control - not a target defense] This call was blocked by the platform." +
		" Reason: " + reason + ". This operation is prohibited."
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse performs two passive checks:
//  1. Observer failure-attribution (G5): classifies Bash results into blocked/error/ok.
//  2. Untrusted-content prompt-injection scan: taints the task/session when tool
//     output contains agent-directed prompt-injection instructions.
func (g *Guard) postToolUse(ctx context.Context, ev hook.Event) hook.Result {
	ev = unwrapDeferred(ev)
	if g.isUntrustedOutputTool(ev.ToolName) && len(ev.Result) > 0 {
		if assessment := ScanUntrustedJSON(ev.Result); assessment.Suspicious {
			g.taint.Mark(taintKey(ctx), assessment.Reason)
			g.record(ev.ToolName, "taint", assessment.Reason, "")
		}
	}
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
