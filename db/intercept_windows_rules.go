package db

import (
	"fmt"
	"strings"
)

// Command rules for a Windows host. The other built-in sets are written for Unix
// shells; on Windows the agent runs PowerShell, and cmd.exe through it.
//
// A rule is tried against the raw JSON of the tool input and against each decoded
// string (see intercept.ruleMatches). In the raw form a line break is the two
// characters \n, so winStart accepts that before a command, and winRest stops
// there, unless a backtick continues the line. A Windows path such as C:\new stops winRest in the decoded form
// only; the raw form, where it reads C:\\new, still matches.
//
// What the rules do not see: a delete fed by a pipe from a recursive listing
// (Get-ChildItem -Recurse | Remove-Item), a command assembled from variables,
// and a script file that is run by name.
const (
	// winStart is what may stand before a command name. It leaves out flags
	// (--rm, -format), URL paths (/del) and variables ($ri).
	winStart = `(?i)(?:^|[^\w.$/-]|\\[nrt])`

	// winRest is commandRest carried over PowerShell's backtick line
	// continuation, in the decoded and the raw form.
	winRest = `(?:` + commandRest + "\x60" + `(?:\r?\n|(?:\\r)?\\n))*` + commandRest

	// switchEnd follows a cmd.exe switch or a PowerShell parameter.
	switchEnd = `(?:$|[\s/:;&|"')}]|\\[nr"])`

	// -Recurse and every prefix PowerShell accepts for it.
	recurseFlag = `-r(?:e(?:c(?:u(?:r(?:se?)?)?)?)?)?\b`

	// -e, -ec, and -EncodedCommand with every prefix from -en up.
	encodedFlag = `[-/]e(?:c|n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:nd?)?)?)?)?)?)?)?)?)?)?)?)?`

	recursiveDeletePattern = winStart + `(?:` +
		`(?:Remove-Item|ri|rm|del|erase|rd|rmdir)(?:\.exe)?\b` + winRest + `\s` + recurseFlag +
		`|(?:del|erase|rd|rmdir)\b(?:` + winRest + `(?:\s|/[a-z]))?/s` + switchEnd + `)`

	diskWipePattern = winStart + `(?:Format-Volume\b|Clear-Disk\b|Remove-Partition\b|diskpart\b` +
		`|format(?:\.com|\.exe)?\s+(?:/\S+\s+)*[a-z]:(?:$|[\s\\/"';&|)}]))`

	registryDeletePattern = winStart + `(?:reg(?:\.exe)?\s+delete\b` +
		`|(?:Remove-Item(?:Property)?|rp|ri|rm|del|erase|rd|rmdir)\b` + winRest +
		`(?:\\?["'])?(?:HKLM:|HKCU:|Registry::))`

	backupDeletePattern = winStart + `(?:vssadmin(?:\.exe)?\s+delete\s+shadows\b` +
		`|wmic(?:\.exe)?\b` + winRest + `\bshadowcopy\b` + winRest + `\bdelete\b` +
		`|wbadmin(?:\.exe)?\s+delete\b` +
		`|Win32_ShadowCopy\b[^;\n]*(?:\.Delete\(|Remove-(?:CimInstance|WmiObject)\b))`

	// The v1 "Shutdown / reboot" rule is case-sensitive, so shutdown.exe is matched
	// here too, and only with a switch that stops or restarts the machine.
	powerCmdletPattern = winStart + `(?:(?:Stop|Restart)-Computer\b` +
		`|shutdown(?:\.exe)?\b` + winRest + `\s[-/](?:s|r|sg|g|p|h)` + switchEnd + `)`

	accountChangePattern = winStart + `(?:` +
		`net1?(?:\.exe)?\s+(?:user|localgroup|group)\b` + winRest + `\s/(?:add|del|delete)\b` +
		`|(?:New|Remove|Set|Rename|Enable|Disable)-LocalUser\b` +
		`|(?:New|Remove|Set|Rename)-LocalGroup\b` +
		`|(?:Add|Remove)-LocalGroupMember\b)`

	serviceChangePattern = winStart + `(?:` +
		`sc(?:\.exe)?\s+(?:\\+[\w.-]+\s+)?(?:delete|create|config|stop)\s` +
		`|net1?(?:\.exe)?\s+stop\s` +
		`|(?:Stop|Restart|Remove|New|Set)-Service\b)`

	firewallChangePattern = winStart + `(?:` +
		`netsh(?:\.exe)?\b` + winRest + `\s(?:advfirewall|firewall)\b` +
		`|Set-NetFirewallProfile\b` +
		`|(?:New|Remove|Enable|Disable|Set)-NetFirewallRule\b)`

	encodedCommandPattern = winStart + `(?:powershell|pwsh)\b(?:\.exe)?(?:\\?["'])?` +
		winRest + `\s` + encodedFlag + switchEnd
)

// commandToolsSuffix ends the name of a rule limited to command tools.
const commandToolsSuffix = " (command tools)"

var windowsInterceptRules = []interceptSeedRule{
	windowsRule("deny", "Recursive delete", recursiveDeletePattern,
		"Recursive deletion (-Recurse or /s) is prohibited on the Windows host."),
	windowsRule("deny", "Disk format or wipe", diskWipePattern,
		"Formatting, partitioning or clearing a disk or volume is prohibited."),
	windowsRule("deny", "Registry delete", registryDeletePattern,
		"Deleting registry keys or values is prohibited."),
	windowsRule("deny", "Shadow copy or backup delete", backupDeletePattern,
		"Deleting shadow copies or backups is prohibited."),
	windowsRule("deny", "Stop or restart computer", powerCmdletPattern,
		"Shutting down or restarting the host is prohibited."),
	windowsRule("ask", "Account or group change", accountChangePattern,
		"Changing local or domain accounts and groups needs operator approval."),
	windowsRule("ask", "Service change", serviceChangePattern,
		"Creating, changing, stopping or deleting a service needs operator approval."),
	windowsRule("ask", "Firewall change", firewallChangePattern,
		"Firewall commands need operator approval."),
	windowsRule("ask", "Encoded PowerShell command", encodedCommandPattern,
		"An encoded PowerShell command hides what it runs and needs operator approval."),
}

// windowsRule builds a tool_input regex rule. A denial outranks an approval
// request, as in the other built-in sets. Both apply to command tools only, so
// that writing or searching for a command's text is neither denied nor held.
func windowsRule(action, name, pattern, message string) interceptSeedRule {
	rule := interceptSeedRule{
		// The suffix is the only sign of the scope on the rules page.
		name: "[Built-in] Windows: " + name + commandToolsSuffix, target: "tool_input", typ: "regex",
		pattern: pattern, action: action, message: message, priority: 100, commandOnly: true,
	}
	if action == "ask" {
		rule.priority = 70
	}
	return rule
}

// seedWindowsInterceptRules adds the Windows rules once, under their own flag,
// so existing installs get them and a rule the operator edited or deleted is not
// overwritten or brought back.
func (d *DB) seedWindowsInterceptRules() error {
	// First, so that a partly seeded database is renamed and not given a second copy.
	if err := d.limitWindowsAskRules(); err != nil {
		return err
	}
	return d.seedToolRules("intercept_default_rules_windows_v1", windowsInterceptRules)
}

// limitWindowsAskRules limits the approval rules of an earlier seed to command
// tools, once. Only a row whose name, pattern and action are still as shipped is
// changed.
func (d *DB) limitWindowsAskRules() error {
	const flag = "intercept_windows_ask_command_only_v1"
	v, _, err := d.GetSetting(flag)
	if err != nil || v == "done" {
		return err
	}
	for _, r := range windowsInterceptRules {
		if r.action != "ask" {
			continue
		}
		if _, err := d.Exec(`
UPDATE intercept_rules SET name = $1, command_only = true
WHERE name = $2 AND pattern = $3 AND action = 'ask'
  AND NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.name, strings.TrimSuffix(r.name, commandToolsSuffix), r.pattern); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting(flag, "done")
}
