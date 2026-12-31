package db

import "strings"

// Portable copies preserve table and row identities while removing runtime
// credentials before COPY writes any exported data.
func portableCopySQL(table BackupTable) string {
	columns := make([]string, len(table.Columns))
	where := ""
	var replace map[string]string
	switch table.Name {
	case "settings":
		where = ` WHERE key !~* '(^auth[.]|password|secret|token|api_key|credential|^global_proxy$|^proxy_pool_entries$|^web_search_proxy$)'`
	case "llm_profiles":
		replace = map[string]string{"api_key": "NULL", "api_key_hint": "NULL", "base_url": "NULL", "proxy": "NULL"}
	case "companies", "assets":
		replace = map[string]string{"auth": "'{}'::jsonb[]"}
	case "mcp_servers":
		replace = map[string]string{"env": "'{}'::jsonb", "args": "'[]'::jsonb", "url": "NULL", "command": "NULL", "enabled": "false"}
	case "notification_channels":
		replace = map[string]string{"config": "'{}'::jsonb", "enabled": "false"}
	case "api_tokens", "api_token_tasks":
		where = " WHERE false"
	}
	for i, name := range table.Columns {
		columns[i] = ident(name)
		if clean, ok := replace[name]; ok {
			columns[i] = clean
		}
	}
	return "COPY (SELECT " + strings.Join(columns, ", ") + " FROM " + ident(table.Name) + where + ") TO STDOUT"
}
