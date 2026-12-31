package db

import "regexp"

var (
	jwtLikePattern   = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
	bearerTokenRegex = regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]+`)
)

// RedactFindingSecrets strips JWTs and bearer tokens from agent-written finding
// summary and evidence text before it is persisted or broadcast.
func RedactFindingSecrets(s string) string {
	s = jwtLikePattern.ReplaceAllString(s, "[REDACTED_JWT]")
	return bearerTokenRegex.ReplaceAllString(s, "${1}[REDACTED]")
}
