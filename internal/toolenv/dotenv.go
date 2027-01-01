package toolenv

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
)

// SecretNames are ARTEX's own database and model credentials, including the ones
// the container deployment keeps in its env file. They are refused by name, and
// their environment values are refused under any name.
var SecretNames = []string{
	"ARTEX_PG_DSN", "ARTEX_TEST_ADMIN_DSN", "POSTGRES_PASSWORD", "PGPASSWORD", "PGSSLPASSWORD",
	"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "OPENAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY",
	"ARTEX_LLM_PROXY", "ARTEX_SETUP_TOKEN",
}

// reservedNames are decided by ARTEX: it sets the temp directory for each run,
// and its approval gate resolves commands and modules with the server's own
// environment, which a tools-only value would not change. Upper case only.
var reservedNames = []string{
	"TMPDIR", "TEMP", "TMP", "GOTMPDIR",
	// Which program a command name runs, and where the profile is.
	"PATH", "PATHEXT", "COMSPEC", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "NODEFAULTCURRENTDIRECTORYINEXEPATH",
	"HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA",
	"PROGRAMDATA", "ALLUSERSPROFILE", "PROGRAMFILES", "PROGRAMW6432", "CDPATH", "IFS", "GIT_EXEC_PATH",
	// Where modules come from, and code a shell, loader or runtime runs first.
	"PSMODULEPATH", "PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE", "PYTHONSAFEPATH", "PYTHONSTARTUP",
	"PYTHONEXECUTABLE", "PYTHONPLATLIBDIR", "PYTHONCASEOK", "PYTHONWARNINGS", "NODE_OPTIONS", "NODE_PATH",
	"PERL5LIB", "PERL5OPT", "RUBYLIB", "RUBYOPT", "CLASSPATH", "BASH_ENV", "SHELLOPTS", "BASHOPTS",
	"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
}

var percentEscape = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Secrets shorter than this are matched only as a whole value, so that a short
// password does not rule out every value that happens to contain it.
const minSubstringSecret = 8

// vars is written once during startup, before anything launches a tool.
var vars []string

// Vars returns the "NAME=value" entries for tool subprocesses, as a new slice
// that the caller may append to; nil when there are none.
func Vars() []string { return slices.Clone(vars) }

// Load replaces the tool variables with those in the file at path. A missing file
// means none. Entries that are malformed, reserved or carry one of the secrets
// are left out and described in refused, by name or line number only.
func Load(path string, secrets []string) (refused []string, err error) {
	vars = nil
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	// A NUL in the environment would stop every tool from starting.
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("not a UTF-8 text file (save it as UTF-8)")
	}
	values := map[string]string{}
	for number, line := range strings.Split(string(data), "\n") {
		name, value, ok := parseLine(line)
		switch {
		case !ok:
			refused = append(refused, fmt.Sprintf("line %d (not NAME=value)", number+1))
		case name != "":
			values[name] = value
		}
	}
	for name, value := range values {
		switch upper := strings.ToUpper(name); {
		case slices.Contains(SecretNames, upper) || leaks(value, secrets):
			refused = append(refused, name+" (ARTEX secret)")
		case slices.Contains(reservedNames, upper):
			refused = append(refused, name+" (reserved by ARTEX)")
		default:
			vars = append(vars, name+"="+value)
		}
	}
	slices.Sort(vars)
	slices.Sort(refused)
	return refused, nil
}

// parseLine reads one .env line. Quoted values are taken literally; an unquoted
// value ends at a "#" that follows a space. Blank and comment lines give an empty
// name.
func parseLine(line string) (name, value string, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return "", "", true
	}
	if rest, found := strings.CutPrefix(line, "export "); found {
		line = strings.TrimSpace(rest)
	}
	name, value, found := strings.Cut(line, "=")
	name = strings.TrimSpace(name)
	if !found || !envName.MatchString(name) {
		return "", "", false
	}
	if trimmed := strings.TrimSpace(value); trimmed != "" && (trimmed[0] == '"' || trimmed[0] == '\'') {
		quoted, after, closed := strings.Cut(trimmed[1:], trimmed[:1])
		after = strings.TrimSpace(after)
		if !closed || (after != "" && after[0] != '#') {
			return "", "", false
		}
		return name, quoted, true
	}
	for i := 1; i < len(value); i++ {
		if value[i] == '#' && (value[i-1] == ' ' || value[i-1] == '\t') {
			value = value[:i]
			break
		}
	}
	return name, strings.TrimSpace(value), true
}

// leaks reports whether value is, or carries, one of the secrets.
func leaks(value string, secrets []string) bool {
	var password string
	if u, err := url.Parse(value); err == nil && u.User != nil {
		password, _ = u.User.Password()
	}
	// The encoded forms below use upper-case hex; accept either case.
	upperEscapes := percentEscape.ReplaceAllStringFunc(value, strings.ToUpper)
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		if value == secret || password == secret {
			return true
		}
		if len(secret) < minSubstringSecret {
			continue
		}
		userinfo := strings.TrimPrefix(url.UserPassword("", secret).String(), ":")
		for _, form := range []string{secret, url.QueryEscape(secret), url.PathEscape(secret), userinfo} {
			if strings.Contains(value, form) || strings.Contains(upperEscapes, form) {
				return true
			}
		}
	}
	return false
}
