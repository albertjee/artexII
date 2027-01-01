package toolenv

import (
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func load(t *testing.T, content string, secrets ...string) ([]string, []string, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vars = nil })
	refused, err := Load(path, secrets)
	return Vars(), refused, err
}

func TestLoadSyntax(t *testing.T) {
	got, refused, err := load(t, "\ufeff# comment\r\n"+
		"\r\n"+
		"PLAIN=one two\r\n"+
		"  export EXPORTED = spaced \r\n"+
		"DOUBLE=\"a # b\" # trailing\r\n"+
		"SINGLE='C:\\new\\temp'\r\n"+
		"INLINE=value # comment\r\n"+
		"HASH=#abc#def\r\n"+
		"EMPTY= # nothing\r\n"+
		"TWICE=1\r\n"+
		"TWICE=2\r\n")
	if err != nil || len(refused) != 0 {
		t.Fatalf("err=%v refused=%v", err, refused)
	}
	want := []string{
		"DOUBLE=a # b", "EMPTY=", "EXPORTED=spaced", "HASH=#abc#def", "INLINE=value",
		"PLAIN=one two", "SINGLE=C:\\new\\temp", "TWICE=2",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

func TestLoadReportsBadLinesWithoutTheirText(t *testing.T) {
	got, refused, err := load(t, "sk-bare-text\nbad name=zz\nOPEN=\"zz\nJUNK='a' zz\nGOOD=1\n")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"GOOD=1"}) {
		t.Errorf("vars = %q", got)
	}
	report := strings.Join(refused, "; ")
	if len(refused) != 4 || strings.Contains(report, "zz") || strings.Contains(report, "sk-bare-text") {
		t.Errorf("want four reports by line number only, got %q", refused)
	}
}

func TestLoadRefusesSecretsByNameAndByValue(t *testing.T) {
	const key, short = "sk-test/long+secret=value", "artex"
	var content strings.Builder
	for _, name := range SecretNames {
		content.WriteString(strings.ToLower(name) + "=anything\n")
	}
	content.WriteString("COPY=" + key + "\n")
	content.WriteString("HEADER=Bearer " + key + "\n")
	content.WriteString("ESCAPED=https://x/?k=" + url.QueryEscape(key) + "\n")
	content.WriteString("SHORT=" + short + "\n")
	content.WriteString("SHORT_URL=postgres://u:" + short + "@db/x\n")
	content.WriteString("SHORT_INSIDE=/opt/artex/bin\n")

	got, refused, err := load(t, content.String(), key, short, "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"SHORT_INSIDE=/opt/artex/bin"}) {
		t.Errorf("vars = %q", got)
	}
	if len(refused) != len(SecretNames)+5 {
		t.Errorf("refused = %q", refused)
	}
	if strings.Contains(strings.Join(refused, " "), key) {
		t.Error("a refusal message carries the value")
	}
}

// ARTEX sets the temp directory per run, and the approval gate resolves commands
// and Python modules with the server's own search paths.
func TestLoadRefusesNamesARTEXDecides(t *testing.T) {
	got, refused, err := load(t, "TMPDIR=/x\nTemp=/x\nTMP=/x\nGOTMPDIR=/x\nPath=/x\nHOME=/x\n"+
		"PYTHONPATH=/x\nPYTHONHOME=/x\nPYTHONUSERBASE=/x\nPYTHONSAFEPATH=\n")
	if err != nil || len(got) != 0 || len(refused) != 10 {
		t.Errorf("err=%v vars=%q refused=%q", err, got, refused)
	}
}

// These decide which program or module a command gets, or make a shell or
// runtime load code the approval gate never sees.
func TestLoadRefusesNamesThatChangeResolution(t *testing.T) {
	names := []string{
		"PathExt", "ComSpec", "SystemRoot", "SystemDrive", "windir", "PSModulePath",
		"APPDATA", "LOCALAPPDATA", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
		"ProgramData", "ALLUSERSPROFILE", "ProgramFiles", "ProgramW6432",
		"NoDefaultCurrentDirectoryInExePath", "NODE_OPTIONS", "NODE_PATH", "BASH_ENV", "SHELLOPTS",
		"BASHOPTS", "CDPATH", "IFS", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT",
		"DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "GIT_EXEC_PATH", "PERL5LIB", "PERL5OPT",
		"RUBYLIB", "RUBYOPT", "CLASSPATH", "PYTHONSTARTUP", "PYTHONEXECUTABLE",
		"PYTHONPLATLIBDIR", "PYTHONCASEOK", "PYTHONWARNINGS",
	}
	got, refused, err := load(t, strings.Join(names, "=x\n")+"=x\nJAVA_HOME=/j\nGITHUB_TOKEN=t\n")
	if err != nil || !slices.Equal(got, []string{"GITHUB_TOKEN=t", "JAVA_HOME=/j"}) || len(refused) != len(names) {
		t.Errorf("err=%v vars=%q refused=%q", err, got, refused)
	}
}

func TestLoadRefusesPercentEncodedSecretsInEitherCase(t *testing.T) {
	const key = "sk-test/long+secret=value"
	got, refused, err := load(t, "LOWER=https://x/?k=sk-test%2flong%2bsecret%3dvalue\n"+
		"MIXED=https://x/?k=sk-test%2Flong%2bsecret%3dvalue\n"+
		"AFTER_PERCENT=%2"+key+"\n"+
		"OTHER=a%2fb\n", key)
	if err != nil || !slices.Equal(got, []string{"OTHER=a%2fb"}) || len(refused) != 3 {
		t.Errorf("err=%v vars=%q refused=%q", err, got, refused)
	}
}

func TestLoadRejectsBinaryFilesAndIgnoresMissingOnes(t *testing.T) {
	// Windows PowerShell 5 redirection writes UTF-16.
	if got, _, err := load(t, "\xff\xfeA\x00=\x001\x00"); err == nil || got != nil {
		t.Errorf("UTF-16: vars=%q err=%v", got, err)
	}
	if refused, err := Load(filepath.Join(t.TempDir(), "absent"), nil); err != nil || refused != nil || Vars() != nil {
		t.Errorf("missing file: refused=%q err=%v vars=%q", refused, err, Vars())
	}
}

func TestVarsReturnsACopy(t *testing.T) {
	if _, _, err := load(t, "A=1\n"); err != nil {
		t.Fatal(err)
	}
	first := Vars()
	first[0] = "changed"
	if got := Vars(); len(got) != 1 || got[0] != "A=1" {
		t.Errorf("Vars = %q", got)
	}
}
