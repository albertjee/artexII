//go:build windows

package intercept

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsReviewUnquotedDirectoryAndPipeline(t *testing.T) {
	start := t.TempDir()
	directory := t.TempDir()
	if strings.ContainsAny(directory, " \t") {
		t.Skip("the unquoted PowerShell reproduction needs a temporary path without spaces")
	}
	content := "print('expected fixture')\n"
	path := writeWindowsReviewScript(t, directory, "fixture.py", content)
	command := "cd " + directory + "; python fixture.py 2>&1 | Out-File -Encoding utf8 fixture.log; Get-Content fixture.log"
	assertWindowsReviewCapture(t, buildWindowsReview(t, start, "Bash", command), path, content)
}

func TestWindowsReviewLiteralPathForms(t *testing.T) {
	start := t.TempDir()
	directory := filepath.Join(t.TempDir(), "fixture directory")
	child := filepath.Join(directory, "child")
	if err := os.MkdirAll(child, 0o700); err != nil {
		t.Fatal(err)
	}
	brackets := filepath.Join(t.TempDir(), "fixture [literal]")
	if err := os.Mkdir(brackets, 0o700); err != nil {
		t.Fatal(err)
	}
	content := "print('literal fixture')\n"
	path := writeWindowsReviewScript(t, directory, "fixture.py", content)
	bracketPath := writeWindowsReviewScript(t, brackets, "fixture.py", content)
	shortNames := t.TempDir()
	if err := os.Mkdir(filepath.Join(shortNames, "RUNNER~1"), 0o700); err != nil {
		t.Fatal(err)
	}
	shortPath := writeWindowsReviewScript(t, filepath.Join(shortNames, "RUNNER~1"), "fixture.py", content)
	tests := []struct {
		name, tool, cwd, command, want string
	}{
		{"unquoted short name", "Bash", shortNames, "cd RUNNER~1; python fixture.py", shortPath},
		{"single quote", "Bash", start, "cd '" + directory + "'; python fixture.py", path},
		{"double quote and mixed-case alias", "Bash", start, `ChDiR "` + directory + `"; python fixture.py`, path},
		{"forward slash", "Bash", start, `cd "` + filepath.ToSlash(directory) + `"; python fixture.py`, path},
		{"absolute script in Monitor", "Monitor", start, `python "` + path + `"`, path},
		{"dot relative", "Bash", directory, `python .\fixture.py`, path},
		{"parent relative", "Bash", child, `python ..\fixture.py`, path},
		{"brackets in literal parameter", "Bash", start, `Set-Location -LiteralPath "` + brackets + `"; python fixture.py`, bracketPath},
		{"module-qualified location command", "Bash", start, `Microsoft.PowerShell.Management\Set-Location -LiteralPath "` + directory + `"; python fixture.py`, path},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertWindowsReviewCapture(t, buildWindowsReview(t, tt.cwd, tt.tool, tt.command), tt.want, content)
		})
	}
}

func TestWindowsReviewUncertainLocationDiscardsStaleDirectory(t *testing.T) {
	start := t.TempDir()
	destination := t.TempDir()
	decoyContent := "print('old directory decoy')\n"
	decoy := writeWindowsReviewScript(t, start, "fixture.py", decoyContent)
	patternLiteral := filepath.Join(start, "fixture[1]")
	if err := os.Mkdir(patternLiteral, 0o700); err != nil {
		t.Fatal(err)
	}
	patternDecoyContent := "print('literal spelling decoy')\n"
	patternDecoy := writeWindowsReviewScript(t, patternLiteral, "fixture.py", patternDecoyContent)
	wantContent := "print('new directory fixture')\n"
	wantPath := writeWindowsReviewScript(t, destination, "fixture.py", wantContent)
	tests := []struct{ name, change string }{
		{"drive-relative directory", `cd C:relative`},
		{"quoted provider wildcard", `Set-Location -Path 'fixture[1]'`},
		{"unmodeled location stack", `PoP-LoCaTiOn`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			command := tt.change + `; python fixture.py; Set-Location -LiteralPath "` + destination + `"; python fixture.py`
			input := buildWindowsReview(t, start, "Bash", command)
			assertWindowsReviewIncomplete(t, input)
			found := false
			for _, script := range input.Scripts {
				if script.Path == decoy || strings.Contains(script.Content, decoyContent) {
					t.Fatalf("snapshot used the previous working directory: %+v", script)
				}
				if script.Path == patternDecoy || strings.Contains(script.Content, patternDecoyContent) {
					t.Fatalf("snapshot treated a provider pattern as a literal directory: %+v", script)
				}
				// The first script may have changed this one, so it is not complete.
				if script.Path == wantPath && !script.Complete && script.Content == wantContent {
					found = true
				}
			}
			if !found {
				t.Fatalf("snapshot missing after the explicit location change: %+v", input.Scripts)
			}
		})
	}
}

func TestWindowsReviewUnsupportedLexicalForms(t *testing.T) {
	directory := t.TempDir()
	writeWindowsReviewScript(t, directory, "spaced name.py", "print('decoy')\n")
	writeWindowsReviewScript(t, directory, "fixture.py", "print('decoy')\n")
	writeWindowsReviewScript(t, directory, "comma,name.py", "print('decoy')\n")
	writeWindowsReviewScript(t, directory, "“fixture.py”", "print('decoy')\n")
	tests := []struct{ name, command string }{
		{"POSIX escape", `python spaced\ name.py`},
		{"double-quoted trailing backslash", `cd "` + directory + `\"; python fixture.py`},
		{"unquoted wildcard after separator", `python .\*.py`},
		{"unquoted comma in script operand", "python comma,name.py"},
		{"typographic quotes in script operand", "python “fixture.py”"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := buildWindowsReview(t, directory, "Bash", tt.command)
			assertWindowsReviewIncomplete(t, input)
			for _, script := range input.Scripts {
				if script.Complete || script.Content != "" {
					t.Fatalf("an unsupported word was treated as a known file: %+v", script)
				}
			}
		})
	}
}

func TestWindowsReviewDoesNotTreatDataArgumentsAsScriptPaths(t *testing.T) {
	directory := t.TempDir()
	content := "print('argument fixture')\n"
	path := writeWindowsReviewScript(t, directory, "fixture.py", content)
	input := buildWindowsReview(t, directory, "Bash", "curl.exe https://example.test/?q=a,b")
	if input.ScriptCaptureStatus != "not_applicable" || len(input.Scripts) != 0 {
		t.Fatalf("ordinary data arguments produced script evidence: %+v", input.Scripts)
	}
	assertWindowsReviewCapture(t, buildWindowsReview(t, directory, "Bash", "python -W ignore fixture.py --items=a,b --pattern=*.txt"), path, content)
	assertWindowsReviewIncomplete(t, buildWindowsReview(t, directory, "Bash", "python -W $Warnings fixture.py"))
	assertWindowsReviewCapture(t, buildWindowsReview(t, directory, "Bash", "python fixture.py '{\"value\":1}'"), path, content)
	assertWindowsReviewIncomplete(t, buildWindowsReview(t, directory, "Bash", "ForEach-Object { Write-Output 'fixture' }; python fixture.py"))
	assertWindowsReviewIncomplete(t, buildWindowsReview(t, directory, "Bash", "curl.exe --% marker; python fixture.py"))
}

func TestWindowsReviewModuleQualificationDoesNotReadLocalFile(t *testing.T) {
	directory := t.TempDir()
	module := filepath.Join(directory, "FixtureModule")
	if err := os.Mkdir(module, 0o700); err != nil {
		t.Fatal(err)
	}
	writeWindowsReviewScript(t, module, "fixture.ps1", "Write-Output 'local decoy'\n")
	input := buildWindowsReview(t, directory, "Bash", "FixtureModule\\fixture.ps1")
	assertWindowsReviewIncomplete(t, input)
	for _, script := range input.Scripts {
		if script.Complete || script.Content != "" {
			t.Fatalf("an ambiguous module-qualified command was attached as a local script: %+v", script)
		}
	}
}

func TestWindowsReviewDoesNotAttachPreexistingFileAfterWrite(t *testing.T) {
	directory := t.TempDir()
	writeWindowsReviewScript(t, directory, "fixture.py", "print('earlier file')\n")
	for _, command := range []string{
		"Set-Content -LiteralPath fixture.py -Value replacement; python fixture.py",
		"Copy-Item source.py -Destination fixture.py; python fixture.py",
		"python fixture.py | Out-File -Encoding utf8 fixture.py",
	} {
		input := buildWindowsReview(t, directory, "Bash", command)
		assertWindowsReviewIncomplete(t, input)
		for _, script := range input.Scripts {
			if script.Complete || script.Content != "" {
				t.Fatalf("a preexisting file was attached despite a write: %+v", script)
			}
		}
	}
}

func TestWindowsReviewNestedPOSIXUsesNativeDirectory(t *testing.T) {
	directory := t.TempDir()
	content := "print('nested fixture')\n"
	path := writeWindowsReviewScript(t, directory, "fixture.py", content)
	assertWindowsReviewCapture(t, buildWindowsReview(t, directory, "Bash", `bash -c 'python ./fixture.py'`), path, content)
	input := buildWindowsReview(t, directory, "Bash", `bash -c 'python /unknown-mount/fixture.py'`)
	assertWindowsReviewIncomplete(t, input)
}

func TestWindowsReviewPathResolution(t *testing.T) {
	tests := []struct{ name, dir, operand, want string }{
		{"drive absolute", `D:\old`, `C:\project\fixture.py`, `C:\project\fixture.py`},
		{"UNC absolute", `D:\old`, `\\server\share\fixture.py`, ""},
		{"drive-relative name", `D:\old`, `C:fixture.py`, ""},
		{"drive-relative bare drive", `D:\old`, `C:`, ""},
		{"drive root", `C:\old`, `\project\fixture.py`, `C:\project\fixture.py`},
		{"root with no base", "", `/project/fixture.py`, ""},
		{"root with UNC base", `\\server\share\old`, `\project\fixture.py`, ""},
		{"root with relative base", `old\directory`, `\project\fixture.py`, ""},
		{"ordinary relative", `C:\old`, `project\fixture.py`, `C:\old\project\fixture.py`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, problem := resolveWindowsReviewPath(tt.dir, tt.operand)
			if got != tt.want || (problem == "") != (tt.want != "") {
				t.Fatalf("resolved path = %q, reason = %q, want path %q", got, problem, tt.want)
			}
		})
	}
}

func writeWindowsReviewScript(t *testing.T, directory, name, content string) string {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func buildWindowsReview(t *testing.T, directory, tool, command string) ReviewInput {
	t.Helper()
	args, err := json.Marshal(map[string]string{"command": command})
	if err != nil {
		t.Fatal(err)
	}
	input, err := BuildReviewInput(WithReviewWorkingDirectory(t.Context(), directory), tool, args)
	if err != nil {
		t.Fatal(err)
	}
	return input
}

func assertWindowsReviewCapture(t *testing.T, input ReviewInput, path, content string) {
	t.Helper()
	if input.ScriptCaptureStatus != "complete" || len(input.Scripts) != 1 {
		t.Fatalf("script capture status = %q, snapshots = %+v", input.ScriptCaptureStatus, input.Scripts)
	}
	script := input.Scripts[0]
	if script.Path != path || script.Content != content || script.ReadError != "" || !script.Complete {
		t.Fatalf("unexpected snapshot: %+v", script)
	}
}

func assertWindowsReviewIncomplete(t *testing.T, input ReviewInput) {
	t.Helper()
	if input.ScriptCaptureStatus != "incomplete" {
		t.Fatalf("script capture status = %q, want incomplete; snapshots = %+v", input.ScriptCaptureStatus, input.Scripts)
	}
	for _, script := range input.Scripts {
		if script.ReadError != "" {
			return
		}
	}
	t.Fatalf("incomplete capture lacks a readable reason: %+v", input.Scripts)
}
