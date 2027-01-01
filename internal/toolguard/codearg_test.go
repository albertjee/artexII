package toolguard

import (
	"strings"
	"testing"
)

// A parameter never becomes part of the code another interpreter runs, whatever
// characters it has.
func TestRenderCommandRefusesValuesAsInterpreterCode(t *testing.T) {
	// Render only: nothing here is run.
	both := []string{
		"python -c {x}", "python3 -c {x}", "python3.12 -c {x}", "py -c {x}", "py -3 -c {x}", "python.exe -Ic {x}",
		"python -W ignore -c {x}", "sudo python3 -u -c {x}", "python {f} {x}", "{p} -c {x}",
		"node -e {x}", "node -p {x}", "node -pe {x}", "node --eval {x}", "node --print={x}", "node -r fs -e {x}",
		"perl -e {x}", "perl -E {x}", "perl -ne {x}", "perl -MData::Dumper -e {x}", "perl -e 1 -e {x}",
		"ruby -e {x}", "ruby -ne {x}", "ruby -r json -e {x}", "php -r {x}", "php -d a=b -r {x}",
		"iex {x}", "Invoke-Expression {x}", "iex -Command {x}", "Invoke-Expression ({x})", "iex ('a ' + {x})",
		"$h = {x}; iex $h", "{x} | iex", "$c = {x}; python -c $c", "$c={x}; node -e $c",
		"{x} | python", "{x} | python -", "echo {x} | node", "cd /tmp && python -c {x}", "python -c 1; perl -e {x}",
	}
	for _, windows := range []bool{true, false} {
		list := both
		if windows {
			list = append(list[:len(list):len(list)], `& "C:\Program Files\Python\python.exe" -c {x}`,
				"python -c (\"x=\" + {x})", "python `\n -c {x}")
		} else {
			list = append(list[:len(list):len(list)], "c={x}; python -c \"$c\"", "python \\\n -c {x}",
				"python <<< {x}", "python -c \"$(echo a)\"{x}", "python -c'x='{x}")
		}
		for _, template := range list {
			for _, x := range []string{"whoami", "1"} {
				params := map[string]any{"x": x, "f": "-c"}
				if strings.HasPrefix(template, "{p}") {
					params["p"] = "py" // short: a refusal may name the program
				}
				if !refused(t, windows, template, params) {
					t.Errorf("windows=%v: template %q accepted %q", windows, template, x)
				}
			}
		}
		// A value can be read as the option that holds the code.
		for template, v := range map[string]string{
			"python {x}": "-cimport os", "perl -e 1 {x}": "-esystem", "ruby -e 1 {x}": "-eexit", "node -e 1 {x}": "--eval=1",
		} {
			if !refused(t, windows, template, map[string]any{"x": v}) {
				t.Errorf("windows=%v: template %q accepted %q", windows, template, v)
			}
		}
	}
}

// Passing parameters to a script, or to code as its arguments, keeps working.
func TestRenderCommandKeepsScriptArguments(t *testing.T) {
	templates := []string{
		"python x.py {a}", "python -u x.py {a}", "py -3 tool.py -c {a}", "python3 -m http.server {a}",
		"python -m mod -c {a}", "python -W ignore x.py {a}", "python {a}", "node app.js -e {a}", "perl x.pl {a}",
		"ruby x.rb -e {a}", "php -f x.php {a}", "php x.php -r {a}", "{a} | python x.py", "python x.py {a} > out.txt",
		"python -c \"import sys; print(sys.argv[1])\" {a}", "node -e \"console.log(process.argv)\" {a}",
		"perl -e \"print\" {a}", "cd {a}; python x.py", "python -c 1; tool {a}", "$h = {a}; python x.py $h",
		"iex Get-Item {a}", "echo \"python -c\" {a}", "tool -c {a}",
	}
	for _, windows := range []bool{true, false} {
		for _, template := range templates {
			if refused(t, windows, template, map[string]any{"a": "data.txt"}) {
				t.Errorf("windows=%v: template %q was refused", windows, template)
			}
		}
	}
}
