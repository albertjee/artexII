package toolguard

import "testing"

// A value cannot turn into an option of the interpreter, or into the code that
// an option loads.
func TestRenderCommandRefusesValuesAsInterpreterOptions(t *testing.T) {
	// Render only: nothing here is run.
	for _, windows := range []bool{true, false} {
		for template, v := range map[string]string{
			"node {x}":                               "--import=data:text/javascript,1",
			"node {x} app.js":                        "--import=data:text/javascript,1",
			"perl {x} a.pl":                          "-Mstrict;print",
			"node --no-warnings {x}":                 "-p1",
			"python -u {x} tool.py":                  "-cimport os",
			"f={x}; node $f":                         "--import=data:text/javascript,1",
			"node --import {x} app.js":               "data:text/javascript,1",
			"node --import={x} app.js":               "data:text/javascript,1",
			"node --require {x}":                     "./a.js",
			"node -r {x} app.js":                     "./a.js",
			"ruby -r {x} a.rb":                       "./a",
			"perl -M{x} a.pl":                        "strict;print",
			"perl -wM{x} a.pl":                       "strict;print",
			"perl -M {x} a.pl":                       "strict",
			"python -m timeit {x}":                   "print(1)",
			"python -mtimeit -s {x}":                 "print(1)",
			"python -m {x} {x}":                      "timeit",
			"node --title x -e {x}":                  "1",
			"node --input-type module -e {x}":        "1",
			"perl -CSe {x}":                          "1",
			"php -nr {x}":                            "1",
			"echo {x} | env FOO=1 python3":           "print(1)",
			"echo {x} | timeout 5 python3":           "print(1)",
			"FOO=1 python -c {x}":                    "print(1)",
			"sudo -u root python -c {x}":             "print(1)",
			"find . -exec python -c {x} ;":           "print(1)",
			"docker exec box python3 -c {x}":         "print(1)",
			"docker run img python -c {x}":           "print(1)",
			"proxychains4 -q python3 -c {x}":         "print(1)",
			"if python3 -c {x}; then echo ok; fi":    "print(1)",
			"while python3 -c {x}; do echo ok; done": "print(1)",
			"until python3 -c {x}; do echo ok; done": "print(1)",
			"sshpass -p pw ssh host python3 -c {x}":  "print(1)",
			"1..3 | % { python -c {x} }":             "print(1)",
			"{ python -c {x}; }":                     "print(1)",
			"strace -f python -c {x}":                "print(1)",
		} {
			if !refused(t, windows, template, map[string]any{"x": v}) {
				t.Errorf("windows=%v: template %q accepted %q", windows, template, v)
			}
		}
	}
	// A shell splits an unquoted variable, dropping the space before an option.
	if !refused(t, false, "f={x}; node $f", map[string]any{"x": " --import=data:text/javascript,1"}) {
		t.Error("a variable that starts with a space was accepted as an option")
	}
	for _, template := range []string{
		"$a=@('-c',{x}); & python @a", "$a = '-c', {x}; python @a",
	} {
		if !refused(t, true, template, map[string]any{"x": "print(1)"}) {
			t.Errorf("template %q was accepted", template)
		}
	}
}

// An interpreter's name elsewhere than where a program goes is only a word.
func TestRenderCommandKeepsInterpreterNamesAsArguments(t *testing.T) {
	templates := []string{
		"rg -t py -c {a}", "rg -t ruby -e {a}", "grep -rn perl -e {a}", "rg iex {a}", "grep -c node {a}",
		"echo {a} | grep -i python", "python -m http.server {a}", "python -m pytest -k {a}",
		"node --max-old-space-size=4096 app.js {a}", "node --title x app.js -e {a}", "python -u tool.py -c {a}",
		"perl -Ilib a.pl {a}", "python -W ignore x.py {a}",
		"sudo grep -rn perl -e {a}", "git grep -n ruby -e {a}", "which python {a}",
	}
	for _, windows := range []bool{true, false} {
		for _, template := range templates {
			if refused(t, windows, template, map[string]any{"a": "data.txt"}) {
				t.Errorf("windows=%v: template %q was refused", windows, template)
			}
		}
		// After the script, or after fixed code, a value may start with "-".
		for _, template := range []string{"python x.py {a}", "node app.js {a}", "python -c pass {a}", "python -m mod {a}"} {
			if refused(t, windows, template, map[string]any{"a": "-v"}) {
				t.Errorf("windows=%v: template %q refused -v", windows, template)
			}
		}
	}
}
