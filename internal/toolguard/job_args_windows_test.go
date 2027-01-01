//go:build windows

package toolguard

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

const argsFixtureRole = "ARTEX_WINDOWS_ARGS_FIXTURE"

func TestWindowsToolJobArgsFixture(t *testing.T) {
	if os.Getenv(argsFixtureRole) == "" {
		return
	}
	stdin, _ := io.ReadAll(os.Stdin)
	fmt.Printf("ARGS=%q STDIN=%q END\n", os.Args[slices.Index(os.Args, "--")+1:], stdin)
}

// The replacement for Cmd.Start must pass arguments, stdin and a nil environment
// the way os/exec does, and must not leak handles.
func TestWindowsToolJobMatchesExecSemantics(t *testing.T) {
	t.Setenv(argsFixtureRole, "1")
	args := []string{"-test.run=^TestWindowsToolJobArgsFixture$", "--", "", "two words", `say "hi"`, `C:\dir with space\`, `a\"b`, "é&|<>^%PATH%"}
	run := func() string {
		cmd := exec.Command(os.Args[0], args...) // nil Env: inherit
		cmd.Stdin = strings.NewReader("piped")
		res := Run(context.Background(), Config{MemoryLimitMB: 256}, cmd)
		if res.Err != nil {
			t.Error(res.Err)
		}
		line, _, _ := strings.Cut(res.Output, " END")
		return line
	}
	want := fmt.Sprintf("ARGS=%q STDIN=%q", args[2:], "piped")
	if got := run(); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	handles := func() (n uint32) {
		proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessHandleCount")
		proc.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&n)))
		return n
	}
	batch := func() {
		var wg sync.WaitGroup
		for range 40 {
			wg.Go(func() {
				if got := run(); got != want {
					t.Error("concurrent run mismatch: " + got)
				}
			})
		}
		wg.Wait()
	}
	batch() // the Go runtime creates its threads, which own handles, on first use
	before := handles()
	for range 100 {
		run()
	}
	// A leak of even one handle per run would exceed this.
	if after := handles(); after > before+50 {
		t.Fatalf("handles grew from %d to %d over 100 runs", before, after)
	}
}
