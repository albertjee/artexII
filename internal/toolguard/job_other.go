//go:build !windows

package toolguard

import (
	"context"
	"os"
	"os/exec"
)

// StartContained is cmd.Start where there are no Windows jobs.
func StartContained(cmd *exec.Cmd) (release func(), err error) {
	return func() {}, cmd.Start()
}

type commandJob struct{}

func prepareCommandJob(_ *exec.Cmd, _ Config) (*commandJob, error) { return nil, nil }
func (*commandJob) start(_ *exec.Cmd) (*os.Process, func() (int, error), error) {
	panic("Windows jobs are unavailable")
}
func (*commandJob) stop()             {}
func (*commandJob) close()            {}
func (*commandJob) memoryPeak() int64 { return 0 }

func (*commandJob) memoryDenied() bool { return false }

func backgroundOwner() (string, error)                                       { return "", nil }
func watchBackgroundOwner(context.Context, context.CancelFunc, string) error { return nil }
