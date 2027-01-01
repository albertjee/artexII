//go:build !windows

package main

import (
	"context"
	"errors"
	"time"
)

type dataLease struct{}

func acquireDataLease(string) (*dataLease, error)               { return &dataLease{}, nil }
func (*dataLease) close()                                       {}
func (*dataLease) stopRequests(context.Context) <-chan struct{} { return nil }
func requestDataShutdown(string, time.Duration) error {
	return errors.New("the launcher stop command is available on Windows")
}

func launcherStopped(string, bool) (bool, error) { return false, nil }
