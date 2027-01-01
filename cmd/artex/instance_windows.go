//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"

	"github.com/Autumn-27/artex/internal/toolguard"
)

const instanceLockFile = ".artex-instance.lock"
const launcherStopFile = ".artex-stop-requested"

type dataLease struct {
	file, event windows.Handle
	stopWatch   context.CancelFunc
	watchDone   chan struct{}
}

// shutdownEventName identifies the directory itself rather than its spelling, so
// a junction or drive alias reaches the same instance.
func shutdownEventName(dir string) (*uint16, error) {
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(path, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(handle)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return nil, err
	}
	return windows.UTF16PtrFromString(fmt.Sprintf("Local\\ARTEX-Stop-%08x-%08x%08x",
		info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow))
}

func openLeaseFile(dir string, disposition uint32) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(filepath.Join(dir, instanceLockFile))
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
		disposition, windows.FILE_ATTRIBUTE_NORMAL, 0)
}

func acquireDataLease(dir string) (*dataLease, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	// Not EvalSymlinks: it fails below a junction, and the system follows
	// junctions itself when it opens the lease and reads the directory's identity.
	root, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	file, err := openLeaseFile(root, windows.OPEN_ALWAYS)
	if errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return nil, errDataInUse
	}
	if err != nil {
		return nil, err
	}
	// Only the directory's owner is contained; a refused second start exits anyway.
	if err := toolguard.ContainProcessTree(); err != nil {
		windows.CloseHandle(file)
		return nil, err
	}
	name, err := shutdownEventName(root)
	if err != nil {
		windows.CloseHandle(file)
		return nil, err
	}
	event, err := windows.CreateEvent(nil, 0, 0, name)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		windows.CloseHandle(file)
		return nil, err
	}
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		if err := windows.ResetEvent(event); err != nil {
			windows.CloseHandle(event)
			windows.CloseHandle(file)
			return nil, err
		}
	}
	return &dataLease{file: file, event: event}, nil
}

func (l *dataLease) close() {
	if l.stopWatch != nil {
		l.stopWatch()
		<-l.watchDone
	}
	_ = windows.CloseHandle(l.event)
	_ = windows.CloseHandle(l.file)
}

func (l *dataLease) stopRequests(ctx context.Context) <-chan struct{} {
	ctx, cancel := context.WithCancel(ctx)
	l.stopWatch = cancel
	l.watchDone = make(chan struct{})
	signaled := make(chan struct{})
	go func() {
		defer close(l.watchDone)
		for ctx.Err() == nil {
			result, err := windows.WaitForSingleObject(l.event, 200)
			if err != nil {
				return
			}
			if result == windows.WAIT_OBJECT_0 {
				close(signaled)
				return
			}
		}
	}()
	return signaled
}

func requestDataShutdown(dir string, timeout time.Duration) (err error) {
	root, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if _, err := os.Stat(root); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	// Persist the request before signaling. The batch launcher can be between
	// processes when the request arrives, so the next relaunch must see it.
	markerPath := filepath.Join(root, launcherStopFile)
	marker, err := os.OpenFile(markerPath, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("record Windows stop request: %w", err)
	}
	// A failed stop must leave nothing behind, or the next relaunch would honor
	// the marker and leave ARTEX down.
	defer func() {
		if err != nil {
			if removeErr := os.Remove(markerPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				err = errors.Join(err, removeErr)
			}
		}
	}()
	if err := marker.Close(); err != nil {
		return err
	}
	name, err := shutdownEventName(root)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	var signaled windows.Handle // held so that a failed stop can take the signal back
	defer func() {
		if signaled == 0 {
			return
		}
		if err != nil {
			_ = windows.ResetEvent(signaled)
		}
		_ = windows.CloseHandle(signaled)
	}()
	for time.Now().Before(deadline) {
		file, err := openLeaseFile(root, windows.OPEN_EXISTING)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return nil
		}
		if err == nil {
			windows.CloseHandle(file)
			return nil
		}
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) && !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return err
		}
		if signaled == 0 {
			// The event can be missing for a moment while an instance starts.
			event, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, name)
			if err == nil {
				if err := windows.SetEvent(event); err != nil {
					windows.CloseHandle(event)
					return err
				}
				signaled = event
			} else if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
				return err
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if signaled == 0 {
		return fmt.Errorf("the stop request could not reach the ARTEX instance that holds %s: it may be running in another logon session (another user, a service or a scheduled task), so stop it there", root)
	}
	return fmt.Errorf("the ARTEX instance did not release its data directory within %s", timeout)
}

func launcherStopped(dir string, relaunch bool) (bool, error) {
	marker := filepath.Join(dir, launcherStopFile)
	if relaunch {
		_, err := os.Stat(marker)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return err == nil, err
	}
	// A new manual launch is an explicit request to start again.
	err := os.Remove(marker)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	return false, err
}
