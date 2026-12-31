//go:build windows

package toolguard

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type commandJob struct {
	handle windows.Handle
	port   windows.Handle
}

// Windows posts the notification below when a job-wide allocation is denied.
const jobMemoryLimitMessage = 10

type jobCompletionPort struct {
	key  uintptr
	port windows.Handle
}

func prepareCommandJob(_ *exec.Cmd, cfg Config) (*commandJob, error) {
	handle, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("create Windows tool job: %w", err)
	}
	job := &commandJob{handle: handle}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if memory := cfg.MemoryLimitBytes(); memory > 0 {
		if uint64(memory) > uint64(^uintptr(0)) {
			job.close()
			return nil, fmt.Errorf("tool memory limit exceeds the platform address space")
		}
		limits.BasicLimitInformation.LimitFlags |= windows.JOB_OBJECT_LIMIT_JOB_MEMORY
		limits.JobMemoryLimit = uintptr(memory)
		port, err := windows.CreateIoCompletionPort(windows.InvalidHandle, 0, 0, 1)
		if err != nil {
			job.close()
			return nil, fmt.Errorf("create Windows tool job notifications: %w", err)
		}
		job.port = port
		completion := jobCompletionPort{key: 1, port: port}
		if _, err := windows.SetInformationJobObject(handle, windows.JobObjectAssociateCompletionPortInformation,
			uintptr(unsafe.Pointer(&completion)), uint32(unsafe.Sizeof(completion))); err != nil {
			job.close()
			return nil, fmt.Errorf("associate Windows tool job notifications: %w", err)
		}
	}
	if cfg.PidsLimit > 0 {
		limits.BasicLimitInformation.LimitFlags |= windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
		limits.BasicLimitInformation.ActiveProcessLimit = uint32(cfg.PidsLimit)
	}
	if _, err := windows.SetInformationJobObject(handle, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		job.close()
		return nil, fmt.Errorf("set Windows tool limits: %w", err)
	}
	return job, nil
}

func (j *commandJob) stop() {
	_ = windows.TerminateJobObject(j.handle, 1)
}

func (j *commandJob) close() {
	_ = windows.CloseHandle(j.handle)
	if j.port != 0 {
		_ = windows.CloseHandle(j.port)
	}
}

func (j *commandJob) memoryDenied() bool {
	if j.port == 0 {
		return false
	}
	for {
		var message uint32
		var key uintptr
		var item *windows.Overlapped
		if err := windows.GetQueuedCompletionStatus(j.port, &message, &key, &item, 0); err != nil {
			return false
		}
		if message == jobMemoryLimitMessage {
			return true
		}
	}
}

func (j *commandJob) memoryPeak() int64 {
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	_ = windows.QueryInformationJobObject(j.handle, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)), nil)
	return int64(limits.PeakJobMemoryUsed)
}

func backgroundOwner() (string, error) {
	created, err := processBirth(windows.CurrentProcess())
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d:%d", os.Getpid(), created), nil
}

func processBirth(handle windows.Handle) (int64, error) {
	var birth, exit, kernel, user windows.Filetime
	err := windows.GetProcessTimes(handle, &birth, &exit, &kernel, &user)
	return birth.Nanoseconds(), err
}

func watchBackgroundOwner(ctx context.Context, cancel context.CancelFunc, owner string) error {
	pidText, startText, _ := strings.Cut(owner, ":")
	pid, pidErr := strconv.ParseUint(pidText, 10, 32)
	start, startErr := strconv.ParseInt(startText, 10, 64)
	if pidErr != nil || startErr != nil {
		return fmt.Errorf("invalid Windows background tool owner")
	}
	handle, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("open Windows background tool owner: %w", err)
	}
	actual, err := processBirth(handle)
	if err != nil || actual != start {
		windows.CloseHandle(handle)
		return fmt.Errorf("Windows background tool owner no longer exists")
	}
	go func() {
		defer windows.CloseHandle(handle)
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		for {
			state, err := windows.WaitForSingleObject(handle, 0)
			if err != nil || state != uint32(windows.WAIT_TIMEOUT) {
				cancel()
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	return nil
}
