//go:build windows

package toolguard

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows 10 and later accept an array of job handles in this attribute.
const procThreadAttributeJobList = 0x0002000d

func (j *commandJob) start(cmd *exec.Cmd) (*os.Process, func() (int, error), error) {
	if cmd.Err != nil {
		return nil, nil, cmd.Err
	}
	executable := cmd.Path
	if cmd.Dir != "" && !filepath.IsAbs(executable) {
		executable = filepath.Join(cmd.Dir, executable)
	}
	executable, err := filepath.Abs(executable)
	if err != nil {
		return nil, nil, err
	}
	// Cmd.Start normally applies the Windows executable extension lookup.
	// Resolve the same candidate before passing an explicit application path.
	executable, err = exec.LookPath(executable)
	if err != nil {
		return nil, nil, err
	}
	app, err := windows.UTF16PtrFromString(executable)
	if err != nil {
		return nil, nil, err
	}
	commandLine := windows.ComposeCommandLine(cmd.Args)
	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_UNICODE_ENVIRONMENT)
	if attr := cmd.SysProcAttr; attr != nil {
		if attr.Token != 0 || attr.ParentProcess != 0 || len(attr.AdditionalInheritedHandles) != 0 {
			return nil, nil, fmt.Errorf("custom process inheritance is unavailable for contained Windows tools")
		}
		flags |= attr.CreationFlags
		if attr.CmdLine != "" {
			commandLine = attr.CmdLine
		}
	}
	args, err := windows.UTF16PtrFromString(commandLine)
	if err != nil {
		return nil, nil, err
	}
	var dir *uint16
	if cmd.Dir != "" {
		dir, err = windows.UTF16PtrFromString(cmd.Dir)
		if err != nil {
			return nil, nil, err
		}
	}
	env, err := windowsToolEnvironment(cmd.Environ())
	if err != nil {
		return nil, nil, err
	}
	stdin, writes, ownInput, err := windowsToolInput(cmd.Stdin)
	if err != nil {
		return nil, nil, err
	}
	if ownInput {
		defer stdin.Close()
	}
	var launched bool
	if writes != nil {
		defer func() {
			if !launched {
				writes.Close()
			}
		}()
	}
	output, ok := cmd.Stdout.(*os.File)
	if !ok {
		return nil, nil, fmt.Errorf("Windows tool output requires an owned pipe")
	}
	in, err := inheritableToolHandle(stdin)
	if err != nil {
		return nil, nil, err
	}
	defer windows.CloseHandle(in)
	out, err := inheritableToolHandle(output)
	if err != nil {
		return nil, nil, err
	}
	defer windows.CloseHandle(out)

	attributes, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return nil, nil, err
	}
	defer attributes.Delete()
	inherited := [2]windows.Handle{in, out}
	if err := attributes.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&inherited[0]), unsafe.Sizeof(inherited)); err != nil {
		return nil, nil, err
	}
	job := [1]windows.Handle{j.handle}
	if err := attributes.Update(procThreadAttributeJobList, unsafe.Pointer(&job[0]), unsafe.Sizeof(job)); err != nil {
		return nil, nil, fmt.Errorf("configure atomic Windows tool containment: %w", err)
	}
	si := windows.StartupInfoEx{
		StartupInfo: windows.StartupInfo{
			Cb:       uint32(unsafe.Sizeof(windows.StartupInfoEx{})),
			Flags:    windows.STARTF_USESTDHANDLES,
			StdInput: in, StdOutput: out, StdErr: out,
		},
		ProcThreadAttributeList: attributes.List(),
	}
	if cmd.SysProcAttr != nil && cmd.SysProcAttr.HideWindow {
		si.Flags |= windows.STARTF_USESHOWWINDOW
		si.ShowWindow = windows.SW_HIDE
	}
	var process windows.ProcessInformation
	if err := windows.CreateProcess(app, args, nil, nil, true, flags, &env[0], dir, &si.StartupInfo, &process); err != nil {
		return nil, nil, fmt.Errorf("start process inside the Windows tool job: %w", err)
	}
	defer windows.CloseHandle(process.Thread)
	defer windows.CloseHandle(process.Process)
	child, err := os.FindProcess(int(process.ProcessId))
	if err != nil {
		j.stop()
		return nil, nil, err
	}
	launched = true
	if writes != nil {
		go func() {
			defer writes.Close()
			_, _ = io.Copy(writes, cmd.Stdin)
		}()
	}
	wait := func() (int, error) {
		state, err := child.Wait()
		if writes != nil {
			_ = writes.Close()
		}
		if err != nil {
			return -1, err
		}
		if !state.Success() {
			return state.ExitCode(), &exec.ExitError{ProcessState: state}
		}
		return state.ExitCode(), nil
	}
	return child, wait, nil
}

func inheritableToolHandle(file *os.File) (windows.Handle, error) {
	self := windows.CurrentProcess()
	var duplicate windows.Handle
	err := windows.DuplicateHandle(self, windows.Handle(file.Fd()), self, &duplicate, 0, true, windows.DUPLICATE_SAME_ACCESS)
	return duplicate, err
}

func windowsToolInput(input io.Reader) (read, write *os.File, owned bool, err error) {
	if file, ok := input.(*os.File); ok {
		return file, nil, false, nil
	}
	if input == nil {
		file, err := os.Open(os.DevNull)
		return file, nil, true, err
	}
	read, write, err = os.Pipe()
	return read, write, true, err
}

func windowsToolEnvironment(values []string) ([]uint16, error) {
	sort.SliceStable(values, func(i, j int) bool {
		return strings.ToLower(values[i]) < strings.ToLower(values[j])
	})
	block := make([]uint16, 0, 256)
	for _, value := range values {
		entry, err := windows.UTF16FromString(value)
		if err != nil {
			return nil, err
		}
		block = append(block, entry...)
	}
	if len(block) == 0 {
		block = append(block, 0)
	}
	return append(block, 0), nil
}
