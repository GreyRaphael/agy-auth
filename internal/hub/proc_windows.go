//go:build windows

package hub

import (
	"fmt"
	"os/exec"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type procHandle struct {
	job windows.Handle
	cmd *exec.Cmd
}

func prepareCmd(_ *exec.Cmd) {}

// attachChildProcess binds the child process to a Windows Job Object configured with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so no orphan agy.exe remains if agy-auth exits or crashes.
func attachChildProcess(cmd *exec.Cmd) (procHandle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return procHandle{}, fmt.Errorf("CreateJobObject: %w", err)
	}

	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
		},
	}
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		_ = windows.CloseHandle(job)
		return procHandle{}, fmt.Errorf("SetInformationJobObject: %w", err)
	}

	proc, err := windows.OpenProcess(
		windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE,
		false,
		uint32(cmd.Process.Pid),
	)
	if err != nil {
		_ = windows.CloseHandle(job)
		return procHandle{}, fmt.Errorf("OpenProcess: %w", err)
	}
	defer windows.CloseHandle(proc)

	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		_ = windows.CloseHandle(job)
		return procHandle{}, fmt.Errorf("AssignProcessToJobObject: %w", err)
	}

	return procHandle{job: job, cmd: cmd}, nil
}

func (h procHandle) stop(done <-chan struct{}, timeout time.Duration) error {
	if h.job != 0 {
		_ = windows.TerminateJobObject(h.job, 0)
		_ = windows.CloseHandle(h.job)
	} else if h.cmd != nil && h.cmd.Process != nil {
		_ = h.cmd.Process.Kill()
	}

	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	select {
	case <-done:
		return nil
	case <-time.After(timeout):
		return fmt.Errorf("timed out waiting for agy --hub to exit")
	}
}
