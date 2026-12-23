//go:build windows

package hub

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procUpdateProcThreadAttribute = windows.NewLazySystemDLL("kernel32.dll").NewProc("UpdateProcThreadAttribute")

func setPseudoConsoleAttribute(attrList *windows.ProcThreadAttributeListContainer, hpc windows.Handle) error {
	r1, _, err := procUpdateProcThreadAttribute.Call(
		uintptr(unsafe.Pointer(attrList.List())),
		0,
		windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
		uintptr(hpc),
		unsafe.Sizeof(hpc),
		0,
		0,
	)
	if r1 == 0 {
		return err
	}
	return nil
}

func createKillOnCloseJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, fmt.Errorf("CreateJobObject: %w", err)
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
		return 0, fmt.Errorf("SetInformationJobObject: %w", err)
	}
	return job, nil
}

func startProcess(exePath string, args []string, opts Options) (*runningProc, error) {
	if opts.UsePipe {
		return startPipeProcessWindows(exePath, args, opts)
	}
	return startConPTYProcessWindows(exePath, args, opts)
}

func startPipeProcessWindows(exePath string, args []string, opts Options) (*runningProc, error) {
	cmd := exec.Command(exePath, args...)
	if opts.WorkDir != "" {
		cmd.Dir = opts.WorkDir
	}
	if len(opts.Env) > 0 {
		cmd.Env = opts.Env
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("stderr pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", exePath, err)
	}

	job, err := createKillOnCloseJob()
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	procH, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("OpenProcess: %w", err)
	}
	if err := windows.AssignProcessToJobObject(job, procH); err != nil {
		_ = windows.CloseHandle(procH)
		_ = windows.CloseHandle(job)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("AssignProcessToJobObject: %w", err)
	}
	_ = windows.CloseHandle(procH)

	var closeOnce sync.Once
	closeJob := func(terminate bool) {
		closeOnce.Do(func() {
			if terminate {
				_ = windows.TerminateJobObject(job, 0)
			}
			_ = windows.CloseHandle(job)
		})
	}

	return &runningProc{
		readers: []io.ReadCloser{stdout, stderr},
		wait: func() error {
			err := cmd.Wait()
			closeJob(false)
			return err
		},
		stop: func(done <-chan struct{}, timeout time.Duration) error {
			closeJob(true)
			return waitDone(done, timeout)
		},
	}, nil
}

// startConPTYProcessWindows runs `agy --hub` inside a Windows Pseudo Console (ConPTY)
// bound to a kill-on-close Job Object. `agy --hub` writes its startup URL directly to
// the Windows console and stays silent on plain pipes, so ConPTY is required on Win10+.
func startConPTYProcessWindows(exePath string, args []string, opts Options) (*runningProc, error) {
	var inR, inW, outR, outW windows.Handle
	if err := windows.CreatePipe(&inR, &inW, nil, 0); err != nil {
		return nil, fmt.Errorf("CreatePipe(in): %w", err)
	}
	if err := windows.CreatePipe(&outR, &outW, nil, 0); err != nil {
		_ = windows.CloseHandle(inR)
		_ = windows.CloseHandle(inW)
		return nil, fmt.Errorf("CreatePipe(out): %w", err)
	}

	var hpc windows.Handle
	coord := windows.Coord{X: 180, Y: 40}
	if err := windows.CreatePseudoConsole(coord, inR, outW, 0, &hpc); err != nil {
		_ = windows.CloseHandle(inR)
		_ = windows.CloseHandle(inW)
		_ = windows.CloseHandle(outR)
		_ = windows.CloseHandle(outW)
		return nil, fmt.Errorf("CreatePseudoConsole: %w", err)
	}
	// The pseudo console owns duplicated references to inR and outW.
	_ = windows.CloseHandle(inR)
	_ = windows.CloseHandle(outW)

	attrList, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		windows.ClosePseudoConsole(hpc)
		_ = windows.CloseHandle(inW)
		_ = windows.CloseHandle(outR)
		return nil, fmt.Errorf("NewProcThreadAttributeList: %w", err)
	}
	defer attrList.Delete()

	if err := setPseudoConsoleAttribute(attrList, hpc); err != nil {
		windows.ClosePseudoConsole(hpc)
		_ = windows.CloseHandle(inW)
		_ = windows.CloseHandle(outR)
		return nil, fmt.Errorf("UpdateProcThreadAttribute: %w", err)
	}

	job, err := createKillOnCloseJob()
	if err != nil {
		windows.ClosePseudoConsole(hpc)
		_ = windows.CloseHandle(inW)
		_ = windows.CloseHandle(outR)
		return nil, err
	}

	cmdLine := buildWindowsCmdLine(exePath, args)
	cmdLinePtr, err := windows.UTF16PtrFromString(cmdLine)
	if err != nil {
		_ = windows.CloseHandle(job)
		windows.ClosePseudoConsole(hpc)
		_ = windows.CloseHandle(inW)
		_ = windows.CloseHandle(outR)
		return nil, err
	}

	var workDirPtr *uint16
	if opts.WorkDir != "" {
		workDirPtr, err = windows.UTF16PtrFromString(opts.WorkDir)
		if err != nil {
			_ = windows.CloseHandle(job)
			windows.ClosePseudoConsole(hpc)
			_ = windows.CloseHandle(inW)
			_ = windows.CloseHandle(outR)
			return nil, err
		}
	}

	var envBlock *uint16
	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_SUSPENDED)
	if len(opts.Env) > 0 {
		envBlock = createWindowsEnvBlock(opts.Env)
		flags |= windows.CREATE_UNICODE_ENVIRONMENT
	}

	si := &windows.StartupInfoEx{
		StartupInfo: windows.StartupInfo{
			Cb:    uint32(unsafe.Sizeof(windows.StartupInfoEx{})),
			Flags: windows.STARTF_USESTDHANDLES,
		},
		ProcThreadAttributeList: attrList.List(),
	}
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(
		nil,
		cmdLinePtr,
		nil,
		nil,
		false,
		flags,
		envBlock,
		workDirPtr,
		&si.StartupInfo,
		&pi,
	); err != nil {
		_ = windows.CloseHandle(job)
		windows.ClosePseudoConsole(hpc)
		_ = windows.CloseHandle(inW)
		_ = windows.CloseHandle(outR)
		return nil, fmt.Errorf("CreateProcess(%s): %w", exePath, err)
	}

	if err := windows.AssignProcessToJobObject(job, pi.Process); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		_ = windows.CloseHandle(job)
		windows.ClosePseudoConsole(hpc)
		_ = windows.CloseHandle(inW)
		_ = windows.CloseHandle(outR)
		return nil, fmt.Errorf("AssignProcessToJobObject: %w", err)
	}

	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		_ = windows.CloseHandle(job)
		windows.ClosePseudoConsole(hpc)
		_ = windows.CloseHandle(inW)
		_ = windows.CloseHandle(outR)
		return nil, fmt.Errorf("ResumeThread: %w", err)
	}
	_ = windows.CloseHandle(pi.Thread)

	outFile := os.NewFile(uintptr(outR), "conpty-out")

	var closeOnce sync.Once
	cleanup := func(terminate bool) {
		closeOnce.Do(func() {
			if terminate {
				_ = windows.TerminateJobObject(job, 0)
			}
			_ = windows.CloseHandle(job)
			// Closing the pseudo console sends EOF to outFile so scanStream drains cleanly.
			windows.ClosePseudoConsole(hpc)
			_ = windows.CloseHandle(inW)
		})
	}

	return &runningProc{
		readers: []io.ReadCloser{outFile},
		wait: func() error {
			_, _ = windows.WaitForSingleObject(pi.Process, windows.INFINITE)
			var exitCode uint32
			_ = windows.GetExitCodeProcess(pi.Process, &exitCode)
			_ = windows.CloseHandle(pi.Process)
			cleanup(false)
			if exitCode != 0 {
				return fmt.Errorf("exit status %d", exitCode)
			}
			return nil
		},
		stop: func(done <-chan struct{}, timeout time.Duration) error {
			cleanup(true)
			return waitDone(done, timeout)
		},
	}, nil
}

func buildWindowsCmdLine(exePath string, args []string) string {
	parts := make([]string, 0, 1+len(args))
	parts = append(parts, syscall.EscapeArg(exePath))
	for _, a := range args {
		parts = append(parts, syscall.EscapeArg(a))
	}
	return strings.Join(parts, " ")
}

func createWindowsEnvBlock(env []string) *uint16 {
	var encoded []uint16
	for _, entry := range env {
		encoded = append(encoded, utf16.Encode([]rune(entry))...)
		encoded = append(encoded, 0)
	}
	encoded = append(encoded, 0)
	return &encoded[0]
}

func waitDone(done <-chan struct{}, timeout time.Duration) error {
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
