//go:build linux

package hub

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func startProcess(exePath string, args []string, opts Options) (*runningProc, error) {
	if !opts.UsePipe {
		if proc, err := startPTYProcessLinux(exePath, args, opts); err == nil {
			return proc, nil
		}
	}
	return startPipeProcessUnix(exePath, args, opts)
}

func openLinuxPTY() (master, slave *os.File, err error) {
	master, err = os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		_ = master.Close()
		return nil, nil, err
	}
	ptsNum, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		_ = master.Close()
		return nil, nil, err
	}
	_ = unix.IoctlSetWinsize(int(master.Fd()), unix.TIOCSWINSZ, &unix.Winsize{
		Row: 40,
		Col: 180,
	})
	slavePath := fmt.Sprintf("/dev/pts/%d", ptsNum)
	slave, err = os.OpenFile(slavePath, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		_ = master.Close()
		return nil, nil, err
	}
	return master, slave, nil
}

func startPTYProcessLinux(exePath string, args []string, opts Options) (*runningProc, error) {
	master, slave, err := openLinuxPTY()
	if err != nil {
		return nil, err
	}

	cmd := exec.Command(exePath, args...)
	if opts.WorkDir != "" {
		cmd.Dir = opts.WorkDir
	}
	if len(opts.Env) > 0 {
		cmd.Env = opts.Env
	}
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
	}

	if err := cmd.Start(); err != nil {
		_ = slave.Close()
		_ = master.Close()
		return nil, fmt.Errorf("start %s with PTY: %w", exePath, err)
	}
	// Parent closes slave fd immediately so reading master returns EOF/EIO when child exits.
	_ = slave.Close()

	pgid := cmd.Process.Pid
	var closeMasterOnce sync.Once
	closeMaster := func() {
		closeMasterOnce.Do(func() {
			_ = master.Close()
		})
	}

	return &runningProc{
		readers: []io.ReadCloser{master},
		wait: func() error {
			err := cmd.Wait()
			closeMaster()
			return err
		},
		stop: func(done <-chan struct{}, timeout time.Duration) error {
			err := stopUnixProcessGroup(pgid, done, timeout)
			closeMaster()
			return err
		},
	}, nil
}

func startPipeProcessUnix(exePath string, args []string, opts Options) (*runningProc, error) {
	cmd := exec.Command(exePath, args...)
	if opts.WorkDir != "" {
		cmd.Dir = opts.WorkDir
	}
	if len(opts.Env) > 0 {
		cmd.Env = opts.Env
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", exePath, err)
	}
	pgid := cmd.Process.Pid

	return &runningProc{
		readers: []io.ReadCloser{stdout, stderr},
		wait:    cmd.Wait,
		stop: func(done <-chan struct{}, timeout time.Duration) error {
			return stopUnixProcessGroup(pgid, done, timeout)
		},
	}, nil
}

func stopUnixProcessGroup(pgid int, done <-chan struct{}, timeout time.Duration) error {
	if pgid <= 0 {
		return nil
	}
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	select {
	case <-done:
		return nil
	case <-time.After(timeout):
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		select {
		case <-done:
			return nil
		case <-time.After(2 * time.Second):
			return fmt.Errorf("timed out waiting for agy --hub process group %d", pgid)
		}
	}
}
