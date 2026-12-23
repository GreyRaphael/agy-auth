//go:build linux

package hub

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func startProcess(exePath string, args []string, opts Options) (*runningProc, error) {
	if proc, err := startPTYProcessLinux(exePath, args, opts); err == nil {
		return proc, nil
	}
	return startPipeProcessUnix(exePath, args, opts)
}

func openLinuxPTY() (master, slave *os.File, err error) {
	masterFD, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	if err := unix.IoctlSetPointerInt(masterFD, unix.TIOCSPTLCK, 0); err != nil {
		_ = unix.Close(masterFD)
		return nil, nil, err
	}
	ptsNum, err := unix.IoctlGetInt(masterFD, unix.TIOCGPTN)
	if err != nil {
		_ = unix.Close(masterFD)
		return nil, nil, err
	}
	_ = unix.IoctlSetWinsize(masterFD, unix.TIOCSWINSZ, &unix.Winsize{
		Row: 40,
		Col: 180,
	})
	slavePath := fmt.Sprintf("/dev/pts/%d", ptsNum)
	slave, err = os.OpenFile(slavePath, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		_ = unix.Close(masterFD)
		return nil, nil, err
	}
	return os.NewFile(uintptr(masterFD), "/dev/ptmx"), slave, nil
}

func startPTYProcessLinux(exePath string, args []string, opts Options) (*runningProc, error) {
	master, slave, err := openLinuxPTY()
	if err != nil {
		return nil, err
	}

	cmd := exec.Command(exePath, args...)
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
	// Parent closes slave fd immediately so reading master returns EIO/EOF as soon as the child group exits.
	// scanStream owns closing master via defer rc.Close() to avoid concurrent Read/Close races.
	_ = slave.Close()

	pgid := cmd.Process.Pid
	return &runningProc{
		readers: []io.ReadCloser{master},
		wait:    cmd.Wait,
		stop: func(done <-chan struct{}, timeout time.Duration) error {
			return stopUnixProcessGroup(pgid, done, timeout)
		},
	}, nil
}

func startPipeProcessUnix(exePath string, args []string, opts Options) (*runningProc, error) {
	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, err
	}

	cmd := exec.Command(exePath, args...)
	if len(opts.Env) > 0 {
		cmd.Env = opts.Env
	}
	cmd.Stdout = pw
	cmd.Stderr = pw
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		return nil, fmt.Errorf("start %s: %w", exePath, err)
	}
	// Parent closes write end immediately; scanStream owns closing read end pr so cmd.Wait never races with reads.
	_ = pw.Close()

	pgid := cmd.Process.Pid
	return &runningProc{
		readers: []io.ReadCloser{pr},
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
