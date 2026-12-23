//go:build !windows

package hub

import (
	"fmt"
	"os/exec"
	"syscall"
	"time"
)

type procHandle struct {
	pgid int
}

func prepareCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func attachChildProcess(cmd *exec.Cmd) (procHandle, error) {
	return procHandle{pgid: cmd.Process.Pid}, nil
}

func (h procHandle) stop(done <-chan struct{}, timeout time.Duration) error {
	if h.pgid <= 0 {
		return nil
	}
	_ = syscall.Kill(-h.pgid, syscall.SIGTERM)

	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	select {
	case <-done:
		return nil
	case <-time.After(timeout):
		_ = syscall.Kill(-h.pgid, syscall.SIGKILL)
		select {
		case <-done:
			return nil
		case <-time.After(2 * time.Second):
			return fmt.Errorf("timed out waiting for agy --hub process group %d", h.pgid)
		}
	}
}
