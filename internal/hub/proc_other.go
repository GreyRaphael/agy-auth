//go:build !windows && !linux

package hub

import (
	"fmt"
	"io"
	"os/exec"
	"syscall"
	"time"
)

func startProcess(exePath string, args []string, opts Options) (*runningProc, error) {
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
		},
	}, nil
}
