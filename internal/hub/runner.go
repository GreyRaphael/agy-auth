package hub

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"sync"
	"time"
)

var (
	ansiRE  = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
	tokenRE = regexp.MustCompile(`(?i)https?://(?:localhost|127\.0\.0\.1):(\d+)/?#t=([A-Za-z0-9_-]+)`)
)

// Options configures how Runner launches and supervises `agy --hub`.
type Options struct {
	Binary    string
	HubPort   int
	ExtraArgs []string
	WorkDir   string
	Env       []string
	Output    io.Writer
	// OverrideArgs, when non-nil, replaces the default `["--hub", "--hub-port", ...]`
	// arguments (used by unit tests with a helper process).
	OverrideArgs func(hubPort int) []string
}

// Snapshot is an immutable view of the current managed hub process state.
type Snapshot struct {
	Port   int
	Token  string
	BootID string
	Ready  bool
}

// Runner owns the lifecycle of a single `agy --hub` child process and extracts
// its runtime `#t=<token>` from stdout/stderr without persisting it to disk.
type Runner struct {
	opts Options

	mu       sync.RWMutex
	snapshot Snapshot
	readyCh  chan struct{}
	doneCh   chan struct{}
	waitErr  error

	cmd    *exec.Cmd
	handle procHandle
	outMu  sync.Mutex
	out    io.Writer
}

// NewRunner constructs a Runner. Call Start before querying State or WaitReady.
func NewRunner(opts Options) *Runner {
	out := opts.Output
	if out == nil {
		out = os.Stdout
	}
	return &Runner{
		opts:    opts,
		readyCh: make(chan struct{}),
		doneCh:  make(chan struct{}),
		out:     out,
	}
}

// PickFreePort asks the OS for an unused local TCP port on 127.0.0.1.
func PickFreePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("allocate free loopback port: %w", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

// ExtractToken strips ANSI escape codes and extracts (port, token) from an `agy --hub` log line.
func ExtractToken(line string) (int, string, bool) {
	clean := ansiRE.ReplaceAllString(line, "")
	m := tokenRE.FindStringSubmatch(clean)
	if len(m) != 3 {
		return 0, "", false
	}
	port, err := strconv.Atoi(m[1])
	if err != nil || port <= 0 || port > 65535 {
		return 0, "", false
	}
	return port, m[2], true
}

func randomBootID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Start launches `agy --hub` on the configured (or dynamically allocated) loopback port.
func (r *Runner) Start() error {
	port := r.opts.HubPort
	if port == 0 {
		p, err := PickFreePort()
		if err != nil {
			return err
		}
		port = p
	}

	var args []string
	if r.opts.OverrideArgs != nil {
		args = r.opts.OverrideArgs(port)
	} else {
		args = make([]string, 0, 3+len(r.opts.ExtraArgs))
		args = append(args, "--hub", "--hub-port", strconv.Itoa(port))
		args = append(args, r.opts.ExtraArgs...)
	}

	cmd := exec.Command(r.opts.Binary, args...)
	if r.opts.WorkDir != "" {
		cmd.Dir = r.opts.WorkDir
	}
	if len(r.opts.Env) > 0 {
		cmd.Env = r.opts.Env
	}
	prepareCmd(cmd)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("create stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return fmt.Errorf("create stderr pipe: %w", err)
	}

	r.mu.Lock()
	r.snapshot = Snapshot{
		Port:   port,
		BootID: randomBootID(),
	}
	r.mu.Unlock()

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", r.opts.Binary, err)
	}
	r.cmd = cmd

	handle, err := attachChildProcess(cmd)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("attach process supervisor: %w", err)
	}
	r.handle = handle

	var wg sync.WaitGroup
	wg.Add(2)
	go r.scanStream(stdout, &wg)
	go r.scanStream(stderr, &wg)

	go func() {
		wg.Wait()
		err := cmd.Wait()
		r.mu.Lock()
		r.waitErr = err
		r.mu.Unlock()
		close(r.doneCh)
	}()

	return nil
}

func (r *Runner) scanStream(rc io.ReadCloser, wg *sync.WaitGroup) {
	defer wg.Done()
	scanner := bufio.NewScanner(rc)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		r.writeLine(line)
		if port, token, ok := ExtractToken(line); ok {
			r.setToken(port, token)
		}
	}
}

func (r *Runner) writeLine(line string) {
	r.outMu.Lock()
	defer r.outMu.Unlock()
	_, _ = io.WriteString(r.out, line+"\n")
}

func (r *Runner) setToken(port int, token string) {
	r.mu.Lock()
	wasReady := r.snapshot.Ready
	if port > 0 {
		r.snapshot.Port = port
	}
	r.snapshot.Token = token
	r.snapshot.Ready = true
	if wasReady {
		// Token changed during runtime: bump BootID so clients re-sync.
		r.snapshot.BootID = randomBootID()
	}
	r.mu.Unlock()

	if !wasReady {
		close(r.readyCh)
	}
}

// State returns the latest hub port, token, bootID, and readiness flag.
func (r *Runner) State() Snapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.snapshot
}

// WaitReady blocks until the initial hub token is captured, the child exits, or ctx is canceled.
func (r *Runner) WaitReady(ctx context.Context) (Snapshot, error) {
	select {
	case <-r.readyCh:
		return r.State(), nil
	case <-r.doneCh:
		return r.State(), fmt.Errorf("agy --hub exited before emitting token: %w", r.Err())
	case <-ctx.Done():
		return r.State(), ctx.Err()
	}
}

// Done is closed once the managed child process has exited and its pipes drained.
func (r *Runner) Done() <-chan struct{} {
	return r.doneCh
}

// Err returns the exit error of the child process after Done is closed.
func (r *Runner) Err() error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.waitErr == nil {
		return errors.New("process exited with status 0")
	}
	return r.waitErr
}

// Stop terminates the managed `agy --hub` process tree and waits up to timeout.
func (r *Runner) Stop(timeout time.Duration) error {
	if r.cmd == nil || r.cmd.Process == nil {
		return nil
	}
	return r.handle.stop(r.doneCh, timeout)
}
