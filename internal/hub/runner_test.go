package hub

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestExtractToken(t *testing.T) {
	cases := []struct {
		line  string
		port  int
		token string
		ok    bool
	}{
		{
			line:  "Open in your browser:  http://localhost:4400/#t=0ae7674fdca18828eabcb8e01cb66856",
			port:  4400,
			token: "0ae7674fdca18828eabcb8e01cb66856",
			ok:    true,
		},
		{
			line:  "\x1b[32mOpen in your browser:\x1b[0m \x1b[36mhttp://127.0.0.1:14405/#t=AbC_123-xyz\x1b[0m",
			port:  14405,
			token: "AbC_123-xyz",
			ok:    true,
		},
		{
			// Exact ConPTY line observed from agy.exe (CSI + OSC sequences + trailing erase)
			line:  "\x1b]0;D:\\Dev\\cpp_dev\\bin\\agy.exe\a  ➜  Open in your browser:  http://localhost:44327/#t=4936d41c06d9e3ade140fecd5a9de5ec\x1b[51X\r",
			port:  44327,
			token: "4936d41c06d9e3ade140fecd5a9de5ec",
			ok:    true,
		},
		{
			line:  "Listening on http://localhost:4400",
			ok:    false,
		},
		{
			line:  "random log line without url",
			ok:    false,
		},
	}

	for _, tc := range cases {
		port, token, ok := ExtractToken(tc.line)
		if ok != tc.ok || port != tc.port || token != tc.token {
			t.Fatalf("ExtractToken(%q) = (%d, %q, %v), want (%d, %q, %v)",
				tc.line, port, token, ok, tc.port, tc.token, tc.ok)
		}
	}
}

func TestPickFreePort(t *testing.T) {
	p, err := PickFreePort()
	if err != nil {
		t.Fatalf("PickFreePort failed: %v", err)
	}
	if p <= 0 || p > 65535 {
		t.Fatalf("unexpected port: %d", p)
	}
}

// TestHelperHubProcess acts as a stand-in for `agy --hub` during Runner tests.
func TestHelperHubProcess(t *testing.T) {
	if os.Getenv("AGY_AUTH_TEST_HELPER") != "1" {
		return
	}
	port := os.Getenv("AGY_AUTH_TEST_PORT")
	if port == "" {
		port = "14400"
	}
	fmt.Printf("Starting mock hub on port %s\n", port)
	fmt.Printf("Open in your browser: http://localhost:%s/#t=deadbeef00112233445566778899aabb\n", port)
	_ = os.Stdout.Sync()
	time.Sleep(30 * time.Second)
	os.Exit(0)
}

func TestRunnerLifecycle(t *testing.T) {
	freePort, err := PickFreePort()
	if err != nil {
		t.Fatal(err)
	}

	var out syncBuffer
	runner := NewRunner(Options{
		Binary:  os.Args[0],
		HubPort: freePort,
		Output:  &out,
		Env:     append(os.Environ(), "AGY_AUTH_TEST_HELPER=1", "AGY_AUTH_TEST_PORT="+strconv.Itoa(freePort)),
		OverrideArgs: func(hubPort int) []string {
			return []string{"-test.run=^TestHelperHubProcess$"}
		},
	})

	if err := runner.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() {
		_ = runner.Stop(3 * time.Second)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	snap, err := runner.WaitReady(ctx)
	if err != nil {
		t.Fatalf("WaitReady failed: %v (output=%q)", err, out.String())
	}
	if !snap.Ready || snap.Port != freePort || snap.Token != "deadbeef00112233445566778899aabb" || snap.BootID == "" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if !strings.Contains(out.String(), "Open in your browser:") {
		t.Fatalf("expected child output forwarded to Output, got: %q", out.String())
	}

	if err := runner.Stop(3 * time.Second); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	select {
	case <-runner.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("expected Done channel to close after Stop")
	}
}
