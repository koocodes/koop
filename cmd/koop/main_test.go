package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestParseCLI(t *testing.T) {
	opts, err := parseCLI([]string{"koop", "--host", "0.0.0.0", "--port", "9090", "--workers", "16", "--queue-cap", "128"})
	if err != nil {
		t.Fatalf("parseCLI failed: %v", err)
	}
	if opts.Command != CmdServe || !opts.ConfigSource.DefaultHome ||
		*opts.HostOverride != "0.0.0.0" || *opts.PortOverride != 9090 ||
		*opts.WorkerCountOverride != 16 || *opts.QueueCapacityOverride != 128 {
		t.Fatalf("unexpected CLIOptions: %+v", opts)
	}

	opts, err = parseCLI([]string{"koop", "--check", "--config", "custom.json"})
	if err != nil || opts.Command != CmdCheck || opts.ConfigSource.DefaultHome || opts.ConfigSource.Path != "custom.json" {
		t.Fatalf("unexpected --check options: %+v, err=%v", opts, err)
	}

	opts, err = parseCLI([]string{"koop", "--version"})
	if err != nil || opts.Command != CmdVersion {
		t.Fatalf("unexpected --version options: %+v, err=%v", opts, err)
	}

	opts, err = parseCLI([]string{"koop", "-V"})
	if err != nil || opts.Command != CmdVersion {
		t.Fatalf("unexpected -V options: %+v, err=%v", opts, err)
	}

	opts, err = parseCLI([]string{"koop", "positional.json"})
	if err != nil || opts.ConfigSource.Path != "positional.json" {
		t.Fatalf("unexpected positional options: %+v, err=%v", opts, err)
	}

	errCases := []struct {
		args []string
		want error
	}{
		{[]string{"koop", "--port"}, ErrMissingFlagValue},
		{[]string{"koop", "--prot", "9000"}, ErrUnknownFlag},
		{[]string{"koop", "--check", "--version"}, ErrConflictingFlags},
		{[]string{"koop", "-V", "--check"}, ErrConflictingFlags},
		{[]string{"koop", "a.json", "b.json"}, ErrUnexpectedArgument},
		{[]string{"koop", "-c", "a.json", "--config", "b.json"}, ErrUnexpectedArgument},
	}
	for _, tc := range errCases {
		if _, err := parseCLI(tc.args); !errors.Is(err, tc.want) {
			t.Fatalf("args %v: expected %v, got %v", tc.args, tc.want, err)
		}
	}
}

func TestHTTPServerIdleTimeoutAndKeepAliveCloseCleanly(t *testing.T) {
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_, _ = w.Write([]byte("ok"))
			return
		}
		http.NotFound(w, r)
	})

	srv := newHTTPServer(mux, ServerConfig{
		Host:         "127.0.0.1",
		Port:         0,
		WorkerCount:  64,
		QueueCapacity: 1024,
	})
	srv.ReadHeaderTimeout = 50 * time.Millisecond
	srv.IdleTimeout = 50 * time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer srv.Shutdown(context.Background())
	go func() {
		_ = srv.Serve(ln)
	}()

	// 1. Idle first-read timeout closes connection cleanly.
	idleConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial idle failed: %v", err)
	}
	_ = idleConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var one [1]byte
	if _, err := idleConn.Read(one[:]); !errors.Is(err, io.EOF) {
		idleConn.Close()
		t.Fatalf("expected EOF on idle header timeout, got %v", err)
	}
	idleConn.Close()

	// 2. Request/response followed by idle keep-alive timeout.
	kaConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial keepalive failed: %v", err)
	}
	defer kaConn.Close()
	_ = kaConn.SetDeadline(time.Now().Add(2 * time.Second))

	if _, err := io.WriteString(kaConn, "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	br := bufio.NewReader(kaConn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("ReadResponse failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.EqualFold(string(body), "ok") {
		t.Fatalf("unexpected response: %d %q", resp.StatusCode, body)
	}

	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF on idle keep-alive timeout, got %v", err)
	}
}
