// Package audit writes redacted append-only JSONL audit records.
package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Outcome describes the proxy outcome of an audited request.
type Outcome string

const (
	OutcomeAllow            Outcome = "allow"
	OutcomeDeny             Outcome = "deny"
	OutcomeApproveOK        Outcome = "approve_ok"
	OutcomeApproveDeny      Outcome = "approve_deny"
	OutcomeApproveTimeout   Outcome = "approve_timeout"
	OutcomeBreakerTripped   Outcome = "breaker_tripped"
	OutcomeUpstreamError    Outcome = "upstream_error"
	OutcomeBadRequest       Outcome = "bad_request"
	OutcomeNotFound         Outcome = "not_found"
	OutcomeMethodNotAllowed Outcome = "method_not_allowed"
	OutcomePayloadTooLarge  Outcome = "payload_too_large"
	OutcomeApprovalCallback Outcome = "approval_callback"
)

// Record represents a single JSONL audit log line without secrets, queries, or bodies.
type Record struct {
	TSMs      int64  `json:"ts_ms"`
	Service   string `json:"service"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	Outcome   string `json:"outcome"`
	Status    uint16 `json:"status"`
	LatencyMs int64  `json:"latency_ms"`
	BodyBytes uint64 `json:"body_bytes"`
}

// InitMode controls whether audit logging is active or disabled (e.g. --check).
type InitMode int

const (
	ModeConfigured InitMode = iota
	ModeDisabled
)

const (
	maxLineBytes  = 2048
	auditFileMode = 0o600
)

type targetKind int

const (
	targetNone targetKind = iota
	targetStderr
	targetFile
)

// Logger is a thread-safe append-only JSONL audit logger.
type Logger struct {
	mu     sync.Mutex
	target targetKind
	file   *os.File
}

// NewDisabled returns an inactive audit logger.
func NewDisabled() *Logger {
	return &Logger{target: targetNone}
}

// NewStderr returns an audit logger writing lines to stderr.
func NewStderr() *Logger {
	return &Logger{target: targetStderr}
}

// NewFromConfig opens an append-only 0600 file if auditLogPath is set, falls back to
// stderr if nil/empty, or disables logging when mode == ModeDisabled.
func NewFromConfig(envLookup func(string) (string, bool), auditLogPath *string, mode InitMode) (*Logger, error) {
	if mode == ModeDisabled {
		return NewDisabled(), nil
	}
	if auditLogPath == nil || *auditLogPath == "" {
		return NewStderr(), nil
	}

	path, err := expandPath(envLookup, *auditLogPath)
	if err != nil {
		return nil, err
	}

	f, err := openAppendFile(path)
	if err != nil {
		return nil, err
	}
	return &Logger{
		target: targetFile,
		file:   f,
	}, nil
}

// FormatLine serializes rec as compact single-line JSON terminated by a newline.
func FormatLine(rec Record) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rec); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Log serializes and writes rec atomically under the logger mutex.
func (l *Logger) Log(rec Record) {
	if l == nil || l.target == targetNone {
		return
	}

	line, err := FormatLine(rec)
	if err != nil {
		return
	}
	if len(line) > maxLineBytes {
		truncated := rec
		if len(truncated.Path) > 512 {
			truncated.Path = truncated.Path[:512]
		}
		line, err = FormatLine(truncated)
		if err != nil || len(line) > maxLineBytes {
			return
		}
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	switch l.target {
	case targetStderr:
		_, _ = os.Stderr.Write(line)
	case targetFile:
		if l.file != nil {
			_, _ = l.file.Write(line)
		}
	}
}

// Flush syncs the underlying audit file to disk if logging to a file.
func (l *Logger) Flush() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.target == targetFile && l.file != nil {
		_ = l.file.Sync()
	}
}

// Close syncs and closes the audit file if logging to a file.
func (l *Logger) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.target == targetFile && l.file != nil {
		_ = l.file.Sync()
		_ = l.file.Close()
		l.file = nil
	}
	l.target = targetNone
}

func expandPath(envLookup func(string) (string, bool), rawPath string) (string, error) {
	if strings.HasPrefix(rawPath, "~/") {
		if envLookup == nil {
			envLookup = os.LookupEnv
		}
		home, ok := envLookup("HOME")
		if !ok || home == "" {
			return "", errors.New("HOME environment variable missing or empty")
		}
		return filepath.Join(home, rawPath[2:]), nil
	}
	return rawPath, nil
}

func openAppendFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, auditFileMode)
	if err == nil {
		return f, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	parent := filepath.Dir(path)
	if parent != "" && parent != "." && parent != "/" {
		if mkErr := os.MkdirAll(parent, 0o755); mkErr != nil {
			return nil, mkErr
		}
	}
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, auditFileMode)
}
