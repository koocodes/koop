package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestFormatLineEncodesCleanSingleLineJSON(t *testing.T) {
	line, err := FormatLine(Record{
		TSMs:      1700000000123,
		Service:   "stripe",
		Method:    "POST",
		Path:      `/v1/charges/"quoted"`,
		Outcome:   string(OutcomeAllow),
		Status:    200,
		LatencyMs: 4,
		BodyBytes: 42,
	})
	if err != nil {
		t.Fatalf("FormatLine failed: %v", err)
	}
	if !bytes.HasSuffix(line, []byte("\n")) {
		t.Fatalf("expected trailing newline, got %q", line)
	}
	jsonSlice := line[:len(line)-1]
	if bytes.IndexByte(jsonSlice, '\n') >= 0 {
		t.Fatalf("expected single line JSON, got %q", jsonSlice)
	}

	var rec Record
	if err := json.Unmarshal(jsonSlice, &rec); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	if rec.TSMs != 1700000000123 || rec.Service != "stripe" || rec.Method != "POST" ||
		rec.Path != `/v1/charges/"quoted"` || rec.Outcome != "allow" ||
		rec.Status != 200 || rec.LatencyMs != 4 || rec.BodyBytes != 42 {
		t.Fatalf("unexpected decoded record: %+v", rec)
	}
}

func TestAuditLoggerPermissionsAppendAndConcurrentWrites(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "nested", "audit.jsonl")

	// First session writes 1 line.
	logger1, err := NewFromConfig(nil, &logPath, ModeConfigured)
	if err != nil {
		t.Fatalf("NewFromConfig 1 failed: %v", err)
	}
	logger1.Log(Record{
		TSMs:      1000,
		Service:   "stripe",
		Method:    "GET",
		Path:      "/v1/charges",
		Outcome:   string(OutcomeAllow),
		Status:    200,
		LatencyMs: 2,
		BodyBytes: 0,
	})
	if runtime.GOOS != "windows" {
		st, err := logger1.file.Stat()
		if err != nil {
			t.Fatalf("stat failed: %v", err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions, got %o", st.Mode().Perm())
		}
	}
	logger1.Close()

	// Second session appends 16 concurrent lines without truncating existing line.
	logger2, err := NewFromConfig(nil, &logPath, ModeConfigured)
	if err != nil {
		t.Fatalf("NewFromConfig 2 failed: %v", err)
	}
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(workerIdx int) {
			defer wg.Done()
			for j := 0; j < 4; j++ {
				logger2.Log(Record{
					TSMs:      2000 + int64(workerIdx*10+j),
					Service:   "hubspot",
					Method:    "PATCH",
					Path:      "/crm/v3/objects/deals/1",
					Outcome:   string(OutcomeApproveOK),
					Status:    200,
					LatencyMs: 12,
					BodyBytes: 128,
				})
			}
		}(w)
	}
	wg.Wait()
	logger2.Close()

	content, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 17 {
		t.Fatalf("expected 17 lines, got %d", len(lines))
	}
	for i, line := range lines {
		var rec Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("line %d invalid JSON %q: %v", i, line, err)
		}
	}
}

func TestAuditLoggerSymlinkedParentDirAndNestedSubdirs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks require privileges on Windows")
	}
	tmp := t.TempDir()
	realDir := filepath.Join(tmp, "real_dir")
	linkDir := filepath.Join(tmp, "link_dir")
	if err := os.Mkdir(realDir, 0o755); err != nil {
		t.Fatalf("mkdir real_dir failed: %v", err)
	}
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatalf("symlink failed: %v", err)
	}

	// Direct file under symlinked directory.
	directPath := filepath.Join(linkDir, "audit.jsonl")
	logger1, err := NewFromConfig(nil, &directPath, ModeConfigured)
	if err != nil {
		t.Fatalf("NewFromConfig direct failed: %v", err)
	}
	logger1.Log(Record{
		TSMs:      3000,
		Service:   "stripe",
		Method:    "GET",
		Path:      "/v1/charges",
		Outcome:   string(OutcomeAllow),
		Status:    200,
		LatencyMs: 3,
		BodyBytes: 0,
	})
	st, err := logger1.file.Stat()
	if err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", st.Mode().Perm())
	}
	logger1.Close()

	directBytes, err := os.ReadFile(filepath.Join(realDir, "audit.jsonl"))
	if err != nil {
		t.Fatalf("read direct real file failed: %v", err)
	}
	var directRec Record
	if err := json.Unmarshal(bytes.TrimSuffix(directBytes, []byte("\n")), &directRec); err != nil {
		t.Fatalf("unmarshal direct failed: %v", err)
	}
	if directRec.TSMs != 3000 || directRec.Service != "stripe" || directRec.Path != "/v1/charges" {
		t.Fatalf("unexpected direct record: %+v", directRec)
	}

	// Nested subdirectories under symlinked directory.
	nestedPath := filepath.Join(linkDir, "nested", "deep", "audit.jsonl")
	logger2, err := NewFromConfig(nil, &nestedPath, ModeConfigured)
	if err != nil {
		t.Fatalf("NewFromConfig nested failed: %v", err)
	}
	logger2.Log(Record{
		TSMs:      4000,
		Service:   "stripe",
		Method:    "POST",
		Path:      "/v1/refunds",
		Outcome:   string(OutcomeApproveOK),
		Status:    200,
		LatencyMs: 15,
		BodyBytes: 64,
	})
	logger2.Close()

	nestedBytes, err := os.ReadFile(filepath.Join(realDir, "nested", "deep", "audit.jsonl"))
	if err != nil {
		t.Fatalf("read nested real file failed: %v", err)
	}
	var nestedRec Record
	if err := json.Unmarshal(bytes.TrimSuffix(nestedBytes, []byte("\n")), &nestedRec); err != nil {
		t.Fatalf("unmarshal nested failed: %v", err)
	}
	if nestedRec.TSMs != 4000 || nestedRec.Path != "/v1/refunds" || nestedRec.Outcome != "approve_ok" {
		t.Fatalf("unexpected nested record: %+v", nestedRec)
	}
}
