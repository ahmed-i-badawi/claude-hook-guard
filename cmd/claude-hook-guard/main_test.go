package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIAllowPatternRepeatableAndCSV(t *testing.T) {
	payload := `{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"kubectl delete pod tmp-debug -n prod"}}`

	// Blocked without --allow-pattern.
	var out, errBuf bytes.Buffer
	code := run(nil, strings.NewReader(payload), &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 without allow-pattern, got %d (stderr: %s)", code, errBuf.String())
	}

	// Allowed with repeatable --allow-pattern flags.
	out.Reset()
	errBuf.Reset()
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	code = run(
		[]string{
			"--audit-log", auditPath,
			"--allow-pattern", `^git push --force-with-lease origin main$`,
			"--allow-pattern", `^kubectl delete pod tmp-[a-z]+ -n prod$`,
		},
		strings.NewReader(payload),
		&out,
		&errBuf,
	)
	if code != 0 {
		t.Fatalf("expected exit 0 with repeatable allow-pattern, got %d (stderr: %s)", code, errBuf.String())
	}

	auditData, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if !strings.Contains(string(auditData), `"decision":"allow"`) {
		t.Fatalf("expected allow audit record, got %s", string(auditData))
	}

	// Allowed with comma-separated --allow-pattern.
	out.Reset()
	errBuf.Reset()
	code = run(
		[]string{"--allow-pattern", `^terraform destroy$,^kubectl delete pod tmp-[a-z]+ -n prod$`},
		strings.NewReader(payload),
		&out,
		&errBuf,
	)
	if code != 0 {
		t.Fatalf("expected exit 0 with comma-separated allow-pattern, got %d (stderr: %s)", code, errBuf.String())
	}
}

func TestCLIAllowPatternInvalidRegex(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"--allow-pattern", `[bad`}, strings.NewReader(`{}`), &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 on invalid regex, got %d", code)
	}
	if !strings.Contains(errBuf.String(), "invalid allow pattern") {
		t.Fatalf("expected invalid allow pattern error, got %s", errBuf.String())
	}
}
