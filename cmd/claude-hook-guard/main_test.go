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

func TestCLIPolicyFileAndExplain(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	policyJSON := `{
  "rules": [
    {
      "id": "allow-debug-pod",
      "action": "allow",
      "pattern": "^kubectl delete pod debug-[0-9]+ -n prod$",
      "message": "Allow deleting numbered debug pods."
    },
    {
      "id": "deny-npm-publish",
      "action": "deny",
      "pattern": "\\bnpm\\s+publish\\b",
      "message": "Blocked direct npm publish."
    },
    {
      "id": "warn-chmod-777",
      "action": "warn",
      "pattern": "\\bchmod\\s+777\\b",
      "message": "Avoid chmod 777."
    }
  ]
}`
	if err := os.WriteFile(policyPath, []byte(policyJSON), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	t.Run("policy deny blocks with exit 2", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		payload := `{"tool_name":"Bash","tool_input":{"command":"npm publish --access public"}}`
		code := run([]string{"--policy-file", policyPath}, strings.NewReader(payload), &out, &errBuf)
		if code != 2 {
			t.Fatalf("expected exit 2, got %d (stderr=%s)", code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "[claude-hook-guard:deny-npm-publish] Blocked direct npm publish.") {
			t.Fatalf("unexpected stderr: %s", errBuf.String())
		}
	})

	t.Run("policy warn exits 0 with warning on stderr", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		auditPath := filepath.Join(dir, "warn-audit.jsonl")
		payload := `{"tool_name":"Bash","tool_input":{"command":"chmod 777 run.sh"}}`
		code := run([]string{"--policy-file", policyPath, "--audit-log", auditPath}, strings.NewReader(payload), &out, &errBuf)
		if code != 0 {
			t.Fatalf("expected exit 0 for warn, got %d (stderr=%s)", code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "[claude-hook-guard:warn-chmod-777] WARNING: Avoid chmod 777.") {
			t.Fatalf("unexpected warn stderr: %s", errBuf.String())
		}
		auditBytes, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatalf("read audit log: %v", err)
		}
		if !strings.Contains(string(auditBytes), `"decision":"warn"`) {
			t.Fatalf("expected warn decision in audit log, got %s", string(auditBytes))
		}
	})

	t.Run("explain prints rule_id, decision, and reason for dry-run", func(t *testing.T) {
		auditPath := filepath.Join(dir, "dry-run-audit.jsonl")
		cases := []struct {
			name    string
			cmd     string
			wantOut []string
		}{
			{
				name:    "policy deny",
				cmd:     "npm publish",
				wantOut: []string{"decision: deny", "rule_id:  deny-npm-publish", "reason:   Blocked direct npm publish."},
			},
			{
				name:    "policy warn",
				cmd:     "chmod 777 run.sh",
				wantOut: []string{"decision: warn", "rule_id:  warn-chmod-777", "reason:   Avoid chmod 777."},
			},
			{
				name:    "policy allow",
				cmd:     "kubectl delete pod debug-42 -n prod",
				wantOut: []string{"decision: allow", "rule_id:  allow-debug-pod", "reason:   Allow deleting numbered debug pods."},
			},
			{
				name:    "built-in deny",
				cmd:     "rm -rf /",
				wantOut: []string{"decision: deny", "rule_id:  rm-root"},
			},
			{
				name:    "default allow",
				cmd:     "git status",
				wantOut: []string{"decision: allow", "rule_id:  none", "reason:   No matching deny or warn rules."},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var out, errBuf bytes.Buffer
				payload := `{"tool_name":"Bash","tool_input":{"command":"` + tc.cmd + `"}}`
				code := run([]string{"--policy-file", policyPath, "--audit-log", auditPath, "--explain"}, strings.NewReader(payload), &out, &errBuf)
				if code != 0 {
					t.Fatalf("expected exit 0 in --explain mode, got %d (stderr=%s)", code, errBuf.String())
				}
				for _, want := range tc.wantOut {
					if !strings.Contains(out.String(), want) {
						t.Fatalf("expected explain output to contain %q, got:\n%s", want, out.String())
					}
				}
				if errBuf.Len() != 0 {
					t.Fatalf("expected empty stderr in --explain mode, got %q", errBuf.String())
				}
			})
		}

		if _, err := os.Stat(auditPath); !os.IsNotExist(err) {
			t.Fatalf("expected --explain dry-run not to write audit log, stat err=%v", err)
		}
	})

	t.Run("missing policy file returns exit 1", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := run([]string{"--policy-file", filepath.Join(dir, "missing.json")}, strings.NewReader(`{}`), &out, &errBuf)
		if code != 1 {
			t.Fatalf("expected exit 1, got %d", code)
		}
	})
}
