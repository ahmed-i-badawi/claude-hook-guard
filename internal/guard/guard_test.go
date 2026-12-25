package guard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckCommandBlocksDestructiveCommands(t *testing.T) {
	cases := []struct {
		name   string
		cmd    string
		ruleID string
	}{
		{"rm root", "rm -rf /", "rm-root"},
		{"rm root glob", "sudo rm -fr /*", "rm-root"},
		{"rm split flags home", "rm -r -f ~/", "rm-root"},
		{"kubectl delete -n prod", "kubectl delete deployment api -n prod", "kubectl-delete-prod"},
		{"kubectl delete --namespace=production", "kubectl delete --namespace=production pod/web", "kubectl-delete-prod"},
		{"kubectl delete all namespaces", "kubectl delete pods --all -A", "kubectl-delete-prod"},
		{"kubectl delete ns prod", "kubectl delete namespace prod", "kubectl-delete-prod"},
		{"terraform destroy", "terraform destroy -auto-approve", "terraform-destroy"},
		{"tofu apply destroy", "tofu apply -destroy", "terraform-destroy"},
		{"drop database", `psql "$DATABASE_URL" -c "DROP DATABASE analytics;"`, "drop-database"},
		{"force push main", "git push --force origin main", "git-force-push-main"},
		{"force push -f master", "git push -f origin master", "git-force-push-main"},
		{"plus refspec main", "git push origin +HEAD:main", "git-force-push-main"},
		{"chained command", "echo starting && terraform destroy", "terraform-destroy"},
		{"wrapped sh -c", `bash -c "rm -rf /"`, "rm-root"},
		{"disk wipe mkfs", "mkfs.ext4 /dev/sda1", "disk-wipe"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := CheckCommand(tc.cmd)
			if d.Allowed {
				t.Fatalf("expected command %q to be blocked, got allowed", tc.cmd)
			}
			if d.RuleID != tc.ruleID {
				t.Fatalf("expected rule %q, got %q (reason: %s)", tc.ruleID, d.RuleID, d.Reason)
			}
		})
	}
}

func TestCheckCommandAllowsSafeCommands(t *testing.T) {
	safe := []string{
		"rm -rf ./dist",
		"rm -rf /tmp/build-cache",
		"kubectl delete pod api-123 -n staging",
		"kubectl get pods -n prod",
		"terraform plan",
		"git push origin main",
		"git push --force-with-lease origin feat/add-tests",
		`psql "$DATABASE_URL" -c "SELECT count(*) FROM users;"`,
		"ls -la",
	}

	for _, cmd := range safe {
		t.Run(cmd, func(t *testing.T) {
			d := CheckCommand(cmd)
			if !d.Allowed {
				t.Fatalf("expected safe command %q to be allowed, blocked by %s: %s", cmd, d.RuleID, d.Reason)
			}
		})
	}
}

func TestEvaluateNonShellToolAllowed(t *testing.T) {
	payload := `{"session_id":"s1","tool_name":"Read","tool_input":{"file_path":"/etc/hosts"}}`
	_, d, err := Evaluate([]byte(payload))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !d.Allowed {
		t.Fatalf("expected Read tool to be allowed, got blocked: %s", d.Reason)
	}
}

func TestEvaluateInvalidJSON(t *testing.T) {
	if _, _, err := Evaluate([]byte(`{not-json`)); err == nil {
		t.Fatal("expected error for malformed JSON")
	}
}

func TestWriteAuditLog(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "nested", "audit.jsonl")

	raw := []byte(`{"session_id":"sess-42","cwd":"/repo","tool_name":"Bash","tool_input":{"command":"terraform destroy"}}`)
	in, d, err := Evaluate(raw)
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if d.Allowed {
		t.Fatal("expected block decision")
	}

	if err := WriteAuditLog(logPath, in, d); err != nil {
		t.Fatalf("WriteAuditLog failed: %v", err)
	}

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}

	var entry AuditEntry
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &entry); err != nil {
		t.Fatalf("invalid audit JSONL: %v", err)
	}
	if entry.Decision != "block" || entry.RuleID != "terraform-destroy" || entry.SessionID != "sess-42" {
		t.Fatalf("unexpected audit entry: %+v", entry)
	}
}

func TestAllowPatterns(t *testing.T) {
	compiled, err := CompileAllowPatterns([]string{
		`^kubectl delete pod debug-[a-z0-9]+ -n prod$`,
		`^git push --force-with-lease origin main$`,
		"",
	})
	if err != nil {
		t.Fatalf("CompileAllowPatterns failed: %v", err)
	}
	opts := Options{AllowPatterns: compiled}

	allowedCases := []string{
		"kubectl delete pod debug-123 -n prod",
		"git push --force-with-lease origin main",
		`bash -c "kubectl delete pod debug-abc -n prod"`,
	}
	for _, cmd := range allowedCases {
		d := CheckCommandWithOptions(cmd, opts)
		if !d.Allowed {
			t.Fatalf("expected %q to be allowed by allow pattern, got blocked (%s: %s)", cmd, d.RuleID, d.Reason)
		}
	}

	blockedCases := []struct {
		cmd    string
		ruleID string
	}{
		{"kubectl delete pod api-123 -n prod", "kubectl-delete-prod"},
		{"git push --force-with-lease origin main && rm -rf /", "git-force-push-main"},
		{"terraform destroy", "terraform-destroy"},
	}
	for _, tc := range blockedCases {
		d := CheckCommandWithOptions(tc.cmd, opts)
		if d.Allowed {
			t.Fatalf("expected %q to remain blocked", tc.cmd)
		}
		if d.RuleID != tc.ruleID {
			t.Fatalf("expected rule %q for %q, got %q", tc.ruleID, tc.cmd, d.RuleID)
		}
	}

	payload := `{"session_id":"s2","tool_name":"Bash","tool_input":{"command":"kubectl delete pod debug-99 -n prod"}}`
	_, d, err := EvaluateWithOptions([]byte(payload), opts)
	if err != nil {
		t.Fatalf("EvaluateWithOptions failed: %v", err)
	}
	if !d.Allowed {
		t.Fatalf("expected payload to be allowed, got blocked: %s", d.Reason)
	}
}

func TestCompileAllowPatternsInvalidRegex(t *testing.T) {
	if _, err := CompileAllowPatterns([]string{`[unclosed`}); err == nil {
		t.Fatal("expected error for invalid regex")
	}
}
