package guard

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// HookInput represents the JSON payload sent by Claude Code to PreToolUse hooks.
type HookInput struct {
	SessionID      string          `json:"session_id"`
	TranscriptPath string          `json:"transcript_path"`
	CWD            string          `json:"cwd"`
	HookEventName  string          `json:"hook_event_name"`
	ToolName       string          `json:"tool_name"`
	ToolInput      json.RawMessage `json:"tool_input"`
}

type bashToolInput struct {
	Command string `json:"command"`
}

// Decision describes whether a tool invocation is allowed, warned, or blocked.
type Decision struct {
	Allowed bool         `json:"allowed"`
	Action  PolicyAction `json:"action,omitempty"`
	RuleID  string       `json:"rule_id,omitempty"`
	Reason  string       `json:"reason,omitempty"`
	Command string       `json:"command,omitempty"`
}

// AuditEntry is one JSONL line written when --audit-log is enabled.
type AuditEntry struct {
	Timestamp string `json:"timestamp"`
	SessionID string `json:"session_id,omitempty"`
	CWD       string `json:"cwd,omitempty"`
	ToolName  string `json:"tool_name"`
	Command   string `json:"command,omitempty"`
	Decision  string `json:"decision"`
	RuleID    string `json:"rule_id,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

var (
	dropDatabaseRe = regexp.MustCompile(`(?i)\bDROP\s+DATABASE\b`)
	diskWipeRe     = regexp.MustCompile(`(?i)(?:^|[;&|(\s])(?:mkfs(?:\.[a-z0-9]+)?\s+|dd\b[^\n;|&]*\bof=/dev/(?:sd|nvme|vd|xvd|hd|disk))`)
)

// Options configures command evaluation behavior.
type Options struct {
	AllowPatterns []*regexp.Regexp
	Policy        *Policy
}

// CompileAllowPatterns compiles non-empty regex patterns for allow-listing commands.
func CompileAllowPatterns(patterns []string) ([]*regexp.Regexp, error) {
	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, pat := range patterns {
		if pat == "" {
			continue
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("invalid allow pattern %q: %w", pat, err)
		}
		compiled = append(compiled, re)
	}
	return compiled, nil
}

// Evaluate parses a PreToolUse JSON payload and evaluates shell commands.
func Evaluate(raw []byte) (HookInput, Decision, error) {
	return EvaluateWithOptions(raw, Options{})
}

// EvaluateWithOptions parses a PreToolUse JSON payload and evaluates shell commands using opts.
func EvaluateWithOptions(raw []byte, opts Options) (HookInput, Decision, error) {
	var in HookInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return HookInput{}, Decision{}, fmt.Errorf("invalid hook JSON: %w", err)
	}

	if !isShellTool(in.ToolName) {
		return in, Decision{
			Allowed: true,
			Action:  ActionAllow,
			Reason:  fmt.Sprintf("Non-shell tool %q is allowed.", in.ToolName),
		}, nil
	}

	var toolIn bashToolInput
	if len(in.ToolInput) > 0 {
		if err := json.Unmarshal(in.ToolInput, &toolIn); err != nil {
			return in, Decision{}, fmt.Errorf("invalid tool_input JSON: %w", err)
		}
	}

	decision := CheckCommandWithOptions(toolIn.Command, opts)
	return in, decision, nil
}

func isShellTool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "bash", "shell", "sh":
		return true
	default:
		return false
	}
}

// CheckCommand inspects a shell command string against destructive command rules.
func CheckCommand(command string) Decision {
	return CheckCommandWithOptions(command, Options{})
}

// CheckCommandWithOptions inspects a shell command string against policy rules, destructive rules, and allow patterns.
func CheckCommandWithOptions(command string, opts Options) Decision {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return Decision{Allowed: true, Action: ActionAllow, Command: command}
	}

	if matchesAllowPattern(trimmed, opts.AllowPatterns) {
		return Decision{
			Allowed: true,
			Action:  ActionAllow,
			RuleID:  "allow-pattern",
			Reason:  "Matched --allow-pattern exception.",
			Command: command,
		}
	}

	if r, ok := opts.Policy.matchAction(trimmed, ActionAllow); ok {
		return Decision{
			Allowed: true,
			Action:  ActionAllow,
			RuleID:  r.ID,
			Reason:  r.Message,
			Command: command,
		}
	}

	if r, ok := opts.Policy.matchAction(trimmed, ActionDeny); ok {
		return Decision{
			Allowed: false,
			Action:  ActionDeny,
			RuleID:  r.ID,
			Reason:  r.Message,
			Command: command,
		}
	}

	if dropDatabaseRe.MatchString(trimmed) {
		return Decision{
			Allowed: false,
			Action:  ActionDeny,
			RuleID:  "drop-database",
			Reason:  "Blocked destructive SQL command (DROP DATABASE).",
			Command: command,
		}
	}

	if diskWipeRe.MatchString(trimmed) {
		return Decision{
			Allowed: false,
			Action:  ActionDeny,
			RuleID:  "disk-wipe",
			Reason:  "Blocked destructive disk formatting or raw device write command.",
			Command: command,
		}
	}

	var nestedWarn *Decision
	for _, seg := range splitSegments(trimmed) {
		tokens := tokenize(seg)
		if len(tokens) == 0 {
			continue
		}

		// Strip optional leading sudo/env/command wrappers and unwrap sh -c "...".
		tokens = stripWrappers(tokens)
		if len(tokens) == 0 {
			continue
		}
		if inner, ok := unwrapShellDashC(tokens); ok {
			d := CheckCommandWithOptions(inner, opts)
			if !d.Allowed {
				return Decision{
					Allowed: false,
					Action:  ActionDeny,
					RuleID:  d.RuleID,
					Reason:  d.Reason,
					Command: command,
				}
			}
			if d.Action == ActionWarn && nestedWarn == nil {
				copied := d
				copied.Command = command
				nestedWarn = &copied
			}
			continue
		}

		if d := checkRmRoot(tokens, command); !d.Allowed {
			d.Action = ActionDeny
			return d
		}
		if d := checkKubectlDeleteProd(tokens, command); !d.Allowed {
			d.Action = ActionDeny
			return d
		}
		if d := checkTerraformDestroy(tokens, command); !d.Allowed {
			d.Action = ActionDeny
			return d
		}
		if d := checkGitForcePushMain(tokens, command); !d.Allowed {
			d.Action = ActionDeny
			return d
		}
	}

	if r, ok := opts.Policy.matchAction(trimmed, ActionWarn); ok {
		return Decision{
			Allowed: true,
			Action:  ActionWarn,
			RuleID:  r.ID,
			Reason:  r.Message,
			Command: command,
		}
	}
	if nestedWarn != nil {
		return *nestedWarn
	}

	return Decision{Allowed: true, Action: ActionAllow, Command: command}
}

func matchesAllowPattern(command string, patterns []*regexp.Regexp) bool {
	for _, re := range patterns {
		if re.MatchString(command) {
			return true
		}
	}
	return false
}

func checkRmRoot(tokens []string, fullCommand string) Decision {
	if baseCmd(tokens[0]) != "rm" {
		return Decision{Allowed: true}
	}

	recursive := false
	force := false
	endOfFlags := false
	var targets []string

	for _, tok := range tokens[1:] {
		if !endOfFlags && tok == "--" {
			endOfFlags = true
			continue
		}
		if !endOfFlags && strings.HasPrefix(tok, "--") {
			if tok == "--recursive" {
				recursive = true
			} else if tok == "--force" {
				force = true
			}
			continue
		}
		if !endOfFlags && strings.HasPrefix(tok, "-") && len(tok) > 1 {
			flags := tok[1:]
			if strings.ContainsAny(flags, "rR") {
				recursive = true
			}
			if strings.Contains(flags, "f") {
				force = true
			}
			continue
		}
		targets = append(targets, tok)
	}

	if !recursive || !force {
		return Decision{Allowed: true}
	}

	for _, target := range targets {
		if isDangerousRootTarget(target) {
			return Decision{
				Allowed: false,
				RuleID:  "rm-root",
				Reason:  fmt.Sprintf("Blocked recursive force delete targeting %q.", target),
				Command: fullCommand,
			}
		}
	}
	return Decision{Allowed: true}
}

func isDangerousRootTarget(target string) bool {
	clean := strings.TrimSpace(target)
	switch clean {
	case "/", "/*", "~", "~/", "$HOME", "$HOME/", "${HOME}", "${HOME}/":
		return true
	default:
		return false
	}
}

func checkKubectlDeleteProd(tokens []string, fullCommand string) Decision {
	if baseCmd(tokens[0]) != "kubectl" {
		return Decision{Allowed: true}
	}

	subIdx := -1
	for i := 1; i < len(tokens); i++ {
		if !strings.HasPrefix(tokens[i], "-") {
			subIdx = i
			break
		}
		// Skip value token for common global flags like --context prod or -n prod.
		if (tokens[i] == "-n" || tokens[i] == "--namespace" || tokens[i] == "--context" || tokens[i] == "--kubeconfig") && i+1 < len(tokens) {
			i++
		}
	}
	if subIdx == -1 || tokens[subIdx] != "delete" {
		return Decision{Allowed: true}
	}

	for i := 1; i < len(tokens); i++ {
		tok := tokens[i]
		lower := strings.ToLower(tok)

		if lower == "-a" || tok == "-A" || lower == "--all-namespaces" {
			return Decision{
				Allowed: false,
				RuleID:  "kubectl-delete-prod",
				Reason:  "Blocked kubectl delete across all namespaces.",
				Command: fullCommand,
			}
		}

		if (tok == "-n" || tok == "--namespace") && i+1 < len(tokens) {
			if isProdNamespace(tokens[i+1]) {
				return Decision{
					Allowed: false,
					RuleID:  "kubectl-delete-prod",
					Reason:  fmt.Sprintf("Blocked kubectl delete in production namespace %q.", tokens[i+1]),
					Command: fullCommand,
				}
			}
			i++
			continue
		}

		if strings.HasPrefix(lower, "--namespace=") {
			ns := strings.SplitN(tok, "=", 2)[1]
			if isProdNamespace(ns) {
				return Decision{
					Allowed: false,
					RuleID:  "kubectl-delete-prod",
					Reason:  fmt.Sprintf("Blocked kubectl delete in production namespace %q.", ns),
					Command: fullCommand,
				}
			}
		}
		if strings.HasPrefix(tok, "-n") && len(tok) > 2 {
			ns := strings.TrimPrefix(tok[2:], "=")
			if isProdNamespace(ns) {
				return Decision{
					Allowed: false,
					RuleID:  "kubectl-delete-prod",
					Reason:  fmt.Sprintf("Blocked kubectl delete in production namespace %q.", ns),
					Command: fullCommand,
				}
			}
		}
	}

	// Also catch `kubectl delete ns prod` / `kubectl delete namespace production`.
	for i := subIdx + 1; i+1 < len(tokens); i++ {
		res := strings.ToLower(tokens[i])
		if res == "ns" || res == "namespace" || res == "namespaces" {
			if isProdNamespace(tokens[i+1]) {
				return Decision{
					Allowed: false,
					RuleID:  "kubectl-delete-prod",
					Reason:  fmt.Sprintf("Blocked deletion of production namespace %q.", tokens[i+1]),
					Command: fullCommand,
				}
			}
		}
	}

	return Decision{Allowed: true}
}

func isProdNamespace(ns string) bool {
	switch strings.ToLower(strings.TrimSpace(ns)) {
	case "prod", "production":
		return true
	default:
		return false
	}
}

func checkTerraformDestroy(tokens []string, fullCommand string) Decision {
	cmd := baseCmd(tokens[0])
	if cmd != "terraform" && cmd != "tofu" {
		return Decision{Allowed: true}
	}

	subcmd := ""
	hasDestroyFlag := false
	for _, tok := range tokens[1:] {
		if strings.HasPrefix(tok, "-") {
			if tok == "-destroy" || tok == "--destroy" {
				hasDestroyFlag = true
			}
			continue
		}
		if subcmd == "" {
			subcmd = tok
		}
	}

	if subcmd == "destroy" || (subcmd == "apply" && hasDestroyFlag) {
		return Decision{
			Allowed: false,
			RuleID:  "terraform-destroy",
			Reason:  fmt.Sprintf("Blocked infrastructure destroy command (%s %s).", cmd, subcmd),
			Command: fullCommand,
		}
	}
	return Decision{Allowed: true}
}

func checkGitForcePushMain(tokens []string, fullCommand string) Decision {
	if baseCmd(tokens[0]) != "git" {
		return Decision{Allowed: true}
	}

	pushIdx := -1
	for i := 1; i < len(tokens); i++ {
		tok := tokens[i]
		if !strings.HasPrefix(tok, "-") {
			pushIdx = i
			break
		}
		if (tok == "-C" || tok == "--git-dir" || tok == "--work-tree" || tok == "-c") && i+1 < len(tokens) {
			i++
		}
	}
	if pushIdx == -1 || tokens[pushIdx] != "push" {
		return Decision{Allowed: true}
	}

	forced := false
	targetsMain := false

	for _, tok := range tokens[pushIdx+1:] {
		if tok == "-f" || tok == "--force" || tok == "--force-with-lease" ||
			strings.HasPrefix(tok, "--force-with-lease=") || tok == "--force-if-includes" {
			forced = true
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		if strings.HasPrefix(tok, "+") {
			ref := strings.TrimPrefix(tok, "+")
			if isMainBranchRef(ref) {
				forced = true
				targetsMain = true
			}
			continue
		}
		if isMainBranchRef(tok) {
			targetsMain = true
		}
	}

	if forced && targetsMain {
		return Decision{
			Allowed: false,
			RuleID:  "git-force-push-main",
			Reason:  "Blocked force-push to main/master branch.",
			Command: fullCommand,
		}
	}
	return Decision{Allowed: true}
}

func isMainBranchRef(ref string) bool {
	if idx := strings.LastIndex(ref, ":"); idx >= 0 {
		ref = ref[idx+1:]
	}
	ref = strings.TrimPrefix(ref, "refs/heads/")
	ref = strings.TrimPrefix(ref, "origin/")
	return ref == "main" || ref == "master"
}

// WriteAuditLog appends a JSONL audit entry to logPath.
func WriteAuditLog(logPath string, in HookInput, d Decision) error {
	if strings.TrimSpace(logPath) == "" {
		return nil
	}
	dir := filepath.Dir(logPath)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}

	status := "allow"
	if d.Action == ActionWarn {
		status = "warn"
	} else if !d.Allowed {
		status = "block"
	}
	entry := AuditEntry{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		SessionID: in.SessionID,
		CWD:       in.CWD,
		ToolName:  in.ToolName,
		Command:   d.Command,
		Decision:  status,
		RuleID:    d.RuleID,
		Reason:    d.Reason,
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}

	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	_, err = f.Write(append(line, '\n'))
	return err
}

func baseCmd(tok string) string {
	return filepath.Base(tok)
}

func stripWrappers(tokens []string) []string {
	for len(tokens) > 0 {
		cmd := baseCmd(tokens[0])
		if cmd == "sudo" || cmd == "command" || cmd == "nohup" {
			tokens = tokens[1:]
			for len(tokens) > 0 && strings.HasPrefix(tokens[0], "-") {
				tokens = tokens[1:]
			}
			continue
		}
		if cmd == "env" {
			tokens = tokens[1:]
			for len(tokens) > 0 && (strings.HasPrefix(tokens[0], "-") || strings.Contains(tokens[0], "=")) {
				tokens = tokens[1:]
			}
			continue
		}
		break
	}
	return tokens
}

func unwrapShellDashC(tokens []string) (string, bool) {
	if len(tokens) < 3 {
		return "", false
	}
	cmd := baseCmd(tokens[0])
	if cmd != "bash" && cmd != "sh" && cmd != "zsh" {
		return "", false
	}
	for i := 1; i+1 < len(tokens); i++ {
		if tokens[i] == "-c" || tokens[i] == "-lc" {
			return tokens[i+1], true
		}
	}
	return "", false
}

func splitSegments(s string) []string {
	var segments []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			cur.WriteByte(c)
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(c)
			continue
		}
		if !inSingle && !inDouble {
			if c == ';' || c == '\n' || c == '|' || c == '&' {
				if seg := strings.TrimSpace(cur.String()); seg != "" {
					segments = append(segments, seg)
				}
				cur.Reset()
				if (c == '|' || c == '&') && i+1 < len(s) && s[i+1] == c {
					i++
				}
				continue
			}
		}
		cur.WriteByte(c)
	}
	if seg := strings.TrimSpace(cur.String()); seg != "" {
		segments = append(segments, seg)
	}
	return segments
}

func tokenize(s string) []string {
	var tokens []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	hasToken := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			hasToken = true
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
			hasToken = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			hasToken = true
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			hasToken = true
			continue
		}
		if !inSingle && !inDouble && (c == ' ' || c == '\t') {
			if hasToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				hasToken = false
			}
			continue
		}
		cur.WriteByte(c)
		hasToken = true
	}
	if hasToken {
		tokens = append(tokens, cur.String())
	}
	return tokens
}
