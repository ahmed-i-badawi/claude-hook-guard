package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ahmed-i-badawi/claude-hook-guard/internal/guard"
)

const version = "1.0.0"

type patternListFlag []string

func (p *patternListFlag) String() string {
	return strings.Join(*p, ",")
}

func (p *patternListFlag) Set(val string) error {
	for _, part := range strings.Split(val, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			*p = append(*p, trimmed)
		}
	}
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("claude-hook-guard", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var allowPatterns patternListFlag
	auditLog := fs.String("audit-log", "", "Path to append JSONL audit records")
	showVersion := fs.Bool("version", false, "Print version and exit")
	fs.Var(&allowPatterns, "allow-pattern", "Regex of safe command exceptions (repeatable or comma-separated)")
	fs.Usage = func() {
		fmt.Fprintf(stderr, `claude-hook-guard %s

Claude Code PreToolUse hook that reads tool JSON from stdin and blocks
destructive shell commands with exit code 2.

Usage:
  claude-hook-guard [--audit-log <path>] [--allow-pattern <regex>]

Flags:
`, version)
		fs.PrintDefaults()
		fmt.Fprintln(stderr, "\nExit codes:\n  0  Tool call allowed\n  2  Destructive command blocked (reason printed to stderr)\n  1  Invalid flags, input JSON, or audit write error")
	}

	if err := fs.Parse(args); err != nil {
		return 1
	}

	if *showVersion {
		fmt.Fprintln(stdout, version)
		return 0
	}

	compiledAllow, err := guard.CompileAllowPatterns(allowPatterns)
	if err != nil {
		fmt.Fprintf(stderr, "claude-hook-guard: %v\n", err)
		return 1
	}

	raw, err := io.ReadAll(stdin)
	if err != nil {
		fmt.Fprintf(stderr, "claude-hook-guard: failed reading stdin: %v\n", err)
		return 1
	}

	in, decision, err := guard.EvaluateWithOptions(raw, guard.Options{AllowPatterns: compiledAllow})
	if err != nil {
		fmt.Fprintf(stderr, "claude-hook-guard: %v\n", err)
		return 1
	}

	if err := guard.WriteAuditLog(*auditLog, in, decision); err != nil {
		fmt.Fprintf(stderr, "claude-hook-guard: audit log error: %v\n", err)
		return 1
	}

	if !decision.Allowed {
		fmt.Fprintf(stderr, "[claude-hook-guard:%s] %s\n", decision.RuleID, decision.Reason)
		return 2
	}
	return 0
}
