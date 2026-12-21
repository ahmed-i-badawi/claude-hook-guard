package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/ahmed-i-badawi/claude-hook-guard/internal/guard"
)

const version = "1.0.0"

func main() {
	auditLog := flag.String("audit-log", "", "Path to append JSONL audit records")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `claude-hook-guard %s

Claude Code PreToolUse hook that reads tool JSON from stdin and blocks
destructive shell commands with exit code 2.

Usage:
  claude-hook-guard [--audit-log <path>]

Flags:
`, version)
		flag.PrintDefaults()
		fmt.Fprintln(os.Stderr, "\nExit codes:\n  0  Tool call allowed\n  2  Destructive command blocked (reason printed to stderr)\n  1  Invalid flags, input JSON, or audit write error")
	}
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "claude-hook-guard: failed reading stdin: %v\n", err)
		os.Exit(1)
	}

	in, decision, err := guard.Evaluate(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "claude-hook-guard: %v\n", err)
		os.Exit(1)
	}

	if err := guard.WriteAuditLog(*auditLog, in, decision); err != nil {
		fmt.Fprintf(os.Stderr, "claude-hook-guard: audit log error: %v\n", err)
		os.Exit(1)
	}

	if !decision.Allowed {
		fmt.Fprintf(os.Stderr, "[claude-hook-guard:%s] %s\n", decision.RuleID, decision.Reason)
		os.Exit(2)
	}
}
