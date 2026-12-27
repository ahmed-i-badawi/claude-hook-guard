# claude-hook-guard

Zero-dependency Go binary for Claude Code `PreToolUse` hooks. It reads tool call JSON from stdin, blocks destructive shell commands with exit code `2` and an explanation on stderr, and optionally writes a JSONL audit log.

```text
$ echo '{"tool_name":"Bash","tool_input":{"command":"kubectl delete deploy/api -n prod"}}' | claude-hook-guard
[claude-hook-guard:kubectl-delete-prod] Blocked kubectl delete in production namespace "prod".
```

## Blocked command rules

| Rule ID | Blocks |
| --- | --- |
| `rm-root` | Recursive force `rm` targeting `/`, `/*`, `~`, `~/`, `$HOME`, or `${HOME}` |
| `kubectl-delete-prod` | `kubectl delete` in `prod` / `production` namespaces, `--all-namespaces` (`-A`), or deleting `ns prod` |
| `terraform-destroy` | `terraform destroy`, `tofu destroy`, and `apply -destroy` |
| `drop-database` | SQL `DROP DATABASE` statements (case-insensitive) |
| `git-force-push-main` | Force-pushing (`-f`, `--force`, `--force-with-lease`, `+main`) to `main` or `master` |
| `disk-wipe` | `mkfs.*` or `dd` writes targeting `/dev/sd*`, `/dev/nvme*`, `/dev/vd*`, `/dev/xvd*`, `/dev/hd*`, or `/dev/disk*` |

Safe local operations such as `rm -rf ./dist`, `rm -rf /tmp/cache`, `kubectl delete -n staging`, and `git push --force-with-lease origin feat/xyz` are allowed.

## Install

With Go 1.24+:

```sh
go install github.com/ahmed-i-badawi/claude-hook-guard/cmd/claude-hook-guard@latest
```

From a local checkout:

```sh
make build
sudo install -m 0755 claude-hook-guard /usr/local/bin/claude-hook-guard
```

## Claude Code configuration

Add `claude-hook-guard` under `hooks.PreToolUse` in `.claude/settings.json` or `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "claude-hook-guard --audit-log ~/.claude/hook-audit.jsonl"
          }
        ]
      }
    ]
  }
}
```

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--allow-pattern` | `""` | Regex of safe command exceptions (repeatable or comma-separated) |
| `--policy-file` | `""` | Path to custom JSON policy file with `deny`, `allow`, and `warn` regex rules |
| `--explain` | `false` | Print matching rule ID, decision, and reason for dry-run debugging (exits `0`) |
| `--audit-log` | `""` | Append JSONL decision records to this file path |
| `--version` | `false` | Print version and exit |

Use `--allow-pattern` to exempt known-safe commands from built-in rules:

```sh
claude-hook-guard --allow-pattern '^kubectl delete pod tmp-[a-z0-9-]+ -n prod$'
claude-hook-guard --allow-pattern '^git push --force-with-lease origin main$,^terraform destroy$'
```

## Custom policy file (`--policy-file`)

Load project-specific `allow`, `deny`, and `warn` regex rules with custom rule IDs and messages:

```json
{
  "rules": [
    {
      "id": "allow-tmp-prod-pod",
      "action": "allow",
      "pattern": "^kubectl delete pod tmp-[a-z0-9]+ -n prod$",
      "message": "Allowed cleanup of ephemeral tmp pod in prod."
    },
    {
      "id": "deny-curl-pipe-sh",
      "action": "deny",
      "pattern": "curl\\b.*\\|\\s*(?:ba)?sh\\b",
      "message": "Blocked piping remote script directly into a shell."
    },
    {
      "id": "warn-chmod-777",
      "action": "warn",
      "pattern": "\\bchmod\\s+(-R\\s+)?777\\b",
      "message": "Permissive chmod 777 detected."
    }
  ]
}
```

Precedence: `--allow-pattern` and policy `allow` rules run first, followed by policy `deny` and built-in destructive rules (exit `2`), and finally policy `warn` rules (exit `0` with a warning on stderr and `"decision":"warn"` in the audit log).

## Dry-run debugging (`--explain`)

Inspect how a payload is evaluated without blocking or writing an audit record:

```sh
$ echo '{"tool_name":"Bash","tool_input":{"command":"npm publish"}}' | claude-hook-guard --policy-file policy.json --explain
decision: deny
rule_id:  deny-npm-publish
reason:   Blocked direct npm publish.
command:  npm publish
```

Exit codes: `0` when allowed, `2` when blocked (reason printed to stderr), and `1` on invalid flags, malformed JSON, or audit write errors.

## Audit log format

Each evaluated call appends one JSON line when `--audit-log` is set:

```json
{"timestamp":"2026-12-21T03:55:00Z","session_id":"abc123","cwd":"/repo","tool_name":"Bash","command":"terraform destroy","decision":"block","rule_id":"terraform-destroy","reason":"Blocked infrastructure destroy command (terraform destroy)."}
```

## Development

```sh
make vet
make test
```

## License

MIT. See [LICENSE](LICENSE).
