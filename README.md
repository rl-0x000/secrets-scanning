# letta-secrets-scanning-mod

A Letta Code mod that blocks Write, Edit, and MultiEdit tool calls when the content being written contains detected secrets — API keys, tokens, private keys, credential assignments, and .env-style values.

## How it works

The mod registers a **permission overlay** with Letta Code. Before any Write, Edit, or MultiEdit tool call is executed, the overlay scans the content being written:

- **Write** — scans `event.args.content` (the full file content)
- **Edit** — scans `event.args.new_string` (only the replacement text, not the entire file)
- **MultiEdit** — scans each `event.args.edits[].new_string` (all replacement texts)

If a secret is detected, the tool call is either **denied** or **escalated to the user** depending on the file path:

- **Non-test files** — the tool call is **denied** with a message identifying the pattern type, line number, and file path, plus a "Suggested fix" with type-specific remediation advice (e.g., "Use `process.env.AWS_ACCESS_KEY_ID` instead")
- **Test files** (paths matching `.test.`, `.spec.`, `__tests__/`, `/test/`, `/tests/`, `.fixture.`, `.mock.`, `test-utils`, `test-*`) — the tool call is **escalated to the user** with an `"alwaysAsk"` decision during approval, so the user can approve the write if the secrets are fake test fixtures. During execution, the mod only allows the exact same approved tool call/content; modified or unapproved execution attempts are denied.

```
Potential secrets in /src/config.ts: L1: AWS access key ID (AKIA*/ASIA*). Remove or replace with environment variable references before writing.

Suggested fix:
  - AWS access key ID (AKIA*/ASIA*): Use process.env.AWS_ACCESS_KEY_ID and process.env.AWS_SECRET_ACCESS_KEY. Load credentials from ~/.aws/credentials or IAM roles.
```

### Remediation advice

The denial reason includes a "Suggested fix" section with type-specific guidance for each detected secret pattern. A 20-entry `REMEDIATION_ADVICE` map covers all pattern types — AWS keys, GitHub tokens, Slack tokens, private keys, JWTs, connection strings, and more — each with a concrete environment variable reference or best-practice alternative.

### tool_end event handler

The mod also registers a `tool_end` event handler (feature-detected via `capabilities.events.tools`, available in Letta Code 0.27.17+). This handler serves two purposes:

- **Approved test file writes** — appends a warning to the tool result reminding the model that the file contains hardcoded secrets and should be in `.gitignore`
- **Edge-case denials** — if the `tool_end` event fires with an error output containing "Potential secrets" but not "Suggested fix" (e.g., execution-phase denials), the handler appends remediation advice as a fallback

Note: the `tool_end` event only fires for tools that go through `executeToolInner`. Writes denied during the approval phase are short-circuited before `executeToolInner` is called, so the `tool_end` event never fires for normal denials. This is why remediation advice is included directly in the denial reason — the model sees it in the tool result without needing the `tool_end` event.

### Panel API

The mod registers a TUI panel (feature-detected via `capabilities.ui.panels`, available in Letta Code 0.27.17+). The panel shows a warning when an approved test file write contains secrets — but only after the write is actually approved and executed. Denied writes do not trigger a panel warning, since the file was never written.

### Patterns

20 patterns across two tiers:

**Specific patterns** (high-confidence key prefixes and formats):

| Pattern | Description |
|---------|-------------|
| Private key (PEM) | `-----BEGIN ... PRIVATE KEY-----` |
| AWS access key ID | `AKIA` or `ASIA` + 16 uppercase alphanumerics |
| GitHub token | `ghp_*`, `gho_*`, `ghu_*`, `ghs_*`, `ghr_*` (36+ chars) |
| GitHub fine-grained PAT | `github_pat_*` (82 chars) |
| Google API key | `AIza` + 35 chars |
| Slack token | `xoxb-*`, `xoxp-*`, `xoxa-*`, `xoxr-*`, `xoxs-*` |
| Stripe secret key | `sk_live_*` (24+ chars) |
| Hugging Face token | `hf_*` (30+ chars) |
| Letta access token | `at-let-*` (64 hex chars) |
| Letta refresh token | `rt-let-*` (64 hex chars) |
| OpenAI API key | `sk-*` (48 chars) |
| OpenAI project key | `sk-proj-*` |
| Anthropic API key | `sk-ant-*` (50+ chars) |
| GitLab token | `glpat-*` (20 chars) |
| JWT | three base64url segments starting with `eyJ` |
| Connection string | `postgres://`, `mongodb://`, `redis://`, `mysql://`, `amqp(s)://` with embedded credentials |
| Netlify token | `nfp_*` (20+ chars) |
| .env format | `API_KEY=value` or `API_KEY="value"` (quoted or unquoted, start of line) |
| Authorization header | `Authorization: Bearer <token>` or `Authorization: Basic <creds>` (quoted or unquoted) |

**Generic credential assignment** — catches `password = "..."`, `api_key = "..."`, `secret: "..."`, `access_token = mysecret`, `authorization: "Bearer-..."`, etc. (8+ char values, quoted or unquoted).

### False-positive reduction

- **Test files escalated, not skipped** — paths matching `.test.`, `.spec.`, `__tests__/`, `/test/`, `/tests/`, `.fixture.`, `.mock.`, `test-utils`, `test-*` are still scanned but return an `"alwaysAsk"` decision during approval instead of `"deny"`, so legitimate test fixtures with fake secrets can be written after explicit approval
- **Phase-aware approval handoff** — Letta Code permission overlays run once during approval and again immediately before execution. The mod records an approval-phase signature for test-file secrets and only returns `"allow"` during execution when the same tool call/content reaches execution.
- **Comment-line skip** — lines starting with `//`, `#`, `*`, `--`, `/*`, `<!--` are not flagged for credential-assignment (but specific patterns like AWS keys are still detected in comments)
- **Placeholder allowlist** — `YOUR_API_KEY`, `EXAMPLE_TOKEN`, `PLACEHOLDER`, `CHANGEME`, `REPLACE_*` are not flagged
- **Code reference detection** — values like `process.env.ACCESS_TOKEN`, `config.OPENAI_API_KEY`, `os.Getenv("KEY")` are not flagged
- **Env var name detection** — values that look like environment variable references (e.g., `api_key = "FIREWORKS_API_KEY"`) are not flagged
- **HTTP header allowlist** — credential-like values in safe HTTP header context (e.g., `"user-agent": "secret: '...'"`) are not flagged
- **Deduplication** — if a specific pattern matches on a line, the generic credential-assignment finding is suppressed to avoid double-reporting
- **Pre-compiled regexes** — all patterns are compiled once at module load, not per line

## Installation

```sh
npm run ci          # tests, typecheck, lint
npx tsc             # build to dist/
cp dist/mod.js ~/.letta/mods/secrets-scanning.ts
```

Then run `/reload` in your Letta Code CLI session, or restart the CLI.

To verify it's active, try writing a file containing a secret (use a real-looking value, not a placeholder — the scanner skips `YOUR_*` placeholders).

If something breaks, disable all mods:

```sh
letta --no-mods
```

or

```sh
LETTA_DISABLE_MODS=1 letta
```

## CLI vs desktop app

This mod uses three feature-detected capabilities — `permissions` (permission overlay), `events.tools` (tool_end event handler), and `ui.panels` (TUI panel). All three are feature-detected: on older Letta Code versions that lack a capability, the mod works without it (e.g., without `events.tools`, no remediation is appended to approved test file writes; without `ui.panels`, no panel warning is shown).

The Letta Code CLI loads permission overlays, tools, commands, and events from `~/.letta/mods/`. The desktop app currently loads **provider mods only** (for local model provider discovery) and does not load permission overlays.

This means the secrets-scanning mod is **active in CLI sessions only**. If you chat with an agent through the desktop app, writes containing secrets will not be blocked.

This is a limitation of the desktop app's mod loading, not a limitation of this mod. The desktop app may gain broader mod support in future releases — check the [Letta Code changelog](https://docs.letta.com/letta-code/changelog/) for updates.

## Limitations

### tool_end event does not fire for approval-phase denials

The `tool_end` event only fires for tools that go through `executeToolInner` — i.e., tools that are actually executed. When the permission overlay denies a write during the approval phase, the tool is short-circuited before `executeToolInner` is called, so the `tool_end` event never fires. This means the `tool_end` handler's remediation-advice path for denied writes is effectively dead code in the normal denial flow.

To work around this, the remediation advice is included directly in the `check()` function's denial `reason`. The model sees it in the tool result without needing the `tool_end` event. The `tool_end` handler is kept as a fallback for edge cases where the `tool_end` event does fire with an error containing "Potential secrets" (e.g., execution-phase denials).

### Approval prompt does not show secret details

When the mod escalates a test-file write to the user via `"alwaysAsk"`, the approval card shows a generic "Write to file?" header with the diff preview — it does not display the mod's `reason` field (e.g., "Potential secrets: L1: AWS access key ID"). The harness drops `permission.reason` before rendering the approval UI. Only `deny` decisions surface the reason, via the denial error message.

This means the user must inspect the diff themselves to determine whether the flagged content contains legitimate test fixtures or real secrets. This is a harness limitation, not fixable from the mod side.

### Shell-based file writes bypass the mod

The mod only intercepts `Write`, `Edit`, and `MultiEdit` tool calls. When a model writes files via shell commands (`echo "..." > file`, `cat <<EOF > file`, `printf ... > file`, `tee`), the mod never sees the content. This affects models that use shell-only toolsets (e.g., Codex/GPT-5.5 via `exec_command`) or sessions where the agent has been instructed to use Bash for file operations.

Future work: extend the permission overlay to intercept shell tool calls and scan the command string for secrets and file-write redirects.

### CLI-only — desktop app not covered

Permission overlays are only loaded in the Letta Code CLI. The desktop app does not load permission overlays, so writes containing secrets are not blocked when chatting through the desktop app. See the [CLI vs desktop app](#cli-vs-desktop-app) section for details.

### In-memory approval state

Pending test-file approvals are stored in an in-memory map with a 5-minute TTL. If the mod is reloaded or the CLI process restarts, pending approvals are lost and previously approved test-file writes will be denied during execution. The approval state is per-process and does not persist across sessions.

### No scanning of existing files or git operations

The mod only scans content at the point of writing. It does not scan files already on disk, git commits, git pushes, clipboard content, or any other channel through which secrets might leave the system. It is a write-time interceptor, not a repository-wide scanner.

### Test-file detection is path-based

The mod uses file path patterns to identify test files (`.test.`, `.spec.`, `__tests__/`, `test-*`, etc.). A file with real secrets that happens to match a test pattern (e.g., `config.test.ts`) will be escalated to `"alwaysAsk"` instead of denied. Conversely, a test file that doesn't match any pattern will be denied. The path-based heuristic cannot distinguish between legitimate test fixtures and real secrets in test-named files.

## Testing

```sh
npm run ci
```

Runs all checks — tests, type checking (`tsc --noEmit`), and linting/formatting (`biome check`). Individual commands are also available:

```sh
npm test          # vitest run
npm run typecheck # tsc --noEmit
npm run check     # biome check (lint + format)
```

139 tests across three files:

| File | Tests | Coverage |
|------|-------|----------|
| `src/scanner.test.ts` | 48 | Example-based pattern detection, false-positive reduction, comment-line skip, code reference detection, edge cases |
| `src/mod.test.ts` | 45 | Mod wiring — registration, deny/alwaysAsk/allow decisions, phase-aware approval handoff, MultiEdit, panel behavior, tool_end event handler, remediation advice in denial reason |
| `src/pbt.test.ts` | 46 | Property-based — generated secrets detected, placeholders/env var names skipped, invariants (no false positives on clean code, line numbers correct) |

Property-based tests use [fast-check](https://fast-check.dev/) and cover all 20 pattern types with standalone and embedded-in-code generators.
