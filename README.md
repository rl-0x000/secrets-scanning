# secrets-scanning

A Letta Code mod that blocks Write and Edit tool calls when the content being written contains detected secrets — API keys, tokens, private keys, credential assignments, and .env-style values.

## How it works

The mod registers a **permission overlay** with Letta Code. Before any Write or Edit tool call is executed, the overlay scans the content being written:

- **Write** — scans `event.args.content` (the full file content)
- **Edit** — scans `event.args.new_string` (only the replacement text, not the entire file)

If a secret is detected, the tool call is denied with a message identifying the pattern type, line number, and file path:

```
Potential secrets in /src/config.ts: L1: AWS access key ID (AKIA*). Remove or replace with environment variable references before writing.
```

### Patterns

19 patterns across two tiers:

**Specific patterns** (high-confidence key prefixes and formats):

| Pattern | Description |
|---------|-------------|
| Private key (PEM) | `-----BEGIN ... PRIVATE KEY-----` |
| AWS access key ID | `AKIA` + 16 uppercase alphanumerics |
| GitHub token | `ghp_*`, `gho_*`, `ghu_*`, `ghs_*`, `ghr_*` (36 chars) |
| GitHub fine-grained PAT | `github_pat_*` (82 chars) |
| Google API key | `AIza` + 35 chars |
| Slack token | `xoxb-*`, `xoxp-*`, `xoxa-*`, `xoxr-*`, `xoxs-*` |
| Stripe secret key | `sk_live_*` (24 chars) |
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
| .env format | `API_KEY=value` (unquoted, start of line) |

**Generic credential assignment** — catches `password = "..."`, `api_key = "..."`, `secret: "..."`, etc. (8+ char quoted values).

### False-positive reduction

- **Test files skipped** — paths matching `.test.`, `.spec.`, `__tests__/`, `/test/`, `/tests/`, `.fixture.`, `.mock.`, `test-utils`, `test-*` are not scanned
- **Placeholder allowlist** — `YOUR_API_KEY`, `EXAMPLE_TOKEN`, `PLACEHOLDER`, `CHANGEME`, `REPLACE_*` are not flagged
- **Env var name detection** — values that look like environment variable references (e.g., `api_key = "FIREWORKS_API_KEY"`) are not flagged
- **HTTP header allowlist** — credential-like values in safe HTTP header context (e.g., `"user-agent": "secret: '...'"`) are not flagged
- **Deduplication** — if a specific pattern matches on a line, the generic credential-assignment finding is suppressed to avoid double-reporting
- **Pre-compiled regexes** — all patterns are compiled once at module load, not per line

## Installation

```sh
cp src/mod.ts ~/.letta/mods/secrets-scanning.ts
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

This mod uses `letta.capabilities.permissions` — a **permission overlay**. The Letta Code CLI loads permission overlays, tools, commands, and events from `~/.letta/mods/`. The desktop app currently loads **provider mods only** (for local model provider discovery) and does not load permission overlays.

This means the secrets-scanning mod is **active in CLI sessions only**. If you chat with an agent through the desktop app, writes containing secrets will not be blocked.

This is a limitation of the desktop app's mod loading, not a limitation of this mod. The desktop app may gain broader mod support in future releases — check the [Letta Code changelog](https://docs.letta.com/letta-code/changelog/) for updates.

## Testing

```sh
npx vitest run
```

84 tests across three files:

| File | Tests | Coverage |
|------|-------|----------|
| `src/scanner.test.ts` | 25 | Example-based pattern detection, false-positive reduction, edge cases |
| `src/mod.test.ts` | 13 | Mod wiring — registration, deny/allow decisions, file path in reason |
| `src/pbt.test.ts` | 46 | Property-based — generated secrets detected, placeholders/env var names skipped, invariants (no false positives on clean code, line numbers correct, test files skipped) |

Property-based tests use [fast-check](https://fast-check.dev/) and cover all 19 pattern types with standalone and embedded-in-code generators.
