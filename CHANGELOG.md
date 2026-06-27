# Changelog

## [Unreleased]

### Added
- **Panel API integration** — registers a TUI panel (feature-detected via `capabilities.ui.panels`, Letta Code 0.27.17+) that shows a yellow warning when an approved test file write contains secrets. Warning auto-clears after 30s TTL or on the next clean tool call. Only shown for approved writes, not denied ones.
- **Remediation advice in denial reason** — denied writes now include a "Suggested fix" section with type-specific guidance (e.g., "Use `process.env.AWS_ACCESS_KEY_ID` instead"). A 20-entry `REMEDIATION_ADVICE` map covers all secret pattern types.
- **tool_end event handler** — feature-detected via `capabilities.events.tools` (0.27.17+). Appends a warning to approved test file writes and serves as a fallback for edge-case denials where the `tool_end` event fires with an error containing "Potential secrets" but not "Suggested fix".
- **`.gitignore` entry for `dist/`** — build output is no longer tracked by VCS.

### Changed
- **Installation** — now uses `dist/mod.js` (built output) instead of `src/mod.ts`.
- **README** — updated with sections for remediation advice, tool_end event handler, Panel API, and a new limitation about `tool_end` not firing for approval-phase denials. Test count updated from 117 to 139.

### Fixed
- **Panel warning shown for denied writes** — the panel was showing a secrets warning even when the write was denied, implying the file was written. Now the panel warning is only shown when a test file write is actually approved and executed.
- **Remediation advice not appearing for denied writes** — the `tool_end` event only fires for tools that go through `executeToolInner`, which means it never fires for writes denied during the approval phase. Remediation advice is now included directly in the `check()` function's denial reason instead.

## [0.1.0] — 2026-06-22

### Added
- **Permission overlay** — blocks Write, Edit, and MultiEdit tool calls when content contains detected secrets. Non-test files are denied; test files are escalated to the user via `alwaysAsk`.
- **20 secret patterns** across two tiers: specific patterns (AWS keys, GitHub tokens, Slack tokens, private keys, JWTs, connection strings, etc.) and a generic credential-assignment pattern.
- **Phase-aware approval handoff** — test-file approvals are recorded during the approval phase and only allowed during execution if the same tool call/content is replayed. 5-minute TTL with in-memory state.
- **False-positive reduction** — placeholder allowlist (`YOUR_API_KEY`, `EXAMPLE_TOKEN`, etc.), code reference detection (`process.env.X`, `config.X`), env var name detection, comment-line skip, HTTP header allowlist, and deduplication.
- **Property-based tests** using fast-check — 46 PBT tests covering all 20 pattern types with standalone and embedded-in-code generators.
- **Limitations section** in README documenting approval prompt, shell-based writes, CLI-only coverage, in-memory approval state, and path-based test-file detection.
