# mcpprobe

**Zero-LLM protocol fuzzer, capability-matrix verifier, schema auditor, and breaking-change differ for local MCP servers.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Why mcpprobe?

Model Context Protocol (MCP) servers often look fine in unit tests and fail silently once connected to an AI coding client like Cursor, Claude Code, Antigravity, or Gemini CLI:

1. **Broken stdio framing** — a single `console.log()` or `print()` to `stdout` corrupts JSON-RPC framing.
2. **Missing expected capabilities** — connecting a mail or issue-tracker MCP server only to discover it supports `read` and `search`, while missing `send` or `create`.
3. **Strict LLM schema rejections** — arrays missing `items`, `required` keys absent from `properties`, contradictory numeric bounds, or missing parameter descriptions.
4. **Unsafe tool annotations** — destructive or mutating tools (`delete_user`, `send_email`) falsely flagged `readOnlyHint: true`, tricking client auto-approval rules.
5. **Unhandled boundary crashes & breaking upgrades** — edge inputs (`""`, whitespace, wrong JSON types) crash servers or silent PR schema edits break downstream agents.

`mcpprobe` tests any local stdio MCP server **100% locally with zero LLM API keys and zero runtime dependencies**.

---

## Quick Start

```bash
npm install
npm run build
```

Run a full live probe with read-only boundary fuzzing and capability verification:

```bash
node dist/cli.js test --fuzz --preset email -- node test/fixtures/healthy-server.mjs
```

Verified output:

```text
mcpprobe report: PASS (score 100/100)
Server: healthy-mail-mcp v1.2.0 | MCP 2025-03-26 | 329ms
Command: node test/fixtures/healthy-server.mjs
Surface: 6 tools, 1 resources, 1 prompts | Schema budget: 1010 B (~334 tokens)
Protocol: init=ok, ping=ok, unknownMethod=ok(-32601), stdoutViolations=0
Fuzzing: 11 cases run (11 passed, 0 failed, 3 skipped)

Capability Expectations:
  [OK] read -> Covered by read_message
  [OK] list -> Covered by list_messages
  [OK] search -> Covered by search_messages
  [OK] send -> Covered by send_message
  [OK] create -> Covered by create_draft

No issues detected.
```

Probe a buggy server to catch `stdout` leaks, annotation contradictions, broken schemas, missing capabilities, and runtime crashes:

```bash
node dist/cli.js test --fuzz --expect read,send -- node test/fixtures/broken-server.mjs
```

Verified output:

```text
mcpprobe report: FAIL (score 0/100)
Server: broken-mcp v0.0.1 | MCP 2025-03-26 | 348ms
Command: node test/fixtures/broken-server.mjs
Surface: 3 tools, 0 resources, 0 prompts | Schema budget: 308 B (~100 tokens)
Protocol: init=ok, ping=unsupported, unknownMethod=ok(-32601), stdoutViolations=1
Fuzzing: 2 cases run (1 passed, 1 failed, 4 skipped)

Capability Expectations:
  [OK] read -> Covered by read_inbox
  [MISSING] send -> No exposed tool provides capability "send".
```

---

## CLI Commands

| Command | Purpose |
| --- | --- |
| `mcpprobe test [options] -- <cmd> [args...]` | Live handshake, framing, schema, annotation, capability, and fuzz audit |
| `mcpprobe inspect [options] -- <cmd> [args...]` | Inventory exposed tools, annotations, resources, prompts, and token budget |
| `mcpprobe snapshot --out <file> -- <cmd> [args...]` | Save a normalized `ServerSnapshot` contract JSON |
| `mcpprobe diff <baseline.json> [<target.json> \| -- <cmd>]` | Detect breaking schema, enum, annotation, and tool changes |
| `mcpprobe audit-config [path] [--live]` | Audit `.mcp.json` / `.cursor/mcp.json` for secrets, unpinned `npx -y`, shell wrappers, and live health |

### Useful Flags

- `--fuzz` — execute boundary & negative schema cases safely against `readOnlyHint: true` tools (mutating tools are skipped unless `--allow-mutating` is passed)
- `--expect <caps>` — verify exposed tools cover expected verbs or exact tool names (`read,search,send`)
- `--preset <name>` — expand curated capability sets (`email`, `filesystem`, `database`, `git`, `issue-tracker`)
- `--contract <file.json>` — enforce custom `requiredTools`, `forbiddenTools`, `maxTools`, `maxSchemaBytes`, and `requireAnnotations`
- `--format <text|json|markdown|sarif>` — emit human text, structured JSON, PR markdown, or SARIF 2.1.0
- `--timeout <ms>` — per-request RPC timeout (default `5000`)

### Inspect & Contract Diff Example

```bash
node dist/cli.js inspect -- node test/fixtures/healthy-server.mjs
node dist/cli.js snapshot --out baseline.json -- node test/fixtures/healthy-server.mjs
node dist/cli.js diff baseline.json -- node test/fixtures/healthy-server.mjs
```

---

## Architecture

- `src/stdio-client.ts` — Zero-dependency NDJSON-RPC 2.0 stdio transport with `stdout` framing violation capture, cursor pagination (`tools/list`, `resources/list`, `prompts/list`), timeout enforcement, and clean cross-platform child process teardown.
- `src/schema-auditor.ts` — JSON Schema validator (root object check, `required` property cross-check, missing `array.items`, contradictory bounds, enum mismatches, schema byte/token weight) and schema-guided boundary fuzz generator.
- `src/annotation-auditor.ts` — Semantic intent classifier detecting `readOnlyHint: true` contradictions on destructive/write tools and enforcing safe read-only fuzz gating.
- `src/capability-auditor.ts` — Verb-synonym matcher, domain presets, and JSON contract rule evaluator.
- `src/contract-diff.ts` — Breaking-change detector across `ServerSnapshot` versions (removed tools, newly required parameters, narrowed enums, weakened safety annotations).
- `src/config-auditor.ts` — Static secret scanner and command-safety auditor for `.mcp.json`, `.cursor/mcp.json`, and `claude_desktop_config.json`.
- `src/probe-runner.ts` — Orchestrates live probes, scoring (`0–100`), and `PASS`/`WARN`/`FAIL` verdicts.
- `src/reporters.ts` & `src/cli.ts` — Text, JSON, Markdown, and SARIF 2.1.0 formatters and CLI entrypoint (`SKILL.md` included for coding-agent integration).

---

## Development

```bash
npm run typecheck
npm test
```

## License

MIT © 2026 [md1qamar](https://github.com/md1qamar)
