---
name: mcpprobe
description: Probe, fuzz, audit schemas/annotations, verify capability contracts, and diff breaking changes across local stdio MCP servers without LLM API keys.
---

# mcpprobe Agent Skill

Use `mcpprobe` whenever building, modifying, reviewing, or integrating a Model Context Protocol (MCP) server or MCP client configuration.

## Core Commands

### 1. Probe and Fuzz an MCP Server
Verify JSON-RPC handshake, detect `stdout` logging leaks, validate tool schemas and annotations, check expected capabilities, and run safe read-only boundary fuzzing:

```bash
npx mcpprobe test --fuzz --expect read,search,send -- node dist/server.js
```

Pass `--format json` when consuming results programmatically, or `--allow-mutating` only in isolated sandbox/test environments to fuzz write/destructive tools.

### 2. Inspect Exposed Surface & Context Weight
List every tool, resource, prompt, annotation, and schema token budget:

```bash
npx mcpprobe inspect --format markdown -- node dist/server.js
```

### 3. Prevent Breaking Contract Changes in PRs
Capture a baseline snapshot before edits, then diff after edits:

```bash
npx mcpprobe snapshot --out .mcp-baseline.json -- node dist/server.js
npx mcpprobe diff .mcp-baseline.json -- node dist/server.js
```

### 4. Audit MCP Client Configs
Check `.mcp.json`, `.cursor/mcp.json`, or `claude_desktop_config.json` for hardcoded credentials, unpinned `npx -y` packages, shell wrappers, and broken paths:

```bash
npx mcpprobe audit-config .cursor/mcp.json --live
```

## Interpreting Results
- **Exit code `0`**: Protocol conformance, schemas, annotations, capability expectations, and fuzz probes passed above `--min-score`.
- **Exit code `1`**: Critical/high issues, framing leaks (`stdout-pollution`), capability gaps, fuzz crashes, or breaking contract diffs found.
- **Exit code `2`**: Invalid CLI arguments.
