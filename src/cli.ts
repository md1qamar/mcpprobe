#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { expandCapabilityExpectations } from './capability-auditor.js';
import { auditMcpConfigFile, discoverMcpConfigPath } from './config-auditor.js';
import { diffServerSnapshots } from './contract-diff.js';
import { probeMcpServer } from './probe-runner.js';
import {
  formatConfigAuditReport,
  formatDiffReport,
  formatInspectReport,
  formatProbeReport,
  type OutputFormat,
} from './reporters.js';
import type { ProbeReport, ServerSnapshot } from './types.js';

const VERSION = '0.1.0';

function printHelp(): void {
  console.log(`mcpprobe v${VERSION} — Protocol fuzzer, capability verifier, and contract differ for MCP servers

USAGE:
  mcpprobe test [options] -- <command> [args...]
  mcpprobe inspect [options] -- <command> [args...]
  mcpprobe snapshot --out <file> [options] -- <command> [args...]
  mcpprobe diff <baseline.json> [<target.json> | -- <command> [args...]] [options]
  mcpprobe audit-config [config-path] [options]

OPTIONS:
  --cmd "<command>"       Alternative to "-- <command> [args...]"
  --cwd <dir>             Working directory for spawned server
  --timeout <ms>          Per-request RPC timeout in milliseconds (default: 5000)
  --fuzz                  Run boundary & negative validation fuzzing on read-only tools
  --allow-mutating        Include non-readOnly tools during --fuzz (opt-in)
  --expect <caps>         Comma-separated required capabilities or tool names (e.g. read,search,send)
  --preset <name>         Expand preset expectations (email, filesystem, database, git, issue-tracker)
  --contract <file>       Path to JSON capability contract file
  --min-score <0-100>     Minimum passing probe score (default: 70)
  --allow-breaking        Exit 0 in diff even if breaking changes exist
  --live                  In audit-config, probe every enabled stdio server live
  --format <fmt>          Output format: text | json | markdown | sarif (default: text)
  --out <file>            Write command output/snapshot to file
  -h, --help              Show this help text
  -v, --version           Print version`);
}

/** Splits a shell-like command string respecting single and double quotes. */
export function splitCommandString(raw: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;
  let escaping = false;

  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (escaping) {
      current += ch;
      escaping = false;
      continue;
    }
    if (ch === '\\' && quote !== "'") {
      escaping = true;
      continue;
    }
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
      continue;
    }
    current += ch;
  }

  if (escaping) current += '\\';
  if (current.length > 0) tokens.push(current);
  return tokens;
}

interface ParsedCli {
  subcommand: string;
  positionals: string[];
  cmdTokens: string[];
  cwd?: string;
  timeoutMs: number;
  fuzz: boolean;
  allowMutating: boolean;
  expectRaw: string[];
  preset?: string;
  contractPath?: string;
  minScore: number;
  allowBreaking: boolean;
  live: boolean;
  format: OutputFormat;
  outPath?: string;
  help: boolean;
  version: boolean;
}

function parseArgs(argv: string[]): ParsedCli {
  const dashIndex = argv.indexOf('--');
  const flagArgs = dashIndex === -1 ? argv : argv.slice(0, dashIndex);
  const trailingCmd = dashIndex === -1 ? [] : argv.slice(dashIndex + 1);

  const parsed: ParsedCli = {
    subcommand: '',
    positionals: [],
    cmdTokens: trailingCmd,
    timeoutMs: 5000,
    fuzz: false,
    allowMutating: false,
    expectRaw: [],
    minScore: 70,
    allowBreaking: false,
    live: false,
    format: 'text',
    help: false,
    version: false,
  };

  for (let i = 0; i < flagArgs.length; i++) {
    const arg = flagArgs[i];
    if (arg === '-h' || arg === '--help') {
      parsed.help = true;
    } else if (arg === '-v' || arg === '--version') {
      parsed.version = true;
    } else if (arg === '--fuzz') {
      parsed.fuzz = true;
    } else if (arg === '--allow-mutating') {
      parsed.allowMutating = true;
    } else if (arg === '--allow-breaking') {
      parsed.allowBreaking = true;
    } else if (arg === '--live') {
      parsed.live = true;
    } else if (arg === '--cmd') {
      const val = flagArgs[++i];
      if (!val) throw new Error('--cmd requires a non-empty command string.');
      parsed.cmdTokens = splitCommandString(val);
    } else if (arg === '--cwd') {
      parsed.cwd = flagArgs[++i];
    } else if (arg === '--timeout') {
      const num = Number(flagArgs[++i]);
      if (!Number.isFinite(num) || num <= 0) throw new Error('--timeout must be a positive number.');
      parsed.timeoutMs = num;
    } else if (arg === '--expect') {
      const val = flagArgs[++i];
      if (!val) throw new Error('--expect requires comma-separated capabilities.');
      parsed.expectRaw.push(val);
    } else if (arg === '--preset') {
      parsed.preset = flagArgs[++i];
    } else if (arg === '--contract') {
      parsed.contractPath = flagArgs[++i];
    } else if (arg === '--min-score') {
      const num = Number(flagArgs[++i]);
      if (!Number.isFinite(num) || num < 0 || num > 100) {
        throw new Error('--min-score must be between 0 and 100.');
      }
      parsed.minScore = num;
    } else if (arg === '--format') {
      const fmt = flagArgs[++i] as OutputFormat;
      if (!['text', 'json', 'markdown', 'sarif'].includes(fmt)) {
        throw new Error(`Invalid --format "${fmt}". Expected text, json, markdown, or sarif.`);
      }
      parsed.format = fmt;
    } else if (arg === '--out') {
      parsed.outPath = flagArgs[++i];
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown flag "${arg}". Run with --help for usage.`);
    } else if (!parsed.subcommand) {
      parsed.subcommand = arg;
    } else {
      parsed.positionals.push(arg);
    }
  }

  return parsed;
}

function writeOutput(text: string, outPath?: string): void {
  if (outPath) {
    const resolved = path.resolve(outPath);
    mkdirSync(path.dirname(resolved), { recursive: true });
    writeFileSync(resolved, text.endsWith('\n') ? text : `${text}\n`, 'utf8');
  }
  console.log(text);
}

function requireCommand(parsed: ParsedCli): { command: string; args: string[] } {
  if (parsed.cmdTokens.length === 0) {
    throw new Error('Missing target MCP server command. Pass "-- <command> [args...]" or --cmd "<command>".');
  }
  return { command: parsed.cmdTokens[0], args: parsed.cmdTokens.slice(1) };
}

function loadSnapshotFile(filePath: string): ServerSnapshot {
  const resolved = path.resolve(filePath);
  if (!existsSync(resolved)) {
    throw new Error(`Snapshot file does not exist: ${resolved}`);
  }
  const raw = JSON.parse(readFileSync(resolved, 'utf8')) as Record<string, unknown>;
  // Accept either raw ServerSnapshot or full ProbeReport JSON files seamlessly.
  if (raw && typeof raw === 'object' && 'snapshot' in raw && raw.snapshot && typeof raw.snapshot === 'object') {
    return raw.snapshot as ServerSnapshot;
  }
  if (!Array.isArray(raw?.tools)) {
    throw new Error(`File "${resolved}" is not a valid mcpprobe snapshot or probe JSON report.`);
  }
  return raw as unknown as ServerSnapshot;
}

/** Runs the mcpprobe CLI with the given argv slice and returns an integer exit code. */
export async function runCli(argv: string[]): Promise<number> {
  let parsed: ParsedCli;
  try {
    parsed = parseArgs(argv);
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }

  if (parsed.version) {
    console.log(VERSION);
    return 0;
  }
  if (parsed.help || !parsed.subcommand) {
    printHelp();
    return parsed.help ? 0 : 2;
  }

  try {
    switch (parsed.subcommand) {
      case 'test': {
        const target = requireCommand(parsed);
        const expectCapabilities = expandCapabilityExpectations(parsed.expectRaw, parsed.preset);
        const report = await probeMcpServer({
          command: target.command,
          args: target.args,
          cwd: parsed.cwd,
          timeoutMs: parsed.timeoutMs,
          fuzz: parsed.fuzz,
          allowMutating: parsed.allowMutating,
          expectCapabilities,
          contractPath: parsed.contractPath,
          minScore: parsed.minScore,
        });
        const output = formatProbeReport(report, parsed.format);
        writeOutput(output, parsed.outPath);
        return report.verdict === 'FAIL' ? 1 : 0;
      }

      case 'inspect': {
        const target = requireCommand(parsed);
        const report = await probeMcpServer({
          command: target.command,
          args: target.args,
          cwd: parsed.cwd,
          timeoutMs: parsed.timeoutMs,
          fuzz: false,
        });
        const output = formatInspectReport(report, parsed.format);
        writeOutput(output, parsed.outPath);
        return report.protocol.initialized ? 0 : 1;
      }

      case 'snapshot': {
        const target = requireCommand(parsed);
        const report = await probeMcpServer({
          command: target.command,
          args: target.args,
          cwd: parsed.cwd,
          timeoutMs: parsed.timeoutMs,
          fuzz: false,
        });
        if (!report.protocol.initialized || !report.protocol.toolsListSucceeded) {
          console.error('Error: Could not capture snapshot because server failed initialize or tools/list.');
          return 1;
        }
        const json = JSON.stringify(report.snapshot, null, 2);
        writeOutput(json, parsed.outPath);
        return 0;
      }

      case 'diff': {
        if (parsed.positionals.length === 0) {
          console.error('Usage: mcpprobe diff <baseline.json> [<target.json> | -- <command> [args...]]');
          return 2;
        }
        const baseline = loadSnapshotFile(parsed.positionals[0]);
        let current: ServerSnapshot;

        if (parsed.positionals[1]) {
          current = loadSnapshotFile(parsed.positionals[1]);
        } else {
          const target = requireCommand(parsed);
          const report = await probeMcpServer({
            command: target.command,
            args: target.args,
            cwd: parsed.cwd,
            timeoutMs: parsed.timeoutMs,
            fuzz: false,
          });
          if (!report.protocol.initialized) {
            console.error('Error: Live target server failed to initialize during diff.');
            return 1;
          }
          current = report.snapshot;
        }

        const diff = diffServerSnapshots(baseline, current);
        const output = formatDiffReport(diff, parsed.format);
        writeOutput(output, parsed.outPath);
        return !diff.passed && !parsed.allowBreaking ? 1 : 0;
      }

      case 'audit-config': {
        const configPath = parsed.positionals[0] ?? discoverMcpConfigPath(parsed.cwd ?? process.cwd());
        if (!configPath) {
          console.error('Error: No MCP config file path provided and none discovered in current directory.');
          return 2;
        }
        const audit = auditMcpConfigFile(configPath);
        const liveReports: Array<{ name: string; report: ProbeReport }> = [];

        if (parsed.live && audit.servers.length > 0) {
          const configDir = path.dirname(path.resolve(configPath));
          for (const srv of audit.servers) {
            if (srv.disabled || srv.transport !== 'stdio' || !srv.command) continue;
            const report = await probeMcpServer({
              command: srv.command,
              args: srv.args ?? [],
              cwd: parsed.cwd ?? configDir,
              timeoutMs: parsed.timeoutMs,
              fuzz: parsed.fuzz,
              allowMutating: parsed.allowMutating,
              minScore: parsed.minScore,
            });
            liveReports.push({ name: srv.name, report });
          }
        }

        const output = formatConfigAuditReport(audit, liveReports, parsed.format);
        writeOutput(output, parsed.outPath);
        const liveFailed = liveReports.some((lr) => lr.report.verdict === 'FAIL');
        return !audit.passed || liveFailed ? 1 : 0;
      }

      default:
        console.error(`Unknown subcommand "${parsed.subcommand}". Run with --help for usage.`);
        return 2;
    }
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }
}

const isEntrypoint =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  const code = await runCli(process.argv.slice(2));
  process.exit(code);
}
