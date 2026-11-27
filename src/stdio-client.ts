import { execFileSync, spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { existsSync } from 'node:fs';
import path from 'node:path';
import type {
  JsonRpcNotification,
  JsonRpcRequest,
  JsonRpcResponse,
  McpCallToolResult,
  McpInitializeResult,
  McpPromptDefinition,
  McpResourceDefinition,
  McpToolDefinition,
  TransportViolation,
} from './types.js';

const DEFAULT_TIMEOUT_MS = 5000;
const MAX_PAGINATION_PAGES = 25;

interface PendingRequest {
  method: string;
  resolve: (value: JsonRpcResponse) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

/** Options for launching a stdio MCP server child process. */
export interface StdioClientOptions {
  command: string;
  args?: string[];
  cwd?: string;
  env?: Record<string, string>;
  timeoutMs?: number;
}

function quoteCmdArg(arg: string): string {
  if (!arg) return '""';
  if (!/[\s"&|<>^()%]/.test(arg)) return arg;
  return `"${arg.replace(/"/g, '\\"')}"`;
}

function resolveSpawnInvocation(command: string, args: string[]): { bin: string; finalArgs: string[]; verbatim: boolean } {
  if (process.platform !== 'win32') {
    return { bin: command, finalArgs: args, verbatim: false };
  }

  let resolved = command;
  if (!path.isAbsolute(command) && !existsSync(command)) {
    try {
      const found = execFileSync('where.exe', [command], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      })
        .split(/\r?\n/)
        .map((s) => s.trim())
        .find((s) => s.length > 0 && existsSync(s));
      if (found) {
        // Prefer .exe over .cmd when where.exe lists both, or fall back to first match.
        const allFound = execFileSync('where.exe', [command], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'ignore'],
        })
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter((s) => s.length > 0 && existsSync(s));
        resolved = allFound.find((f) => /\.exe$/i.test(f)) || found;
      }
    } catch {
      // Let spawn attempt direct execution and fail cleanly if absent.
    }
  }

  if (/\.(cmd|bat)$/i.test(resolved)) {
    const commandLine = `"${[resolved, ...args].map(quoteCmdArg).join(' ')}"`;
    return {
      bin: 'cmd.exe',
      finalArgs: ['/d', '/s', '/c', commandLine],
      verbatim: true,
    };
  }

  return { bin: resolved, finalArgs: args, verbatim: false };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Lightweight, zero-dependency JSON-RPC 2.0 stdio client for MCP servers.
 * Captures raw stdout framing violations, stderr diagnostics, and process crashes.
 */
export class McpStdioClient {
  private readonly command: string;
  private readonly args: string[];
  private readonly cwd?: string;
  private readonly env?: Record<string, string>;
  private readonly defaultTimeoutMs: number;

  private child: ChildProcessWithoutNullStreams | null = null;
  private nextId = 1;
  private stdoutBuffer = '';
  private stderrBuffer = '';
  private stdoutLineNumber = 0;
  private exited = false;
  private exitCode: number | null = null;
  private exitSignal: NodeJS.Signals | null = null;
  private spawnError: Error | null = null;
  private readonly pending = new Map<number | string, PendingRequest>();

  public stdoutJsonLines = 0;
  public readonly violations: TransportViolation[] = [];
  public readonly stderrLines: string[] = [];
  public readonly notifications: JsonRpcNotification[] = [];

  constructor(options: StdioClientOptions) {
    this.command = options.command;
    this.args = options.args ?? [];
    this.cwd = options.cwd;
    this.env = options.env;
    this.defaultTimeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  /** Starts the child MCP server process and attaches stream parsers. */
  async start(): Promise<void> {
    if (this.child) return;
    const invocation = resolveSpawnInvocation(this.command, this.args);

    await new Promise<void>((resolve, reject) => {
      let settled = false;
      const child = spawn(invocation.bin, invocation.finalArgs, {
        cwd: this.cwd,
        env: { ...process.env, ...(this.env ?? {}) },
        stdio: ['pipe', 'pipe', 'pipe'],
        windowsHide: true,
        windowsVerbatimArguments: invocation.verbatim,
      });

      this.child = child;
      child.stdout.setEncoding('utf8');
      child.stderr.setEncoding('utf8');

      child.on('spawn', () => {
        if (!settled) {
          settled = true;
          resolve();
        }
      });

      child.on('error', (err) => {
        this.spawnError = err;
        this.failAllPending(`Process error: ${err.message}`);
        if (!settled) {
          settled = true;
          reject(err);
        }
      });

      child.stdout.on('data', (chunk: string) => {
        this.handleStdoutChunk(chunk);
      });

      child.stderr.on('data', (chunk: string) => {
        this.handleStderrChunk(chunk);
      });

      child.on('close', (code, signal) => {
        this.flushRemainingBuffers();
        this.exited = true;
        this.exitCode = code;
        this.exitSignal = signal;
        if (this.pending.size > 0) {
          const reason = `Server exited unexpectedly (code=${code ?? 'null'}, signal=${signal ?? 'none'})`;
          this.violations.push({
            kind: 'process-crash',
            snippet: reason,
            detail: reason,
          });
          this.failAllPending(reason);
        }
      });
    });
  }

  /** Whether the underlying server process has terminated. */
  hasExited(): boolean {
    return this.exited;
  }

  /** Returns exit code and signal if the child process terminated. */
  getExitInfo(): { exited: boolean; code: number | null; signal: NodeJS.Signals | null } {
    return { exited: this.exited, code: this.exitCode, signal: this.exitSignal };
  }

  private handleStdoutChunk(chunk: string): void {
    this.stdoutBuffer += chunk;
    let nlIndex = this.stdoutBuffer.indexOf('\n');
    while (nlIndex !== -1) {
      const rawLine = this.stdoutBuffer.slice(0, nlIndex).replace(/\r$/, '');
      this.stdoutBuffer = this.stdoutBuffer.slice(nlIndex + 1);
      this.processStdoutLine(rawLine);
      nlIndex = this.stdoutBuffer.indexOf('\n');
    }
  }

  private handleStderrChunk(chunk: string): void {
    this.stderrBuffer += chunk;
    let nlIndex = this.stderrBuffer.indexOf('\n');
    while (nlIndex !== -1) {
      const line = this.stderrBuffer.slice(0, nlIndex).replace(/\r$/, '');
      this.stderrBuffer = this.stderrBuffer.slice(nlIndex + 1);
      if (line.length > 0 && this.stderrLines.length < 200) {
        this.stderrLines.push(line);
      }
      nlIndex = this.stderrBuffer.indexOf('\n');
    }
  }

  private flushRemainingBuffers(): void {
    if (this.stdoutBuffer.trim().length > 0) {
      this.processStdoutLine(this.stdoutBuffer.replace(/\r$/, ''));
      this.stdoutBuffer = '';
    }
    if (this.stderrBuffer.trim().length > 0 && this.stderrLines.length < 200) {
      this.stderrLines.push(this.stderrBuffer.replace(/\r$/, ''));
      this.stderrBuffer = '';
    }
  }

  private processStdoutLine(line: string): void {
    this.stdoutLineNumber += 1;
    const trimmed = line.trim();
    if (!trimmed) return;

    if (/^Content-Length:\s*\d+/i.test(trimmed)) {
      this.violations.push({
        kind: 'lsp-framing',
        lineNumber: this.stdoutLineNumber,
        snippet: trimmed.slice(0, 120),
        detail: 'Server emitted LSP Content-Length header on stdout; MCP stdio transport requires newline-delimited JSON-RPC.',
      });
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      this.violations.push({
        kind: 'stdout-pollution',
        lineNumber: this.stdoutLineNumber,
        snippet: trimmed.slice(0, 140),
        detail: 'Non-JSON text written to stdout corrupts MCP JSON-RPC framing (use stderr for logs).',
      });
      return;
    }

    if (!isRecord(parsed) || parsed.jsonrpc !== '2.0') {
      this.violations.push({
        kind: 'invalid-jsonrpc',
        lineNumber: this.stdoutLineNumber,
        snippet: trimmed.slice(0, 140),
        detail: 'JSON object on stdout is missing jsonrpc: "2.0".',
      });
      return;
    }

    this.stdoutJsonLines += 1;

    if ('id' in parsed && (typeof parsed.id === 'number' || typeof parsed.id === 'string')) {
      const pending = this.pending.get(parsed.id);
      if (pending) {
        clearTimeout(pending.timer);
        this.pending.delete(parsed.id);
        pending.resolve(parsed as unknown as JsonRpcResponse);
      }
      return;
    }

    if (typeof parsed.method === 'string') {
      this.notifications.push({
        jsonrpc: '2.0',
        method: parsed.method,
        params: isRecord(parsed.params) ? parsed.params : undefined,
      });
      return;
    }

    this.violations.push({
      kind: 'invalid-jsonrpc',
      lineNumber: this.stdoutLineNumber,
      snippet: trimmed.slice(0, 140),
      detail: 'JSON-RPC message has neither a request/response id nor a notification method.',
    });
  }

  private failAllPending(reason: string): void {
    for (const [id, item] of this.pending.entries()) {
      clearTimeout(item.timer);
      this.pending.delete(id);
      item.reject(new Error(reason));
    }
  }

  /** Sends a JSON-RPC request and awaits its correlated response. */
  async request(method: string, params?: Record<string, unknown>, timeoutMs?: number): Promise<JsonRpcResponse> {
    if (!this.child) {
      throw new Error('MCP stdio client has not been started.');
    }
    if (this.exited || this.spawnError) {
      throw new Error(this.spawnError ? this.spawnError.message : `Server already exited (code=${this.exitCode})`);
    }

    const id = this.nextId++;
    const effectiveTimeout = timeoutMs ?? this.defaultTimeoutMs;
    const payload: JsonRpcRequest = {
      jsonrpc: '2.0',
      id,
      method,
      ...(params !== undefined ? { params } : {}),
    };

    return await new Promise<JsonRpcResponse>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        this.violations.push({
          kind: 'timeout',
          snippet: `${method} (>${effectiveTimeout}ms)`,
          detail: `Request "${method}" timed out after ${effectiveTimeout}ms.`,
        });
        reject(new Error(`Timeout after ${effectiveTimeout}ms waiting for ${method}`));
      }, effectiveTimeout);

      this.pending.set(id, { method, resolve, reject, timer });

      const line = `${JSON.stringify(payload)}\n`;
      this.child!.stdin.write(line, 'utf8', (err) => {
        if (err) {
          clearTimeout(timer);
          this.pending.delete(id);
          reject(err);
        }
      });
    });
  }

  /** Sends a JSON-RPC notification without expecting a response. */
  notify(method: string, params?: Record<string, unknown>): void {
    if (!this.child || this.exited) return;
    const payload: JsonRpcNotification = {
      jsonrpc: '2.0',
      method,
      ...(params !== undefined ? { params } : {}),
    };
    this.child.stdin.write(`${JSON.stringify(payload)}\n`, 'utf8');
  }

  /** Executes the MCP initialize + notifications/initialized handshake. */
  async initialize(protocolVersion = '2025-03-26'): Promise<McpInitializeResult> {
    const resp = await this.request('initialize', {
      protocolVersion,
      capabilities: {},
      clientInfo: {
        name: 'mcpprobe',
        version: '0.1.0',
      },
    });
    if (resp.error) {
      throw new Error(`initialize error (${resp.error.code}): ${resp.error.message}`);
    }
    if (!isRecord(resp.result) || typeof resp.result.protocolVersion !== 'string') {
      throw new Error('initialize result missing required protocolVersion string.');
    }
    this.notify('notifications/initialized', {});
    return {
      protocolVersion: resp.result.protocolVersion,
      capabilities: isRecord(resp.result.capabilities) ? resp.result.capabilities : {},
      serverInfo: isRecord(resp.result.serverInfo)
        ? {
            name: typeof resp.result.serverInfo.name === 'string' ? resp.result.serverInfo.name : undefined,
            version: typeof resp.result.serverInfo.version === 'string' ? resp.result.serverInfo.version : undefined,
            title: typeof resp.result.serverInfo.title === 'string' ? resp.result.serverInfo.title : undefined,
          }
        : undefined,
      instructions: typeof resp.result.instructions === 'string' ? resp.result.instructions : undefined,
    };
  }

  /** Lists all exposed tools, automatically following nextCursor pagination. */
  async listTools(): Promise<McpToolDefinition[]> {
    return this.collectPaginated<McpToolDefinition>('tools/list', 'tools', (item) => ({
      name: String(item.name ?? ''),
      title: typeof item.title === 'string' ? item.title : undefined,
      description: typeof item.description === 'string' ? item.description : undefined,
      inputSchema: isRecord(item.inputSchema) ? item.inputSchema : undefined,
      outputSchema: isRecord(item.outputSchema) ? item.outputSchema : undefined,
      annotations: isRecord(item.annotations) ? item.annotations : undefined,
    }));
  }

  /** Lists all exposed resources, automatically following nextCursor pagination. */
  async listResources(): Promise<McpResourceDefinition[]> {
    return this.collectPaginated<McpResourceDefinition>('resources/list', 'resources', (item) => ({
      uri: String(item.uri ?? ''),
      name: String(item.name ?? ''),
      description: typeof item.description === 'string' ? item.description : undefined,
      mimeType: typeof item.mimeType === 'string' ? item.mimeType : undefined,
    }));
  }

  /** Lists all exposed prompts, automatically following nextCursor pagination. */
  async listPrompts(): Promise<McpPromptDefinition[]> {
    return this.collectPaginated<McpPromptDefinition>('prompts/list', 'prompts', (item) => ({
      name: String(item.name ?? ''),
      description: typeof item.description === 'string' ? item.description : undefined,
      arguments: Array.isArray(item.arguments)
        ? item.arguments.filter(isRecord).map((a) => ({
            name: String(a.name ?? ''),
            description: typeof a.description === 'string' ? a.description : undefined,
            required: typeof a.required === 'boolean' ? a.required : undefined,
          }))
        : undefined,
    }));
  }

  private async collectPaginated<T>(
    method: string,
    listKey: string,
    mapper: (item: Record<string, unknown>) => T
  ): Promise<T[]> {
    const collected: T[] = [];
    let cursor: string | undefined;
    const seenCursors = new Set<string>();

    for (let page = 0; page < MAX_PAGINATION_PAGES; page++) {
      const resp = await this.request(method, cursor ? { cursor } : {});
      if (resp.error) {
        throw new Error(`${method} error (${resp.error.code}): ${resp.error.message}`);
      }
      if (!isRecord(resp.result) || !Array.isArray(resp.result[listKey])) {
        throw new Error(`${method} response missing "${listKey}" array.`);
      }
      for (const raw of resp.result[listKey]) {
        if (isRecord(raw)) {
          collected.push(mapper(raw));
        }
      }
      const next = resp.result.nextCursor;
      if (typeof next !== 'string' || next.length === 0) {
        break;
      }
      if (seenCursors.has(next)) {
        throw new Error(`${method} pagination loop detected on cursor "${next}".`);
      }
      seenCursors.add(next);
      cursor = next;
    }

    return collected;
  }

  /** Invokes tools/call and returns the raw JSON-RPC response plus parsed result if successful. */
  async callTool(
    name: string,
    args: Record<string, unknown>,
    timeoutMs?: number
  ): Promise<{ response: JsonRpcResponse; result?: McpCallToolResult }> {
    const response = await this.request('tools/call', { name, arguments: args }, timeoutMs);
    if (response.error) {
      return { response };
    }
    return {
      response,
      result: isRecord(response.result) ? (response.result as McpCallToolResult) : undefined,
    };
  }

  /** Gracefully closes stdin and terminates the child process without leaving orphan handles. */
  async close(): Promise<void> {
    this.failAllPending('Client closed');
    const child = this.child;
    if (!child) return;

    if (this.exited) {
      this.destroyStreams(child);
      return;
    }

    await new Promise<void>((resolve) => {
      let finished = false;
      const done = () => {
        if (finished) return;
        finished = true;
        clearTimeout(forceTimer);
        this.destroyStreams(child);
        resolve();
      };

      child.once('close', done);
      try {
        child.stdin.end();
      } catch {
        // Ignore stream write errors while shutting down.
      }

      const softTimer = setTimeout(() => {
        if (!this.exited) {
          try {
            child.kill('SIGTERM');
          } catch {
            // Ignore kill failures on already-closing processes.
          }
        }
      }, 100);
      softTimer.unref();

      const forceTimer = setTimeout(() => {
        if (!this.exited) {
          if (process.platform === 'win32' && child.pid) {
            try {
              execFileSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], {
                stdio: 'ignore',
                windowsHide: true,
              });
            } catch {
              try {
                child.kill('SIGKILL');
              } catch {
                // Ignore final kill failure.
              }
            }
          } else {
            try {
              child.kill('SIGKILL');
            } catch {
              // Ignore final kill failure.
            }
          }
        }
        done();
      }, 600);
    });
  }

  private destroyStreams(child: ChildProcessWithoutNullStreams): void {
    try {
      child.stdin.destroy();
      child.stdout.destroy();
      child.stderr.destroy();
    } catch {
      // Ignore already-destroyed streams.
    }
  }
}
