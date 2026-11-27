import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import type { ConfigAuditReport, Finding } from './types.js';

const SECRET_VALUE_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'GitHub token', regex: /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b/ },
  { label: 'GitHub fine-grained PAT', regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { label: 'API secret key (sk-)', regex: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/ },
  { label: 'AWS access key', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: 'Google API key', regex: /\bAIza[0-9A-Za-z_-]{30,}\b/ },
  { label: 'Slack token', regex: /\bxox[baprs]-[A-Za-z0-9-]{12,}\b/ },
];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isPlaceholderEnvValue(val: string): boolean {
  const trimmed = val.trim();
  return /^\$\{[A-Za-z0-9_:-]+\}$/.test(trimmed) || /^<[^>]+>$/.test(trimmed);
}

/**
 * Discovers standard MCP configuration filenames inside a directory if no explicit path is provided.
 */
export function discoverMcpConfigPath(cwd = process.cwd()): string | null {
  const candidates = [
    '.mcp.json',
    'mcp.json',
    path.join('.cursor', 'mcp.json'),
    path.join('.vscode', 'mcp.json'),
    'claude_desktop_config.json',
  ];
  for (const rel of candidates) {
    const abs = path.resolve(cwd, rel);
    if (existsSync(abs)) return abs;
  }
  return null;
}

/**
 * Audits an MCP client configuration file for leaked credentials, unpinned package runners, and missing scripts.
 */
export function auditMcpConfigFile(filePath: string): ConfigAuditReport {
  const resolved = path.resolve(filePath);
  const findings: Finding[] = [];
  const servers: ConfigAuditReport['servers'] = [];

  if (!existsSync(resolved)) {
    findings.push({
      id: 'CONFIG_NOT_FOUND',
      severity: 'critical',
      category: 'config',
      target: resolved,
      message: `MCP config file does not exist: ${resolved}`,
    });
    return { filePath: resolved, passed: false, serverCount: 0, servers, findings };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(resolved, 'utf8'));
  } catch (err) {
    findings.push({
      id: 'CONFIG_INVALID_JSON',
      severity: 'critical',
      category: 'config',
      target: resolved,
      message: `Invalid JSON in MCP config: ${err instanceof Error ? err.message : String(err)}`,
    });
    return { filePath: resolved, passed: false, serverCount: 0, servers, findings };
  }

  if (!isRecord(parsed)) {
    findings.push({
      id: 'CONFIG_NOT_OBJECT',
      severity: 'critical',
      category: 'config',
      target: resolved,
      message: 'Root MCP config must be a JSON object.',
    });
    return { filePath: resolved, passed: false, serverCount: 0, servers, findings };
  }

  const rawMap = isRecord(parsed.mcpServers)
    ? parsed.mcpServers
    : isRecord(parsed.servers)
      ? parsed.servers
      : null;

  if (!rawMap) {
    findings.push({
      id: 'CONFIG_MISSING_SERVERS_MAP',
      severity: 'high',
      category: 'config',
      target: resolved,
      message: 'Config does not contain an "mcpServers" (or "servers") map.',
    });
    return { filePath: resolved, passed: false, serverCount: 0, servers, findings };
  }

  const configDir = path.dirname(resolved);

  for (const [name, entry] of Object.entries(rawMap)) {
    if (!isRecord(entry)) {
      findings.push({
        id: 'CONFIG_INVALID_SERVER_ENTRY',
        severity: 'high',
        category: 'config',
        target: name,
        message: `Server "${name}" entry must be an object.`,
      });
      continue;
    }

    const disabled = entry.disabled === true;
    const command = typeof entry.command === 'string' ? entry.command : undefined;
    const args = Array.isArray(entry.args) ? entry.args.map(String) : [];
    const url = typeof entry.url === 'string' ? entry.url : undefined;
    const transport: 'stdio' | 'remote' | 'unknown' = command ? 'stdio' : url ? 'remote' : 'unknown';

    servers.push({ name, transport, command, args, disabled });

    if (transport === 'unknown') {
      findings.push({
        id: 'CONFIG_UNKNOWN_TRANSPORT',
        severity: 'high',
        category: 'config',
        target: name,
        message: `Server "${name}" defines neither a stdio "command" nor a remote "url".`,
      });
    }

    if (url && /^http:\/\//i.test(url) && !/^http:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/i.test(url)) {
      findings.push({
        id: 'CONFIG_INSECURE_HTTP_URL',
        severity: 'high',
        category: 'config',
        target: name,
        message: `Remote MCP server "${name}" uses unencrypted http:// URL (${url}).`,
        remediation: 'Use https:// for non-localhost remote MCP endpoints.',
      });
    }

    if (command) {
      const baseCmd = path.basename(command).toLowerCase();
      if ((baseCmd === 'npx' || baseCmd === 'npx.cmd') && args.includes('-y')) {
        const pkgArg = args.find((a) => !a.startsWith('-'));
        const isPinned = Boolean(pkgArg && /.+@\d+\.\d+\.\d+/.test(pkgArg));
        if (!isPinned) {
          findings.push({
            id: 'CONFIG_UNPINNED_NPX',
            severity: 'medium',
            category: 'config',
            target: name,
            message: `Server "${name}" runs unpinned "npx -y ${pkgArg ?? ''}". Supply-chain updates could alter tool behavior silently.`,
            remediation: 'Pin an exact package version (e.g. pkg@1.2.3) or point to a local verified build.',
          });
        }
      }

      if (/(^|\/|\\)(sh|bash|zsh|cmd|cmd\.exe|powershell|pwsh)$/i.test(command)) {
        findings.push({
          id: 'CONFIG_SHELL_WRAPPER',
          severity: 'medium',
          category: 'config',
          target: name,
          message: `Server "${name}" launches via shell wrapper "${command}", increasing argument-injection risk.`,
          remediation: 'Invoke the target runtime binary (node, python, binary) directly without a shell.',
        });
      }

      if ((baseCmd === 'node' || baseCmd === 'python' || baseCmd === 'python3') && args[0] && !args[0].startsWith('-')) {
        const scriptPath = path.isAbsolute(args[0]) ? args[0] : path.resolve(configDir, args[0]);
        if (!existsSync(scriptPath) && !args[0].includes('${')) {
          findings.push({
            id: 'CONFIG_MISSING_LOCAL_SCRIPT',
            severity: 'high',
            category: 'config',
            target: name,
            message: `Server "${name}" points to missing local script "${args[0]}".`,
          });
        }
      }
    }

    if (isRecord(entry.env)) {
      for (const [envKey, rawVal] of Object.entries(entry.env)) {
        const val = String(rawVal ?? '');
        if (!val || isPlaceholderEnvValue(val)) continue;
        for (const pattern of SECRET_VALUE_PATTERNS) {
          if (pattern.regex.test(val)) {
            findings.push({
              id: 'CONFIG_HARDCODED_SECRET',
              severity: 'critical',
              category: 'config',
              target: `${name}.env.${envKey}`,
              message: `Hardcoded ${pattern.label} detected in "${name}.env.${envKey}".`,
              remediation: `Replace literal secret with an environment reference like \${${envKey}}.`,
            });
          }
        }
      }
    }

    for (const arg of args) {
      for (const pattern of SECRET_VALUE_PATTERNS) {
        if (pattern.regex.test(arg)) {
          findings.push({
            id: 'CONFIG_HARDCODED_SECRET_ARG',
            severity: 'critical',
            category: 'config',
            target: `${name}.args`,
            message: `Hardcoded ${pattern.label} detected in CLI arguments for "${name}".`,
          });
        }
      }
    }
  }

  const passed = findings.every((f) => f.severity !== 'critical' && f.severity !== 'high');
  return {
    filePath: resolved,
    passed,
    serverCount: servers.length,
    servers,
    findings,
  };
}
