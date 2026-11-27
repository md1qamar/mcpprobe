import { readFileSync } from 'node:fs';
import { tokenizeIdentifier } from './annotation-auditor.js';
import type { CapabilityCheckItem, CapabilityMatrixResult, Finding, McpToolDefinition } from './types.js';

const CAPABILITY_SYNONYMS: Record<string, string[]> = {
  read: ['read', 'get', 'fetch', 'view', 'show', 'inspect', 'retrieve', 'open'],
  list: ['list', 'ls', 'browse', 'enumerate'],
  search: ['search', 'find', 'query', 'lookup', 'grep', 'filter'],
  send: ['send', 'deliver', 'dispatch', 'reply', 'forward', 'compose', 'post'],
  create: ['create', 'add', 'new', 'insert', 'make', 'init', 'draft', 'write'],
  update: ['update', 'edit', 'modify', 'patch', 'set', 'rename', 'move'],
  delete: ['delete', 'remove', 'rm', 'drop', 'purge', 'trash', 'archive', 'revoke'],
  execute: ['exec', 'execute', 'run', 'eval', 'invoke'],
};

const CAPABILITY_PRESETS: Record<string, string[]> = {
  email: ['read', 'list', 'search', 'send', 'create'],
  filesystem: ['read', 'list', 'search', 'create', 'delete'],
  database: ['read', 'search', 'create', 'update', 'delete'],
  git: ['read', 'list', 'create', 'update'],
  'issue-tracker': ['read', 'list', 'search', 'create', 'update'],
};

/** Contract JSON specification for automated capability and budget assertions. */
export interface CapabilityContractFile {
  requiredCapabilities?: string[];
  requiredTools?: string[];
  forbiddenTools?: string[];
  maxTools?: number;
  maxSchemaBytes?: number;
  requireAnnotations?: boolean;
}

/** Loads and validates a JSON capability contract file. */
export function loadCapabilityContract(contractPath: string): CapabilityContractFile {
  const parsed = JSON.parse(readFileSync(contractPath, 'utf8')) as unknown;
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error(`Capability contract at "${contractPath}" must be a JSON object.`);
  }
  return parsed as CapabilityContractFile;
}

/** Resolves a preset name or comma-separated list into expected capability tokens. */
export function expandCapabilityExpectations(raw: string[], preset?: string): string[] {
  const combined: string[] = [];
  if (preset) {
    const key = preset.trim().toLowerCase();
    const presetCaps = CAPABILITY_PRESETS[key];
    if (!presetCaps) {
      throw new Error(
        `Unknown capability preset "${preset}". Supported presets: ${Object.keys(CAPABILITY_PRESETS).join(', ')}`
      );
    }
    combined.push(...presetCaps);
  }
  for (const item of raw) {
    for (const part of item.split(',')) {
      const trimmed = part.trim().toLowerCase();
      if (trimmed) combined.push(trimmed);
    }
  }
  return [...new Set(combined)];
}

function toolMatchesExpectation(tool: McpToolDefinition, expectation: string): boolean {
  const lowerExp = expectation.trim().toLowerCase();
  const lowerTool = tool.name.toLowerCase();
  if (lowerTool === lowerExp) return true;

  const nameTokens = new Set(tokenizeIdentifier(tool.name));
  const descTokens = new Set(tokenizeIdentifier(tool.description ?? ''));

  if (lowerExp.includes(':')) {
    const [verb, noun] = lowerExp.split(':', 2).map((s) => s.trim());
    const verbSyns = CAPABILITY_SYNONYMS[verb] ?? [verb];
    const hasVerb = verbSyns.some((syn) => nameTokens.has(syn));
    const hasNoun = nameTokens.has(noun) || descTokens.has(noun);
    return hasVerb && hasNoun;
  }

  const synonyms = CAPABILITY_SYNONYMS[lowerExp];
  if (synonyms) {
    if (synonyms.some((syn) => nameTokens.has(syn))) return true;
    // Also match first-word verb phrases in description when tool name is domain-specific.
    const firstDescWords = tokenizeIdentifier((tool.description ?? '').split(/[.,;]/)[0] ?? '').slice(0, 6);
    return synonyms.some((syn) => firstDescWords.includes(syn));
  }

  return nameTokens.has(lowerExp) || lowerTool.includes(lowerExp);
}

/**
 * Evaluates whether exposed MCP tools satisfy expected capabilities and optional contract rules.
 */
export function evaluateCapabilities(
  tools: McpToolDefinition[],
  expectations: string[],
  contract?: CapabilityContractFile,
  totalSchemaBytes = 0
): CapabilityMatrixResult {
  const items: CapabilityCheckItem[] = [];
  const findings: Finding[] = [];

  const allCapabilities = [...new Set([...expectations, ...(contract?.requiredCapabilities ?? [])])];

  for (const cap of allCapabilities) {
    const matchedTools = tools.filter((t) => toolMatchesExpectation(t, cap)).map((t) => t.name);
    if (matchedTools.length > 0) {
      items.push({
        expectation: cap,
        status: 'pass',
        matchedTools,
        notes: `Covered by ${matchedTools.join(', ')}`,
      });
    } else {
      items.push({
        expectation: cap,
        status: 'missing',
        matchedTools: [],
        notes: `No exposed tool provides capability "${cap}".`,
      });
      findings.push({
        id: 'CAPABILITY_MISSING',
        severity: 'high',
        category: 'capability',
        target: cap,
        message: `Expected capability "${cap}" is missing from exposed MCP tools.`,
        remediation: `Expose a tool implementing "${cap}" or adjust the expected capability contract.`,
      });
    }
  }

  if (contract?.requiredTools) {
    const toolNames = new Set(tools.map((t) => t.name));
    for (const reqTool of contract.requiredTools) {
      if (!toolNames.has(reqTool)) {
        items.push({
          expectation: `tool:${reqTool}`,
          status: 'missing',
          matchedTools: [],
          notes: `Required tool "${reqTool}" is absent.`,
        });
        findings.push({
          id: 'CONTRACT_REQUIRED_TOOL_MISSING',
          severity: 'critical',
          category: 'capability',
          target: reqTool,
          message: `Contract requires tool "${reqTool}", which was not exposed by tools/list.`,
        });
      } else {
        items.push({
          expectation: `tool:${reqTool}`,
          status: 'pass',
          matchedTools: [reqTool],
          notes: `Exact tool "${reqTool}" present.`,
        });
      }
    }
  }

  if (contract?.forbiddenTools) {
    const forbidden = new Set(contract.forbiddenTools);
    for (const tool of tools) {
      if (forbidden.has(tool.name)) {
        findings.push({
          id: 'CONTRACT_FORBIDDEN_TOOL_EXPOSED',
          severity: 'critical',
          category: 'capability',
          target: tool.name,
          message: `Forbidden tool "${tool.name}" is exposed by the MCP server.`,
        });
      }
    }
  }

  if (typeof contract?.maxTools === 'number' && tools.length > contract.maxTools) {
    findings.push({
      id: 'CONTRACT_MAX_TOOLS_EXCEEDED',
      severity: 'high',
      category: 'capability',
      target: 'tools/list',
      message: `Server exposes ${tools.length} tools, exceeding contract limit of ${contract.maxTools}.`,
    });
  }

  if (typeof contract?.maxSchemaBytes === 'number' && totalSchemaBytes > contract.maxSchemaBytes) {
    findings.push({
      id: 'CONTRACT_MAX_SCHEMA_BYTES_EXCEEDED',
      severity: 'medium',
      category: 'capability',
      target: 'tools/list',
      message: `Total tool schema size (${totalSchemaBytes} bytes) exceeds contract limit (${contract.maxSchemaBytes} bytes).`,
    });
  }

  if (contract?.requireAnnotations) {
    for (const tool of tools) {
      if (!tool.annotations || Object.keys(tool.annotations).length === 0) {
        findings.push({
          id: 'CONTRACT_ANNOTATIONS_REQUIRED',
          severity: 'high',
          category: 'capability',
          target: tool.name,
          message: `Contract requires MCP annotations on every tool, but "${tool.name}" has none.`,
        });
      }
    }
  }

  return {
    expectations: items,
    passed: findings.every((f) => f.severity !== 'critical' && f.severity !== 'high'),
    findings,
  };
}
