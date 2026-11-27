import type { Finding, McpToolDefinition, ToolAnnotationAudit } from './types.js';

const DESTRUCTIVE_VERBS = new Set([
  'delete',
  'remove',
  'rm',
  'drop',
  'destroy',
  'purge',
  'wipe',
  'truncate',
  'kill',
  'terminate',
  'revoke',
  'nuke',
  'erase',
  'unlink',
]);

const WRITE_OR_SIDE_EFFECT_VERBS = new Set([
  'create',
  'add',
  'insert',
  'write',
  'save',
  'update',
  'edit',
  'modify',
  'patch',
  'set',
  'put',
  'post',
  'send',
  'deliver',
  'dispatch',
  'reply',
  'forward',
  'publish',
  'deploy',
  'upload',
  'transfer',
  'charge',
  'pay',
  'rename',
  'move',
  'install',
  'uninstall',
]);

const EXECUTE_VERBS = new Set(['exec', 'execute', 'run', 'shell', 'eval', 'command', 'bash', 'spawn']);

const READONLY_VERBS = new Set([
  'get',
  'read',
  'list',
  'ls',
  'search',
  'find',
  'query',
  'lookup',
  'fetch',
  'view',
  'show',
  'inspect',
  'describe',
  'count',
  'check',
  'stat',
  'ping',
  'health',
  'status',
  'validate',
  'preview',
]);

/** Splits snake_case, kebab-case, dot.case, and camelCase identifiers into lowercase tokens. */
export function tokenizeIdentifier(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .split(/[^a-zA-Z0-9]+/)
    .map((t) => t.trim().toLowerCase())
    .filter(Boolean);
}

function classifyToolIntent(tool: McpToolDefinition): ToolAnnotationAudit['inferredIntent'] {
  const tokens = tokenizeIdentifier(tool.name);
  const descTokens = tokenizeIdentifier(tool.description ?? '');

  if (tokens.some((t) => DESTRUCTIVE_VERBS.has(t))) return 'destructive';
  if (tokens.some((t) => EXECUTE_VERBS.has(t))) return 'execute';
  if (tokens.some((t) => WRITE_OR_SIDE_EFFECT_VERBS.has(t))) return 'write';
  if (tokens.some((t) => READONLY_VERBS.has(t))) return 'readonly';

  if (descTokens.some((t) => DESTRUCTIVE_VERBS.has(t))) return 'destructive';
  if (descTokens.some((t) => WRITE_OR_SIDE_EFFECT_VERBS.has(t))) return 'write';
  if (descTokens.some((t) => READONLY_VERBS.has(t))) return 'readonly';

  return 'unknown';
}

/**
 * Audits MCP ToolAnnotations against inferred semantic behavior from tool names and descriptions.
 */
export function auditToolAnnotations(tool: McpToolDefinition): ToolAnnotationAudit {
  const findings: Finding[] = [];
  const ann = tool.annotations;
  const hasAnnotations = Boolean(ann && Object.keys(ann).length > 0);
  const intent = classifyToolIntent(tool);

  if (!hasAnnotations) {
    const severity = intent === 'destructive' || intent === 'execute' ? 'medium' : 'low';
    findings.push({
      id: 'ANNOTATIONS_MISSING',
      severity,
      category: 'annotations',
      target: tool.name,
      message: `Tool "${tool.name}" omits MCP annotations (readOnlyHint/destructiveHint).`,
      remediation:
        'Add annotations (e.g. { readOnlyHint: true } or { readOnlyHint: false, destructiveHint: true }) so clients can enforce approval policies.',
    });
  } else {
    if (
      ann?.readOnlyHint === true &&
      (intent === 'destructive' || intent === 'write' || intent === 'execute')
    ) {
      findings.push({
        id: 'ANNOTATION_READONLY_CONTRADICTION',
        severity: 'critical',
        category: 'annotations',
        target: tool.name,
        message: `Tool "${tool.name}" is marked readOnlyHint: true, but its name/description indicates "${intent}" side effects.`,
        remediation: 'Set readOnlyHint: false and destructiveHint accurately so agents do not auto-run mutating actions.',
      });
    }

    if (intent === 'destructive' && ann?.destructiveHint === false) {
      findings.push({
        id: 'ANNOTATION_DESTRUCTIVE_CONTRADICTION',
        severity: 'high',
        category: 'annotations',
        target: tool.name,
        message: `Tool "${tool.name}" has destructive semantics but explicitly sets destructiveHint: false.`,
        remediation: 'Set destructiveHint: true for delete/drop/purge/revoke operations.',
      });
    } else if (intent === 'destructive' && ann?.destructiveHint === undefined) {
      findings.push({
        id: 'ANNOTATION_DESTRUCTIVE_UNDECLARED',
        severity: 'medium',
        category: 'annotations',
        target: tool.name,
        message: `Destructive tool "${tool.name}" does not set destructiveHint: true.`,
        remediation: 'Set annotations.destructiveHint = true and annotations.readOnlyHint = false.',
      });
    }

    if (intent === 'readonly' && ann?.readOnlyHint === false && ann?.destructiveHint === true) {
      findings.push({
        id: 'ANNOTATION_SUSPICIOUS_READONLY_NAME',
        severity: 'medium',
        category: 'annotations',
        target: tool.name,
        message: `Tool "${tool.name}" sounds read-only but declares destructiveHint: true.`,
      });
    }
  }

  const safeForReadonlyFuzz =
    ann?.readOnlyHint === true &&
    intent !== 'destructive' &&
    intent !== 'write' &&
    intent !== 'execute';

  return {
    toolName: tool.name,
    inferredIntent: intent,
    hasAnnotations,
    safeForReadonlyFuzz,
    findings,
  };
}
