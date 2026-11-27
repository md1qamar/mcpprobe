import type {
  ContractDiffChange,
  ContractDiffReport,
  Finding,
  McpToolDefinition,
  ServerSnapshot,
} from './types.js';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function getToolProps(tool: McpToolDefinition): Record<string, Record<string, unknown>> {
  if (!isRecord(tool.inputSchema) || !isRecord(tool.inputSchema.properties)) {
    return {};
  }
  const out: Record<string, Record<string, unknown>> = {};
  for (const [k, v] of Object.entries(tool.inputSchema.properties)) {
    if (isRecord(v)) out[k] = v;
  }
  return out;
}

function getRequiredSet(tool: McpToolDefinition): Set<string> {
  if (!isRecord(tool.inputSchema) || !Array.isArray(tool.inputSchema.required)) {
    return new Set();
  }
  return new Set(tool.inputSchema.required.filter((r): r is string => typeof r === 'string'));
}

function normalizeType(schema: Record<string, unknown>): string {
  if (Array.isArray(schema.type)) {
    return [...schema.type].map(String).sort().join('|');
  }
  if (typeof schema.type === 'string') return schema.type;
  return 'any';
}

function totalToolBytes(tools: McpToolDefinition[]): number {
  return tools.reduce((acc, t) => acc + Buffer.byteLength(JSON.stringify(t.inputSchema ?? {}), 'utf8'), 0);
}

/**
 * Compares two MCP ServerSnapshot contracts and identifies breaking and non-breaking changes.
 */
export function diffServerSnapshots(baseline: ServerSnapshot, current: ServerSnapshot): ContractDiffReport {
  const changes: ContractDiffChange[] = [];
  const findings: Finding[] = [];

  const baseTools = new Map(baseline.tools.map((t) => [t.name, t]));
  const currTools = new Map(current.tools.map((t) => [t.name, t]));

  for (const [name, oldTool] of baseTools.entries()) {
    const newTool = currTools.get(name);
    if (!newTool) {
      changes.push({
        kind: 'tool-removed',
        breaking: true,
        target: name,
        detail: `Tool "${name}" was removed.`,
      });
      continue;
    }

    const oldProps = getToolProps(oldTool);
    const newProps = getToolProps(newTool);
    const oldReq = getRequiredSet(oldTool);
    const newReq = getRequiredSet(newTool);

    for (const reqKey of newReq) {
      if (!oldReq.has(reqKey)) {
        changes.push({
          kind: 'required-param-added',
          breaking: true,
          target: `${name}.${reqKey}`,
          detail: `Parameter "${reqKey}" became newly required on "${name}".`,
        });
      }
    }

    for (const oldKey of Object.keys(oldProps)) {
      if (!(oldKey in newProps)) {
        changes.push({
          kind: 'param-removed',
          breaking: true,
          target: `${name}.${oldKey}`,
          detail: `Parameter "${oldKey}" was removed from "${name}".`,
        });
        continue;
      }

      const oldType = normalizeType(oldProps[oldKey]);
      const newType = normalizeType(newProps[oldKey]);
      if (oldType !== newType) {
        changes.push({
          kind: 'param-type-changed',
          breaking: true,
          target: `${name}.${oldKey}`,
          detail: `Parameter "${oldKey}" changed type from "${oldType}" to "${newType}".`,
        });
      }

      if (Array.isArray(oldProps[oldKey].enum)) {
        const oldEnum = new Set(oldProps[oldKey].enum.map((v) => JSON.stringify(v)));
        const newEnumArr = Array.isArray(newProps[oldKey].enum) ? newProps[oldKey].enum : null;
        if (!newEnumArr) {
          // Removing enum constraint widens accepted values; non-breaking.
          changes.push({
            kind: 'enum-widened',
            breaking: false,
            target: `${name}.${oldKey}`,
            detail: `Enum constraint removed on "${oldKey}" (widened).`,
          });
        } else {
          const newEnum = new Set(newEnumArr.map((v) => JSON.stringify(v)));
          const removedVals = [...oldEnum].filter((v) => !newEnum.has(v));
          const addedVals = [...newEnum].filter((v) => !oldEnum.has(v));
          if (removedVals.length > 0) {
            changes.push({
              kind: 'enum-narrowed',
              breaking: true,
              target: `${name}.${oldKey}`,
              detail: `Enum values removed on "${oldKey}": ${removedVals.join(', ')}.`,
            });
          } else if (addedVals.length > 0) {
            changes.push({
              kind: 'enum-widened',
              breaking: false,
              target: `${name}.${oldKey}`,
              detail: `Enum values added on "${oldKey}": ${addedVals.join(', ')}.`,
            });
          }
        }
      }
    }

    for (const newKey of Object.keys(newProps)) {
      if (!(newKey in oldProps) && !newReq.has(newKey)) {
        changes.push({
          kind: 'optional-param-added',
          breaking: false,
          target: `${name}.${newKey}`,
          detail: `Optional parameter "${newKey}" added to "${name}".`,
        });
      }
    }

    if (oldTool.annotations?.readOnlyHint === true && newTool.annotations?.readOnlyHint === false) {
      changes.push({
        kind: 'annotation-weakened',
        breaking: true,
        target: name,
        detail: `Tool "${name}" changed readOnlyHint from true to false.`,
      });
    }
    if (oldTool.annotations?.destructiveHint === false && newTool.annotations?.destructiveHint === true) {
      changes.push({
        kind: 'annotation-weakened',
        breaking: true,
        target: name,
        detail: `Tool "${name}" changed destructiveHint from false to true.`,
      });
    }

    if (oldTool.description && (!newTool.description || newTool.description.trim().length === 0)) {
      changes.push({
        kind: 'description-removed',
        breaking: false,
        target: name,
        detail: `Tool "${name}" description was removed.`,
      });
    }
  }

  for (const name of currTools.keys()) {
    if (!baseTools.has(name)) {
      changes.push({
        kind: 'tool-added',
        breaking: false,
        target: name,
        detail: `New tool "${name}" added.`,
      });
    }
  }

  const baseResources = new Set(baseline.resources.map((r) => r.uri));
  const currResources = new Set(current.resources.map((r) => r.uri));
  for (const uri of baseResources) {
    if (!currResources.has(uri)) {
      changes.push({ kind: 'resource-removed', breaking: true, target: uri, detail: `Resource "${uri}" removed.` });
    }
  }
  for (const uri of currResources) {
    if (!baseResources.has(uri)) {
      changes.push({ kind: 'resource-added', breaking: false, target: uri, detail: `Resource "${uri}" added.` });
    }
  }

  const basePrompts = new Set(baseline.prompts.map((p) => p.name));
  const currPrompts = new Set(current.prompts.map((p) => p.name));
  for (const p of basePrompts) {
    if (!currPrompts.has(p)) {
      changes.push({ kind: 'prompt-removed', breaking: true, target: p, detail: `Prompt "${p}" removed.` });
    }
  }
  for (const p of currPrompts) {
    if (!basePrompts.has(p)) {
      changes.push({ kind: 'prompt-added', breaking: false, target: p, detail: `Prompt "${p}" added.` });
    }
  }

  for (const change of changes) {
    findings.push({
      id: `DIFF_${change.kind.toUpperCase().replace(/-/g, '_')}`,
      severity: change.breaking ? 'high' : 'info',
      category: 'diff',
      target: change.target,
      message: change.detail,
    });
  }

  const breakingCount = changes.filter((c) => c.breaking).length;
  const nonBreakingCount = changes.length - breakingCount;

  return {
    breakingCount,
    nonBreakingCount,
    passed: breakingCount === 0,
    schemaBytesDelta: totalToolBytes(current.tools) - totalToolBytes(baseline.tools),
    changes,
    findings,
  };
}
