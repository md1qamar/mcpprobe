import type { Finding, FuzzCaseKind, McpToolDefinition, ToolSchemaAudit } from './types.js';

const VALID_JSON_TYPES = new Set([
  'string',
  'number',
  'integer',
  'boolean',
  'array',
  'object',
  'null',
]);

const PATH_PARAM_HINT = /(path|file|dir|folder|uri|url|filename|filepath|root)/i;

/** Generated boundary or negative test payload for a single tool invocation. */
export interface GeneratedFuzzCase {
  kind: FuzzCaseKind;
  args: Record<string, unknown>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function computeDepth(node: unknown, seen = new Set<unknown>()): number {
  if (!isRecord(node) || seen.has(node)) return 0;
  seen.add(node);
  let maxChild = 0;

  if (isRecord(node.properties)) {
    for (const child of Object.values(node.properties)) {
      maxChild = Math.max(maxChild, computeDepth(child, seen));
    }
  }
  if (isRecord(node.items)) {
    maxChild = Math.max(maxChild, computeDepth(node.items, seen));
  }
  for (const key of ['anyOf', 'oneOf', 'allOf'] as const) {
    if (Array.isArray(node[key])) {
      for (const branch of node[key]) {
        maxChild = Math.max(maxChild, computeDepth(branch, seen));
      }
    }
  }
  return 1 + maxChild;
}

function matchesJsonType(value: unknown, declaredType: string): boolean {
  if (declaredType === 'null') return value === null;
  if (declaredType === 'array') return Array.isArray(value);
  if (declaredType === 'object') return isRecord(value);
  if (declaredType === 'integer') return typeof value === 'number' && Number.isInteger(value);
  return typeof value === declaredType;
}

function validateSchemaNode(
  toolName: string,
  pointer: string,
  node: Record<string, unknown>,
  findings: Finding[]
): void {
  const declaredType = node.type;
  if (typeof declaredType === 'string') {
    if (!VALID_JSON_TYPES.has(declaredType)) {
      findings.push({
        id: 'SCHEMA_INVALID_TYPE',
        severity: 'high',
        category: 'schema',
        target: `${toolName}:${pointer}`,
        message: `Unknown JSON Schema type "${declaredType}".`,
        remediation: 'Use a valid JSON Schema primitive type (string, number, integer, boolean, array, object, null).',
      });
    }
    if (declaredType === 'array' && !isRecord(node.items) && !Array.isArray(node.items)) {
      findings.push({
        id: 'SCHEMA_ARRAY_MISSING_ITEMS',
        severity: 'high',
        category: 'schema',
        target: `${toolName}:${pointer}`,
        message: `Array property "${pointer}" is missing an "items" schema (rejected by strict LLM tool callers).`,
        remediation: 'Add an "items" object schema specifying the element type.',
      });
    }
  } else if (Array.isArray(declaredType)) {
    for (const entry of declaredType) {
      if (typeof entry !== 'string' || !VALID_JSON_TYPES.has(entry)) {
        findings.push({
          id: 'SCHEMA_INVALID_TYPE',
          severity: 'high',
          category: 'schema',
          target: `${toolName}:${pointer}`,
          message: `Invalid entry "${String(entry)}" in type array.`,
        });
      }
    }
  }

  if (Array.isArray(node.enum)) {
    if (node.enum.length === 0) {
      findings.push({
        id: 'SCHEMA_EMPTY_ENUM',
        severity: 'high',
        category: 'schema',
        target: `${toolName}:${pointer}`,
        message: `Enum on "${pointer}" is empty and cannot match any value.`,
      });
    } else if (typeof declaredType === 'string') {
      const invalidEnum = node.enum.find((v) => !matchesJsonType(v, declaredType));
      if (invalidEnum !== undefined) {
        findings.push({
          id: 'SCHEMA_ENUM_TYPE_MISMATCH',
          severity: 'high',
          category: 'schema',
          target: `${toolName}:${pointer}`,
          message: `Enum value ${JSON.stringify(invalidEnum)} does not match declared type "${declaredType}".`,
        });
      }
    }
  }

  if (
    typeof node.minimum === 'number' &&
    typeof node.maximum === 'number' &&
    node.minimum > node.maximum
  ) {
    findings.push({
      id: 'SCHEMA_CONTRADICTORY_BOUNDS',
      severity: 'high',
      category: 'schema',
      target: `${toolName}:${pointer}`,
      message: `minimum (${node.minimum}) exceeds maximum (${node.maximum}).`,
    });
  }

  if (
    typeof node.minLength === 'number' &&
    typeof node.maxLength === 'number' &&
    node.minLength > node.maxLength
  ) {
    findings.push({
      id: 'SCHEMA_CONTRADICTORY_BOUNDS',
      severity: 'high',
      category: 'schema',
      target: `${toolName}:${pointer}`,
      message: `minLength (${node.minLength}) exceeds maxLength (${node.maxLength}).`,
    });
  }

  if (isRecord(node.properties)) {
    for (const [propName, propSchema] of Object.entries(node.properties)) {
      if (isRecord(propSchema)) {
        validateSchemaNode(toolName, `${pointer}.${propName}`, propSchema, findings);
      } else {
        findings.push({
          id: 'SCHEMA_INVALID_PROPERTY',
          severity: 'high',
          category: 'schema',
          target: `${toolName}:${pointer}.${propName}`,
          message: `Property "${propName}" schema must be a JSON object.`,
        });
      }
    }
  }

  if (isRecord(node.items)) {
    validateSchemaNode(toolName, `${pointer}[]`, node.items, findings);
  }
}

/**
 * Audits an MCP tool's metadata and JSON inputSchema for validity and agent usability.
 */
export function auditToolSchema(tool: McpToolDefinition): ToolSchemaAudit {
  const findings: Finding[] = [];
  const rawSchema = tool.inputSchema;
  const serialized = JSON.stringify(rawSchema ?? {});
  const schemaBytes = Buffer.byteLength(serialized, 'utf8');
  const estimatedTokens = Math.ceil(
    (serialized.length + (tool.description?.length ?? 0) + tool.name.length) / 4
  );

  if (!tool.name || !/^[a-zA-Z0-9._-]+$/.test(tool.name)) {
    findings.push({
      id: 'TOOL_INVALID_NAME',
      severity: 'high',
      category: 'schema',
      target: tool.name || '<unnamed>',
      message: `Tool name "${tool.name}" contains whitespace or unsupported characters.`,
      remediation: 'Use alphanumeric, underscore, hyphen, or dot characters only.',
    });
  }

  if (!tool.description || tool.description.trim().length === 0) {
    findings.push({
      id: 'TOOL_MISSING_DESCRIPTION',
      severity: 'medium',
      category: 'schema',
      target: tool.name,
      message: 'Tool is missing a description; coding agents rely on clear descriptions to choose tools.',
      remediation: 'Add a concise description stating purpose, inputs, and side effects.',
    });
  } else if (tool.description.trim().length < 12) {
    findings.push({
      id: 'TOOL_VAGUE_DESCRIPTION',
      severity: 'low',
      category: 'schema',
      target: tool.name,
      message: `Tool description is very short (${tool.description.trim().length} chars): "${tool.description.trim()}".`,
    });
  }

  if (!isRecord(rawSchema)) {
    findings.push({
      id: 'SCHEMA_MISSING_INPUT_SCHEMA',
      severity: 'critical',
      category: 'schema',
      target: tool.name,
      message: 'Tool is missing a valid inputSchema object.',
      remediation: 'Define inputSchema with { type: "object", properties: { ... } }.',
    });
    return {
      toolName: tool.name,
      valid: false,
      propertyCount: 0,
      requiredCount: 0,
      missingPropertyDescriptions: [],
      maxDepth: 0,
      schemaBytes,
      estimatedTokens,
      findings,
    };
  }

  const hasCombinator = Array.isArray(rawSchema.anyOf) || Array.isArray(rawSchema.oneOf) || Array.isArray(rawSchema.allOf);
  if (rawSchema.type !== 'object' && !hasCombinator) {
    findings.push({
      id: 'SCHEMA_ROOT_NOT_OBJECT',
      severity: 'high',
      category: 'schema',
      target: tool.name,
      message: `Root inputSchema.type must be "object" (found ${JSON.stringify(rawSchema.type ?? null)}).`,
      remediation: 'Set inputSchema.type to "object".',
    });
  }

  const properties = isRecord(rawSchema.properties) ? rawSchema.properties : {};
  const propertyNames = Object.keys(properties);
  const requiredList = Array.isArray(rawSchema.required)
    ? rawSchema.required.filter((r): r is string => typeof r === 'string')
    : [];

  for (const reqKey of requiredList) {
    if (!(reqKey in properties)) {
      findings.push({
        id: 'SCHEMA_REQUIRED_MISSING_PROPERTY',
        severity: 'high',
        category: 'schema',
        target: tool.name,
        message: `Required parameter "${reqKey}" is missing from inputSchema.properties.`,
        remediation: `Define "${reqKey}" in properties or remove it from required[].`,
      });
    }
  }

  const missingPropertyDescriptions: string[] = [];
  for (const [propName, propSchema] of Object.entries(properties)) {
    if (isRecord(propSchema)) {
      if (typeof propSchema.description !== 'string' || propSchema.description.trim().length === 0) {
        missingPropertyDescriptions.push(propName);
      }
    }
  }

  if (missingPropertyDescriptions.length > 0) {
    findings.push({
      id: 'SCHEMA_MISSING_PARAM_DESCRIPTIONS',
      severity: 'low',
      category: 'schema',
      target: tool.name,
      message: `Parameters missing descriptions: ${missingPropertyDescriptions.join(', ')}.`,
      remediation: 'Add parameter descriptions so agents supply accurate arguments without guessing.',
    });
  }

  validateSchemaNode(tool.name, '$', rawSchema, findings);

  const maxDepth = computeDepth(rawSchema);
  if (maxDepth > 5) {
    findings.push({
      id: 'SCHEMA_EXCESSIVE_DEPTH',
      severity: 'medium',
      category: 'schema',
      target: tool.name,
      message: `inputSchema nesting depth is ${maxDepth} (> 5), which degrades model tool-call accuracy.`,
    });
  }

  if (propertyNames.length > 20) {
    findings.push({
      id: 'SCHEMA_TOO_MANY_PROPERTIES',
      severity: 'medium',
      category: 'schema',
      target: tool.name,
      message: `Tool defines ${propertyNames.length} top-level parameters; consider splitting into focused tools.`,
    });
  }

  const hasCriticalOrHigh = findings.some((f) => f.severity === 'critical' || f.severity === 'high');
  return {
    toolName: tool.name,
    valid: !hasCriticalOrHigh,
    propertyCount: propertyNames.length,
    requiredCount: requiredList.length,
    missingPropertyDescriptions,
    maxDepth,
    schemaBytes,
    estimatedTokens,
    findings,
  };
}

function synthesizeMinimalValue(schema: Record<string, unknown> | undefined): unknown {
  if (!schema) return '';
  if (Array.isArray(schema.enum) && schema.enum.length > 0) {
    return schema.enum[0];
  }
  const t = Array.isArray(schema.type) ? schema.type[0] : schema.type;
  switch (t) {
    case 'string': {
      const minLen = typeof schema.minLength === 'number' ? schema.minLength : 0;
      if (schema.format === 'email') return 'probe@example.com';
      if (schema.format === 'uri' || schema.format === 'url') return 'https://example.com';
      return minLen > 0 ? 'a'.repeat(Math.min(minLen, 16)) : 'probe';
    }
    case 'integer':
      return typeof schema.minimum === 'number' ? Math.ceil(schema.minimum) : 1;
    case 'number':
      return typeof schema.minimum === 'number' ? schema.minimum : 1;
    case 'boolean':
      return false;
    case 'array':
      return [];
    case 'object':
      return {};
    case 'null':
      return null;
    default:
      return 'probe';
  }
}

function synthesizeEdgeValue(propName: string, schema: Record<string, unknown> | undefined): unknown {
  if (!schema) return '';
  if (Array.isArray(schema.enum) && schema.enum.length > 0) {
    return schema.enum[schema.enum.length - 1];
  }
  const t = Array.isArray(schema.type) ? schema.type[0] : schema.type;
  switch (t) {
    case 'string':
      return PATH_PARAM_HINT.test(propName) ? '' : '   ';
    case 'integer':
    case 'number':
      return typeof schema.minimum === 'number' ? schema.minimum : -1;
    case 'boolean':
      return true;
    case 'array':
      return [];
    case 'object':
      return {};
    default:
      return '';
  }
}

function synthesizeWrongTypeValue(schema: Record<string, unknown> | undefined): unknown {
  const t = Array.isArray(schema?.type) ? schema.type[0] : schema?.type;
  if (t === 'string') return 987654;
  if (t === 'number' || t === 'integer') return 'not-a-number';
  if (t === 'boolean') return 'not-a-boolean';
  if (t === 'array') return 'not-an-array';
  if (t === 'object') return ['not-an-object'];
  return { __invalidTypeProbe: true };
}

/**
 * Generates deterministic boundary and negative-validation inputs from an MCP tool's inputSchema.
 */
export function generateFuzzCases(tool: McpToolDefinition): GeneratedFuzzCase[] {
  const schema = isRecord(tool.inputSchema) ? tool.inputSchema : {};
  const properties = isRecord(schema.properties) ? schema.properties : {};
  const required = Array.isArray(schema.required)
    ? schema.required.filter((r): r is string => typeof r === 'string')
    : [];

  const minimalArgs: Record<string, unknown> = {};
  for (const req of required) {
    const propSchema = isRecord(properties[req]) ? properties[req] : undefined;
    minimalArgs[req] = synthesizeMinimalValue(propSchema);
  }

  const cases: GeneratedFuzzCase[] = [
    { kind: 'boundary-minimal', args: minimalArgs },
  ];

  const propEntries = Object.entries(properties);
  if (propEntries.length > 0) {
    const edgeArgs: Record<string, unknown> = {};
    for (const req of required) {
      const propSchema = isRecord(properties[req]) ? properties[req] : undefined;
      edgeArgs[req] = synthesizeEdgeValue(req, propSchema);
    }
    cases.push({ kind: 'boundary-edge', args: edgeArgs });

    const pathProp = propEntries.find(([name]) => PATH_PARAM_HINT.test(name));
    if (pathProp) {
      const traversalArgs = { ...minimalArgs };
      traversalArgs[pathProp[0]] = '../../__mcpprobe_nonexistent__/canary.txt';
      cases.push({ kind: 'path-traversal', args: traversalArgs });
    }
  }

  if (required.length > 0) {
    const omitted = { ...minimalArgs };
    delete omitted[required[0]];
    cases.push({ kind: 'missing-required', args: omitted });

    const firstReq = required[0];
    const firstSchema = isRecord(properties[firstReq]) ? properties[firstReq] : undefined;
    cases.push({
      kind: 'wrong-type',
      args: {
        ...minimalArgs,
        [firstReq]: synthesizeWrongTypeValue(firstSchema),
      },
    });
  } else if (propEntries.length > 0) {
    const [firstProp, rawFirstSchema] = propEntries[0];
    const firstSchema = isRecord(rawFirstSchema) ? rawFirstSchema : undefined;
    cases.push({
      kind: 'wrong-type',
      args: { [firstProp]: synthesizeWrongTypeValue(firstSchema) },
    });
  }

  return cases;
}
