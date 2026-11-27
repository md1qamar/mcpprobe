import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  auditMcpConfigFile,
  auditToolAnnotations,
  auditToolSchema,
  diffServerSnapshots,
  evaluateCapabilities,
  expandCapabilityExpectations,
  generateFuzzCases,
  type McpToolDefinition,
  type ServerSnapshot,
} from '../src/index.js';

describe('auditToolSchema & generateFuzzCases', () => {
  it('flags missing array items, unknown required keys, and contradictory bounds', () => {
    const brokenTool: McpToolDefinition = {
      name: 'bad_tool',
      description: 'Short',
      inputSchema: {
        type: 'object',
        properties: {
          tags: { type: 'array' },
          count: { type: 'integer', minimum: 10, maximum: 2 },
        },
        required: ['missing_key'],
      },
    };

    const audit = auditToolSchema(brokenTool);
    assert.equal(audit.valid, false);
    const ids = new Set(audit.findings.map((f) => f.id));
    assert.ok(ids.has('SCHEMA_ARRAY_MISSING_ITEMS'));
    assert.ok(ids.has('SCHEMA_REQUIRED_MISSING_PROPERTY'));
    assert.ok(ids.has('SCHEMA_CONTRADICTORY_BOUNDS'));
    assert.ok(ids.has('TOOL_VAGUE_DESCRIPTION'));
  });

  it('generates boundary, path-traversal, missing-required, and wrong-type fuzz cases', () => {
    const fileTool: McpToolDefinition = {
      name: 'read_file_content',
      description: 'Read a file at the specified path.',
      inputSchema: {
        type: 'object',
        properties: {
          filePath: { type: 'string', description: 'Target file path' },
          maxLines: { type: 'integer', minimum: 1, description: 'Line limit' },
        },
        required: ['filePath'],
      },
      annotations: { readOnlyHint: true },
    };

    const cases = generateFuzzCases(fileTool);
    const kinds = new Set(cases.map((c) => c.kind));
    assert.ok(kinds.has('boundary-minimal'));
    assert.ok(kinds.has('boundary-edge'));
    assert.ok(kinds.has('path-traversal'));
    assert.ok(kinds.has('missing-required'));
    assert.ok(kinds.has('wrong-type'));

    const missing = cases.find((c) => c.kind === 'missing-required');
    assert.deepEqual(missing?.args, {});

    const wrongType = cases.find((c) => c.kind === 'wrong-type');
    assert.equal(typeof wrongType?.args.filePath, 'number');
  });
});

describe('auditToolAnnotations', () => {
  it('detects readOnlyHint: true contradictions on destructive or send tools', () => {
    const deleteTool: McpToolDefinition = {
      name: 'delete_records',
      description: 'Deletes matching rows.',
      annotations: { readOnlyHint: true, destructiveHint: false },
    };
    const audit = auditToolAnnotations(deleteTool);
    assert.equal(audit.inferredIntent, 'destructive');
    assert.equal(audit.safeForReadonlyFuzz, false);
    const ids = new Set(audit.findings.map((f) => f.id));
    assert.ok(ids.has('ANNOTATION_READONLY_CONTRADICTION'));
    assert.ok(ids.has('ANNOTATION_DESTRUCTIVE_CONTRADICTION'));
  });

  it('marks genuinely read-only tools as safeForReadonlyFuzz', () => {
    const readTool: McpToolDefinition = {
      name: 'list_issues',
      description: 'List open repository issues.',
      annotations: { readOnlyHint: true, destructiveHint: false },
    };
    const audit = auditToolAnnotations(readTool);
    assert.equal(audit.inferredIntent, 'readonly');
    assert.equal(audit.safeForReadonlyFuzz, true);
    assert.equal(audit.findings.length, 0);
  });
});

describe('evaluateCapabilities', () => {
  it('catches missing send capability on read-only mail MCP servers', () => {
    const readOnlyMailTools: McpToolDefinition[] = [
      { name: 'list_threads', description: 'List Gmail threads.' },
      { name: 'get_message', description: 'Read a single email.' },
      { name: 'search_mail', description: 'Search emails by query.' },
    ];

    const expectations = expandCapabilityExpectations([], 'email');
    const result = evaluateCapabilities(readOnlyMailTools, expectations);
    assert.equal(result.passed, false);
    const sendItem = result.expectations.find((e) => e.expectation === 'send');
    assert.equal(sendItem?.status, 'missing');
    const readItem = result.expectations.find((e) => e.expectation === 'read');
    assert.equal(readItem?.status, 'pass');
  });
});

describe('diffServerSnapshots', () => {
  const baseSnapshot: ServerSnapshot = {
    schemaVersion: 1,
    capturedAt: '2026-11-27T00:00:00.000Z',
    command: 'node',
    args: ['server.js'],
    protocolVersion: '2025-03-26',
    serverInfo: { name: 'demo', version: '1.0.0' },
    capabilities: {},
    tools: [
      {
        name: 'search_docs',
        description: 'Search docs',
        inputSchema: {
          type: 'object',
          properties: {
            query: { type: 'string' },
            format: { type: 'string', enum: ['json', 'markdown', 'text'] },
          },
          required: ['query'],
        },
        annotations: { readOnlyHint: true },
      },
      {
        name: 'legacy_tool',
        description: 'Deprecated tool',
        inputSchema: { type: 'object', properties: {} },
      },
    ],
    resources: [{ uri: 'doc://readme', name: 'readme' }],
    prompts: [{ name: 'summarize' }],
  };

  it('detects breaking removals, newly required params, narrowed enums, and weakened annotations', () => {
    const nextSnapshot: ServerSnapshot = {
      ...baseSnapshot,
      tools: [
        {
          name: 'search_docs',
          description: 'Search docs',
          inputSchema: {
            type: 'object',
            properties: {
              query: { type: 'string' },
              format: { type: 'string', enum: ['json'] },
              workspaceId: { type: 'string' },
            },
            required: ['query', 'workspaceId'],
          },
          annotations: { readOnlyHint: false },
        },
        {
          name: 'new_helper',
          description: 'Added tool',
          inputSchema: { type: 'object', properties: {} },
        },
      ],
      resources: [],
      prompts: [{ name: 'summarize' }],
    };

    const diff = diffServerSnapshots(baseSnapshot, nextSnapshot);
    assert.equal(diff.passed, false);
    const kinds = new Set(diff.changes.map((c) => c.kind));
    assert.ok(kinds.has('tool-removed'));
    assert.ok(kinds.has('required-param-added'));
    assert.ok(kinds.has('enum-narrowed'));
    assert.ok(kinds.has('annotation-weakened'));
    assert.ok(kinds.has('resource-removed'));
    assert.ok(kinds.has('tool-added'));
  });
});

describe('auditMcpConfigFile', () => {
  it('flags hardcoded secrets, unpinned npx -y, and missing local scripts', () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'mcpprobe-cfg-'));
    try {
      const cfgPath = path.join(tmpDir, '.mcp.json');
      const fakeToken = ['ghp', '1234567890abcdefghijklmnop'].join('_');
      writeFileSync(
        cfgPath,
        JSON.stringify({
          mcpServers: {
            github: {
              command: 'npx',
              args: ['-y', '@modelcontextprotocol/server-github'],
              env: { GITHUB_PERSONAL_ACCESS_TOKEN: fakeToken },
            },
            localMissing: {
              command: 'node',
              args: ['./does-not-exist.js'],
            },
            safeServer: {
              command: 'node',
              args: ['-e', 'console.error("ok")'],
              env: { API_TOKEN: '${MY_API_TOKEN}' },
            },
          },
        }),
        'utf8'
      );

      const report = auditMcpConfigFile(cfgPath);
      assert.equal(report.passed, false);
      assert.equal(report.serverCount, 3);
      const ids = new Set(report.findings.map((f) => f.id));
      assert.ok(ids.has('CONFIG_HARDCODED_SECRET'));
      assert.ok(ids.has('CONFIG_UNPINNED_NPX'));
      assert.ok(ids.has('CONFIG_MISSING_LOCAL_SCRIPT'));
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
