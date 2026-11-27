import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { formatProbeReport, probeMcpServer } from '../src/index.js';
import { runCli, splitCommandString } from '../src/cli.js';

function resolveFixture(name: string): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const fromDist = path.resolve(here, '../../test/fixtures', name);
  if (existsSync(fromDist)) return fromDist;
  return path.resolve(here, 'fixtures', name);
}

describe('splitCommandString', () => {
  it('preserves quoted paths with spaces', () => {
    const tokens = splitCommandString('node "path with spaces/server.mjs" --port 3000');
    assert.deepEqual(tokens, ['node', 'path with spaces/server.mjs', '--port', '3000']);
  });
});

describe('probeMcpServer E2E', () => {
  it('passes healthy paginated MCP server with fuzzing and email capability preset', async () => {
    const fixture = resolveFixture('healthy-server.mjs');
    const report = await probeMcpServer({
      command: process.execPath,
      args: [fixture],
      fuzz: true,
      expectCapabilities: ['read', 'list', 'search', 'send', 'create', 'delete'],
    });

    assert.equal(report.verdict, 'PASS');
    assert.equal(report.score, 100);
    assert.equal(report.protocol.initialized, true);
    assert.equal(report.protocol.pingSucceeded, true);
    assert.equal(report.protocol.unknownMethodHandled, true);
    assert.equal(report.protocol.unknownMethodCode, -32601);
    assert.equal(report.tools.length, 6);
    assert.equal(report.resources.length, 1);
    assert.equal(report.prompts.length, 1);
    assert.equal(report.framing.stdoutViolations.length, 0);
    assert.ok(report.framing.stderrLines.some((l) => l.includes('[healthy-server]')));
    assert.ok(report.fuzzSummary.casesRun > 0);
    assert.equal(report.fuzzSummary.failures, 0);
    assert.ok(report.fuzzSummary.casesSkipped >= 3);

    const sarif = JSON.parse(formatProbeReport(report, 'sarif'));
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].tool.driver.name, 'mcpprobe');
  });

  it('catches stdout pollution, annotation contradiction, schema bugs, missing send, and fuzz crash on broken server', async () => {
    const fixture = resolveFixture('broken-server.mjs');
    const report = await probeMcpServer({
      command: process.execPath,
      args: [fixture],
      fuzz: true,
      expectCapabilities: ['read', 'send'],
    });

    assert.equal(report.verdict, 'FAIL');
    const ids = new Set(report.findings.map((f) => f.id));
    assert.ok(ids.has('FRAMING_STDOUT_POLLUTION'));
    assert.ok(ids.has('ANNOTATION_READONLY_CONTRADICTION'));
    assert.ok(ids.has('SCHEMA_ARRAY_MISSING_ITEMS'));
    assert.ok(ids.has('SCHEMA_REQUIRED_MISSING_PROPERTY'));
    assert.ok(ids.has('CAPABILITY_MISSING'));
    assert.ok(ids.has('FUZZ_SERVER_CRASHED'));
  });

  it('enforces RPC timeout and cleans up stalled server processes', async () => {
    const fixture = resolveFixture('slow-server.mjs');
    const report = await probeMcpServer({
      command: process.execPath,
      args: [fixture],
      fuzz: true,
      timeoutMs: 250,
    });

    assert.equal(report.verdict, 'FAIL');
    const ids = new Set(report.findings.map((f) => f.id));
    assert.ok(ids.has('FUZZ_TOOL_TIMEOUT'));
  });
});

describe('CLI end-to-end flows', () => {
  it('supports test, inspect, snapshot, diff, and audit-config --live', async () => {
    const healthy = resolveFixture('healthy-server.mjs');
    const broken = resolveFixture('broken-server.mjs');
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'mcpprobe-cli-'));

    try {
      const snapPath = path.join(tmpDir, 'baseline.json');
      const reportPath = path.join(tmpDir, 'report.md');
      const cfgPath = path.join(tmpDir, '.mcp.json');

      const snapCode = await runCli([
        'snapshot',
        '--out',
        snapPath,
        '--',
        process.execPath,
        healthy,
      ]);
      assert.equal(snapCode, 0);
      assert.equal(existsSync(snapPath), true);

      const sameDiffCode = await runCli([
        'diff',
        snapPath,
        '--',
        process.execPath,
        healthy,
      ]);
      assert.equal(sameDiffCode, 0);

      const breakingDiffCode = await runCli([
        'diff',
        snapPath,
        '--',
        process.execPath,
        broken,
      ]);
      assert.equal(breakingDiffCode, 1);

      const testPassCode = await runCli([
        'test',
        '--fuzz',
        '--preset',
        'email',
        '--format',
        'markdown',
        '--out',
        reportPath,
        '--',
        process.execPath,
        healthy,
      ]);
      assert.equal(testPassCode, 0);
      assert.ok(readFileSync(reportPath, 'utf8').includes('# mcpprobe Report: **PASS**'));

      const inspectCode = await runCli([
        'inspect',
        '--format',
        'json',
        '--',
        process.execPath,
        healthy,
      ]);
      assert.equal(inspectCode, 0);

      writeFileSync(
        cfgPath,
        JSON.stringify({
          mcpServers: {
            healthyMail: {
              command: process.execPath,
              args: [healthy],
            },
          },
        }),
        'utf8'
      );

      const auditLiveCode = await runCli(['audit-config', cfgPath, '--live']);
      assert.equal(auditLiveCode, 0);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
