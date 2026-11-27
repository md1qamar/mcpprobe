import { auditToolAnnotations } from './annotation-auditor.js';
import {
  evaluateCapabilities,
  expandCapabilityExpectations,
  loadCapabilityContract,
} from './capability-auditor.js';
import { auditToolSchema, generateFuzzCases } from './schema-auditor.js';
import { McpStdioClient } from './stdio-client.js';
import type {
  CapabilityMatrixResult,
  Finding,
  FuzzCaseResult,
  FuzzSummary,
  McpPromptDefinition,
  McpResourceDefinition,
  McpToolDefinition,
  ProbeOptions,
  ProbeReport,
  ProtocolCheckSummary,
  ServerSnapshot,
  ToolAnnotationAudit,
  ToolSchemaAudit,
} from './types.js';

const SEVERITY_PENALTY: Record<Finding['severity'], number> = {
  critical: 25,
  high: 12,
  medium: 5,
  low: 1,
  info: 0,
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function validateCallToolResultShape(result: unknown): string | null {
  if (!isRecord(result)) return 'tools/call result is not an object';
  if (result.content !== undefined && !Array.isArray(result.content)) {
    return 'tools/call result.content must be an array';
  }
  if (Array.isArray(result.content)) {
    for (const block of result.content) {
      if (!isRecord(block) || typeof block.type !== 'string') {
        return 'tools/call content item is missing string "type" field';
      }
    }
  }
  if (result.content === undefined && result.structuredContent === undefined) {
    return 'tools/call result must include content[] or structuredContent';
  }
  return null;
}

function computeScore(findings: Finding[]): number {
  let score = 100;
  for (const finding of findings) {
    score -= SEVERITY_PENALTY[finding.severity];
  }
  return Math.max(0, Math.min(100, score));
}

function summarizeFindings(findings: Finding[]) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    counts[f.severity] += 1;
  }
  return counts;
}

/**
 * Executes a full live probe against a local stdio MCP server:
 * handshake, protocol conformance, framing checks, schema & annotation audits,
 * capability matrix verification, and safe boundary fuzzing.
 */
export async function probeMcpServer(options: ProbeOptions): Promise<ProbeReport> {
  const startedAt = Date.now();
  const timeoutMs = options.timeoutMs ?? 5000;
  const minScore = options.minScore ?? 70;
  const findings: Finding[] = [];

  const client = new McpStdioClient({
    command: options.command,
    args: options.args,
    cwd: options.cwd,
    env: options.env,
    timeoutMs,
  });

  const protocol: ProtocolCheckSummary = {
    initialized: false,
    protocolVersion: '',
    serverName: 'unknown',
    serverVersion: 'unknown',
    pingSupported: false,
    pingSucceeded: false,
    toolsListSucceeded: false,
    resourcesListSucceeded: null,
    promptsListSucceeded: null,
    unknownMethodHandled: false,
    handshakeMs: 0,
  };

  let capabilities: Record<string, unknown> = {};
  let tools: McpToolDefinition[] = [];
  let resources: McpResourceDefinition[] = [];
  let prompts: McpPromptDefinition[] = [];

  try {
    await client.start();

    const initStart = Date.now();
    try {
      const initResult = await client.initialize();
      protocol.initialized = true;
      protocol.protocolVersion = initResult.protocolVersion;
      protocol.serverName = initResult.serverInfo?.name ?? 'unnamed-server';
      protocol.serverVersion = initResult.serverInfo?.version ?? '0.0.0';
      protocol.handshakeMs = Date.now() - initStart;
      capabilities = initResult.capabilities;

      if (!initResult.serverInfo?.name) {
        findings.push({
          id: 'PROTOCOL_MISSING_SERVER_INFO',
          severity: 'low',
          category: 'protocol',
          target: 'initialize',
          message: 'Server initialize response omitted serverInfo.name.',
        });
      }
    } catch (err) {
      protocol.handshakeMs = Date.now() - initStart;
      findings.push({
        id: 'PROTOCOL_INITIALIZE_FAILED',
        severity: 'critical',
        category: 'protocol',
        target: 'initialize',
        message: `MCP initialize handshake failed: ${err instanceof Error ? err.message : String(err)}`,
      });
    }

    if (protocol.initialized && !client.hasExited()) {
      try {
        const pingResp = await client.request('ping', {});
        if (!pingResp.error) {
          protocol.pingSupported = true;
          protocol.pingSucceeded = true;
        } else if (pingResp.error.code === -32601) {
          protocol.pingSupported = false;
          protocol.pingSucceeded = false;
          findings.push({
            id: 'PROTOCOL_PING_UNSUPPORTED',
            severity: 'info',
            category: 'protocol',
            target: 'ping',
            message: 'Server returned -32601 for ping (recommended by MCP spec).',
          });
        } else {
          protocol.pingSupported = true;
          protocol.pingSucceeded = false;
          findings.push({
            id: 'PROTOCOL_PING_ERROR',
            severity: 'low',
            category: 'protocol',
            target: 'ping',
            message: `ping failed with code ${pingResp.error.code}: ${pingResp.error.message}`,
          });
        }
      } catch (err) {
        findings.push({
          id: 'PROTOCOL_PING_TIMEOUT',
          severity: 'medium',
          category: 'protocol',
          target: 'ping',
          message: `ping request failed: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
    }

    if (protocol.initialized && !client.hasExited()) {
      try {
        tools = await client.listTools();
        protocol.toolsListSucceeded = true;

        const seenNames = new Set<string>();
        for (const tool of tools) {
          if (seenNames.has(tool.name)) {
            findings.push({
              id: 'PROTOCOL_DUPLICATE_TOOL_NAME',
              severity: 'critical',
              category: 'protocol',
              target: tool.name,
              message: `Duplicate tool name "${tool.name}" returned by tools/list.`,
            });
          }
          seenNames.add(tool.name);
        }
      } catch (err) {
        findings.push({
          id: 'PROTOCOL_TOOLS_LIST_FAILED',
          severity: 'critical',
          category: 'protocol',
          target: 'tools/list',
          message: `tools/list failed: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
    }

    if (protocol.initialized && !client.hasExited() && 'resources' in capabilities) {
      try {
        resources = await client.listResources();
        protocol.resourcesListSucceeded = true;
      } catch (err) {
        protocol.resourcesListSucceeded = false;
        findings.push({
          id: 'PROTOCOL_RESOURCES_LIST_FAILED',
          severity: 'medium',
          category: 'protocol',
          target: 'resources/list',
          message: `Server declared resources capability but resources/list failed: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
    }

    if (protocol.initialized && !client.hasExited() && 'prompts' in capabilities) {
      try {
        prompts = await client.listPrompts();
        protocol.promptsListSucceeded = true;
      } catch (err) {
        protocol.promptsListSucceeded = false;
        findings.push({
          id: 'PROTOCOL_PROMPTS_LIST_FAILED',
          severity: 'medium',
          category: 'protocol',
          target: 'prompts/list',
          message: `Server declared prompts capability but prompts/list failed: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
    }

    if (protocol.initialized && !client.hasExited()) {
      try {
        const unknownResp = await client.request('mcpprobe/nonexistent_method_check', {});
        if (unknownResp.error) {
          protocol.unknownMethodHandled = true;
          protocol.unknownMethodCode = unknownResp.error.code;
          if (unknownResp.error.code !== -32601) {
            findings.push({
              id: 'PROTOCOL_UNKNOWN_METHOD_WRONG_CODE',
              severity: 'low',
              category: 'protocol',
              target: 'unknown-method',
              message: `Unknown method returned code ${unknownResp.error.code} instead of JSON-RPC -32601 (Method not found).`,
            });
          }
        } else {
          findings.push({
            id: 'PROTOCOL_UNKNOWN_METHOD_SUCCEEDED',
            severity: 'medium',
            category: 'protocol',
            target: 'unknown-method',
            message: 'Server returned a success result for an unknown JSON-RPC method instead of error -32601.',
          });
        }
      } catch (err) {
        findings.push({
          id: 'PROTOCOL_UNKNOWN_METHOD_CRASH',
          severity: 'high',
          category: 'protocol',
          target: 'unknown-method',
          message: `Server failed or timed out on unknown method probe: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
    }

    // Perform schema & annotation audits on all discovered tools.
    const schemaAudits: ToolSchemaAudit[] = tools.map((t) => auditToolSchema(t));
    const annotationAudits: ToolAnnotationAudit[] = tools.map((t) => auditToolAnnotations(t));

    for (const sa of schemaAudits) findings.push(...sa.findings);
    for (const aa of annotationAudits) findings.push(...aa.findings);

    const totalSchemaBytes = schemaAudits.reduce((sum, s) => sum + s.schemaBytes, 0);
    const estimatedContextTokens = schemaAudits.reduce((sum, s) => sum + s.estimatedTokens, 0);

    let capabilityCheck: CapabilityMatrixResult | undefined;
    const contract = options.contractPath ? loadCapabilityContract(options.contractPath) : undefined;
    const expectations = expandCapabilityExpectations(options.expectCapabilities ?? []);

    if (expectations.length > 0 || contract) {
      capabilityCheck = evaluateCapabilities(tools, expectations, contract, totalSchemaBytes);
      findings.push(...capabilityCheck.findings);
    }

    // Run boundary & negative fuzz probes when requested.
    const fuzzResults: FuzzCaseResult[] = [];
    const fuzzFindings: Finding[] = [];
    const allowMutating = Boolean(options.allowMutating);

    if (options.fuzz && protocol.initialized && tools.length > 0) {
      const annotationMap = new Map(annotationAudits.map((a) => [a.toolName, a]));
      for (const tool of tools) {
        const annAudit = annotationMap.get(tool.name);
        if (!annAudit?.safeForReadonlyFuzz && !allowMutating) {
          fuzzResults.push({
            toolName: tool.name,
            kind: 'skipped-mutating',
            args: {},
            outcome: 'skipped',
            durationMs: 0,
            detail: 'Skipped live fuzz invocation (not marked readOnlyHint: true; pass --allow-mutating to enable).',
          });
          continue;
        }

        const cases = generateFuzzCases(tool);
        for (const testCase of cases) {
          if (client.hasExited()) {
            fuzzResults.push({
              toolName: tool.name,
              kind: testCase.kind,
              args: testCase.args,
              outcome: 'skipped',
              durationMs: 0,
              detail: 'Skipped after server process exited from an earlier fuzz failure.',
            });
            continue;
          }

          const caseStart = Date.now();
          try {
            const { response, result } = await client.callTool(tool.name, testCase.args, timeoutMs);
            const caseMs = Date.now() - caseStart;

            if (response.error) {
              fuzzResults.push({
                toolName: tool.name,
                kind: testCase.kind,
                args: testCase.args,
                outcome: 'rpc-error',
                durationMs: caseMs,
                detail: `JSON-RPC error (${response.error.code}): ${response.error.message}`,
              });
            } else {
              const shapeError = validateCallToolResultShape(result);
              if (shapeError) {
                fuzzResults.push({
                  toolName: tool.name,
                  kind: testCase.kind,
                  args: testCase.args,
                  outcome: 'protocol-violation',
                  durationMs: caseMs,
                  detail: shapeError,
                });
                fuzzFindings.push({
                  id: 'FUZZ_INVALID_TOOL_RESULT_SHAPE',
                  severity: 'high',
                  category: 'fuzz',
                  target: `${tool.name} [${testCase.kind}]`,
                  message: `Invalid tools/call response shape: ${shapeError}`,
                });
              } else {
                const outcome = result?.isError ? 'graceful-isError' : 'graceful-ok';
                fuzzResults.push({
                  toolName: tool.name,
                  kind: testCase.kind,
                  args: testCase.args,
                  outcome,
                  durationMs: caseMs,
                  detail: result?.isError
                    ? 'Returned structured isError: true response.'
                    : 'Returned valid MCP content response.',
                });

                // Negative cases (missing-required / wrong-type) should ideally fail cleanly rather than silently succeeding.
                if (
                  (testCase.kind === 'missing-required' || testCase.kind === 'wrong-type') &&
                  outcome === 'graceful-ok'
                ) {
                  fuzzFindings.push({
                    id: 'FUZZ_SILENTLY_ACCEPTED_INVALID_INPUT',
                    severity: 'low',
                    category: 'fuzz',
                    target: `${tool.name} [${testCase.kind}]`,
                    message: `Tool "${tool.name}" accepted invalid ${testCase.kind} payload without returning isError or -32602.`,
                    evidence: JSON.stringify(testCase.args),
                  });
                }
              }
            }
          } catch (err) {
            const caseMs = Date.now() - caseStart;
            const msg = err instanceof Error ? err.message : String(err);
            const crashed = client.hasExited();
            const isTimeout = /Timeout after/i.test(msg);
            const outcome = crashed ? 'crashed' : isTimeout ? 'timeout' : 'protocol-violation';

            fuzzResults.push({
              toolName: tool.name,
              kind: testCase.kind,
              args: testCase.args,
              outcome,
              durationMs: caseMs,
              detail: msg,
            });
            fuzzFindings.push({
              id: crashed ? 'FUZZ_SERVER_CRASHED' : isTimeout ? 'FUZZ_TOOL_TIMEOUT' : 'FUZZ_CALL_FAILURE',
              severity: 'critical',
              category: 'fuzz',
              target: `${tool.name} [${testCase.kind}]`,
              message: `Tool "${tool.name}" ${outcome} on ${testCase.kind} input: ${msg}`,
              evidence: JSON.stringify(testCase.args),
              remediation: 'Validate tool input arguments explicitly and return { isError: true, content: [...] } instead of throwing or hanging.',
            });
          }
        }
      }
    }

    findings.push(...fuzzFindings);

    // Record any stdout framing / JSON-RPC violations collected by the transport.
    for (const violation of client.violations) {
      if (violation.kind === 'stdout-pollution' || violation.kind === 'lsp-framing') {
        findings.push({
          id: `FRAMING_${violation.kind.toUpperCase().replace(/-/g, '_')}`,
          severity: 'critical',
          category: 'framing',
          target: violation.lineNumber ? `stdout:${violation.lineNumber}` : 'stdout',
          message: violation.detail,
          evidence: violation.snippet,
          remediation: 'Route all server logs to stderr (e.g. console.error) and reserve stdout strictly for newline-delimited JSON-RPC.',
        });
      } else if (violation.kind === 'invalid-jsonrpc') {
        findings.push({
          id: 'FRAMING_INVALID_JSONRPC',
          severity: 'high',
          category: 'framing',
          target: violation.lineNumber ? `stdout:${violation.lineNumber}` : 'stdout',
          message: violation.detail,
          evidence: violation.snippet,
        });
      }
    }

    const casesExecuted = fuzzResults.filter((r) => r.outcome !== 'skipped');
    const fuzzFailures = casesExecuted.filter(
      (r) => r.outcome === 'crashed' || r.outcome === 'timeout' || r.outcome === 'protocol-violation'
    ).length;

    const fuzzSummary: FuzzSummary = {
      enabled: Boolean(options.fuzz),
      allowMutating,
      casesRun: casesExecuted.length,
      casesSkipped: fuzzResults.length - casesExecuted.length,
      passed: casesExecuted.length - fuzzFailures,
      failures: fuzzFailures,
      results: fuzzResults,
      findings: fuzzFindings,
    };

    const score = computeScore(findings);
    const counts = summarizeFindings(findings);
    const hasBlocker = counts.critical > 0 || counts.high > 0 || (capabilityCheck ? !capabilityCheck.passed : false);
    const verdict: ProbeReport['verdict'] =
      hasBlocker || score < minScore ? 'FAIL' : counts.medium > 0 ? 'WARN' : 'PASS';

    const snapshot: ServerSnapshot = {
      schemaVersion: 1,
      capturedAt: new Date().toISOString(),
      command: options.command,
      args: options.args,
      protocolVersion: protocol.protocolVersion,
      serverInfo: {
        name: protocol.serverName,
        version: protocol.serverVersion,
      },
      capabilities,
      tools,
      resources,
      prompts,
    };

    return {
      verdict,
      score,
      command: options.command,
      args: options.args,
      durationMs: Date.now() - startedAt,
      protocol,
      framing: {
        stdoutJsonLines: client.stdoutJsonLines,
        stdoutViolations: client.violations.filter(
          (v) => v.kind === 'stdout-pollution' || v.kind === 'lsp-framing' || v.kind === 'invalid-jsonrpc'
        ),
        stderrLines: client.stderrLines,
      },
      tools,
      resources,
      prompts,
      schemaAudits,
      annotationAudits,
      capabilityCheck,
      fuzzSummary,
      totals: {
        toolCount: tools.length,
        resourceCount: resources.length,
        promptCount: prompts.length,
        totalSchemaBytes,
        estimatedContextTokens,
        ...counts,
      },
      findings,
      snapshot,
    };
  } finally {
    await client.close();
  }
}
