import type {
  ConfigAuditReport,
  ContractDiffReport,
  Finding,
  ProbeReport,
  Severity,
} from './types.js';

export type OutputFormat = 'text' | 'json' | 'markdown' | 'sarif';

function useColor(): boolean {
  if (process.env.NO_COLOR !== undefined) return false;
  return Boolean(process.stdout.isTTY);
}

function colorize(text: string, code: string): string {
  return useColor() ? `\x1b[${code}m${text}\x1b[0m` : text;
}

function severityTag(sev: Severity): string {
  const upper = sev.toUpperCase().padEnd(8);
  switch (sev) {
    case 'critical':
      return colorize(upper, '31;1');
    case 'high':
      return colorize(upper, '31');
    case 'medium':
      return colorize(upper, '33');
    case 'low':
      return colorize(upper, '36');
    case 'info':
      return colorize(upper, '90');
  }
}

function verdictBadge(verdict: ProbeReport['verdict']): string {
  if (verdict === 'PASS') return colorize('PASS', '32;1');
  if (verdict === 'WARN') return colorize('WARN', '33;1');
  return colorize('FAIL', '31;1');
}

function toSarifLevel(sev: Severity): 'error' | 'warning' | 'note' {
  if (sev === 'critical' || sev === 'high') return 'error';
  if (sev === 'medium') return 'warning';
  return 'note';
}

/** Converts an array of findings into a SARIF v2.1.0 JSON string. */
export function formatFindingsAsSarif(findings: Finding[], artifactUri = 'mcp-server'): string {
  const rulesMap = new Map<string, { id: string; shortDescription: { text: string } }>();
  for (const f of findings) {
    if (!rulesMap.has(f.id)) {
      rulesMap.set(f.id, {
        id: f.id,
        shortDescription: { text: `${f.category}: ${f.id}` },
      });
    }
  }

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'mcpprobe',
            version: '0.1.0',
            informationUri: 'https://github.com/md1qamar/mcpprobe',
            rules: [...rulesMap.values()],
          },
        },
        results: findings.map((f) => ({
          ruleId: f.id,
          level: toSarifLevel(f.severity),
          message: {
            text: f.remediation ? `${f.message} Remediation: ${f.remediation}` : f.message,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: artifactUri },
              },
              logicalLocations: [
                {
                  name: f.target,
                  kind: f.category,
                },
              ],
            },
          ],
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

/** Formats a ProbeReport in text, json, markdown, or sarif format. */
export function formatProbeReport(report: ProbeReport, format: OutputFormat): string {
  if (format === 'json') {
    return JSON.stringify(report, null, 2);
  }
  if (format === 'sarif') {
    return formatFindingsAsSarif(report.findings, report.command);
  }
  if (format === 'markdown') {
    return formatProbeMarkdown(report);
  }
  return formatProbeText(report);
}

function formatProbeText(report: ProbeReport): string {
  const lines: string[] = [];
  lines.push(`mcpprobe report: ${verdictBadge(report.verdict)} (score ${report.score}/100)`);
  lines.push(`Server: ${report.protocol.serverName} v${report.protocol.serverVersion} | MCP ${report.protocol.protocolVersion || 'n/a'} | ${report.durationMs}ms`);
  lines.push(`Command: ${report.command} ${report.args.join(' ')}`.trim());
  lines.push(
    `Surface: ${report.totals.toolCount} tools, ${report.totals.resourceCount} resources, ${report.totals.promptCount} prompts | Schema budget: ${report.totals.totalSchemaBytes} B (~${report.totals.estimatedContextTokens} tokens)`
  );
  lines.push(
    `Protocol: init=${report.protocol.initialized ? 'ok' : 'fail'}, ping=${report.protocol.pingSucceeded ? 'ok' : report.protocol.pingSupported ? 'err' : 'unsupported'}, unknownMethod=${report.protocol.unknownMethodHandled ? `ok(${report.protocol.unknownMethodCode})` : 'fail'}, stdoutViolations=${report.framing.stdoutViolations.length}`
  );

  if (report.fuzzSummary.enabled) {
    lines.push(
      `Fuzzing: ${report.fuzzSummary.casesRun} cases run (${report.fuzzSummary.passed} passed, ${report.fuzzSummary.failures} failed, ${report.fuzzSummary.casesSkipped} skipped)`
    );
  }

  if (report.capabilityCheck) {
    lines.push('');
    lines.push('Capability Expectations:');
    for (const item of report.capabilityCheck.expectations) {
      const icon = item.status === 'pass' ? colorize('[OK]', '32') : colorize('[MISSING]', '31');
      lines.push(`  ${icon} ${item.expectation} -> ${item.notes}`);
    }
  }

  if (report.findings.length === 0) {
    lines.push('');
    lines.push(colorize('No issues detected.', '32'));
  } else {
    lines.push('');
    lines.push(
      `Findings (${report.findings.length}: critical=${report.totals.critical}, high=${report.totals.high}, medium=${report.totals.medium}, low=${report.totals.low}, info=${report.totals.info}):`
    );
    for (const f of report.findings) {
      lines.push(`  ${severityTag(f.severity)} [${f.category}] ${f.target} (${f.id})`);
      lines.push(`           ${f.message}`);
      if (f.evidence) lines.push(`           evidence: ${f.evidence}`);
      if (f.remediation) lines.push(`           fix: ${f.remediation}`);
    }
  }

  return lines.join('\n');
}

function formatProbeMarkdown(report: ProbeReport): string {
  const lines: string[] = [];
  lines.push(`# mcpprobe Report: **${report.verdict}** (${report.score}/100)`);
  lines.push('');
  lines.push(`- **Server:** \`${report.protocol.serverName}\` v${report.protocol.serverVersion} (protocol \`${report.protocol.protocolVersion || 'n/a'}\`)`);
  lines.push(`- **Tools / Resources / Prompts:** ${report.totals.toolCount} / ${report.totals.resourceCount} / ${report.totals.promptCount}`);
  lines.push(`- **Schema Overhead:** ${report.totals.totalSchemaBytes} bytes (~${report.totals.estimatedContextTokens} tokens)`);
  lines.push(`- **Framing Violations:** ${report.framing.stdoutViolations.length}`);
  if (report.fuzzSummary.enabled) {
    lines.push(
      `- **Fuzzing:** ${report.fuzzSummary.casesRun} executed, ${report.fuzzSummary.failures} failed, ${report.fuzzSummary.casesSkipped} skipped`
    );
  }

  if (report.capabilityCheck) {
    lines.push('');
    lines.push('## Capability Matrix');
    lines.push('| Expectation | Status | Matched Tools |');
    lines.push('| --- | --- | --- |');
    for (const item of report.capabilityCheck.expectations) {
      lines.push(
        `| \`${item.expectation}\` | ${item.status === 'pass' ? 'PASS' : 'MISSING'} | ${item.matchedTools.join(', ') || '_none_'} |`
      );
    }
  }

  lines.push('');
  lines.push('## Findings');
  if (report.findings.length === 0) {
    lines.push('No issues detected.');
  } else {
    lines.push('| Severity | Category | Target | ID | Message |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const f of report.findings) {
      lines.push(`| ${f.severity} | ${f.category} | \`${f.target}\` | \`${f.id}\` | ${f.message.replace(/\|/g, '\\|')} |`);
    }
  }
  return lines.join('\n');
}

/** Formats an inspect inventory view of tools, resources, and prompts. */
export function formatInspectReport(report: ProbeReport, format: OutputFormat): string {
  if (format === 'json') {
    return JSON.stringify(
      {
        serverInfo: report.snapshot.serverInfo,
        protocolVersion: report.protocol.protocolVersion,
        capabilities: report.snapshot.capabilities,
        totals: report.totals,
        tools: report.tools.map((tool, i) => ({
          name: tool.name,
          description: tool.description ?? '',
          annotations: tool.annotations ?? {},
          inferredIntent: report.annotationAudits[i]?.inferredIntent ?? 'unknown',
          schemaBytes: report.schemaAudits[i]?.schemaBytes ?? 0,
          estimatedTokens: report.schemaAudits[i]?.estimatedTokens ?? 0,
          requiredParams: Array.isArray(tool.inputSchema?.required) ? tool.inputSchema.required : [],
        })),
        resources: report.resources,
        prompts: report.prompts,
      },
      null,
      2
    );
  }

  if (format === 'markdown') {
    const lines = [
      `# MCP Server Inventory: ${report.protocol.serverName} v${report.protocol.serverVersion}`,
      '',
      `Protocol: \`${report.protocol.protocolVersion}\` | Tools: ${report.tools.length} | Schema Footprint: ${report.totals.totalSchemaBytes} B (~${report.totals.estimatedContextTokens} tokens)`,
      '',
      '| Tool | Intent | ReadOnly | Destructive | Tokens | Description |',
      '| --- | --- | --- | --- | ---: | --- |',
    ];
    for (let i = 0; i < report.tools.length; i++) {
      const t = report.tools[i];
      const ann = t.annotations ?? {};
      lines.push(
        `| \`${t.name}\` | ${report.annotationAudits[i]?.inferredIntent ?? 'unknown'} | ${String(ann.readOnlyHint ?? '-')} | ${String(ann.destructiveHint ?? '-')} | ${report.schemaAudits[i]?.estimatedTokens ?? 0} | ${(t.description ?? '').replace(/\|/g, '\\|')} |`
      );
    }
    return lines.join('\n');
  }

  const lines: string[] = [];
  lines.push(
    `Server: ${report.protocol.serverName} v${report.protocol.serverVersion} (MCP ${report.protocol.protocolVersion})`
  );
  lines.push(
    `Tools (${report.tools.length}), Resources (${report.resources.length}), Prompts (${report.prompts.length}) | Total schema: ${report.totals.totalSchemaBytes} B (~${report.totals.estimatedContextTokens} tokens)`
  );
  lines.push('');
  for (let i = 0; i < report.tools.length; i++) {
    const t = report.tools[i];
    const sa = report.schemaAudits[i];
    const aa = report.annotationAudits[i];
    const flags: string[] = [];
    if (t.annotations?.readOnlyHint !== undefined) flags.push(`readOnly=${t.annotations.readOnlyHint}`);
    if (t.annotations?.destructiveHint !== undefined) flags.push(`destructive=${t.annotations.destructiveHint}`);
    lines.push(
      `  - ${t.name} [${aa?.inferredIntent ?? 'unknown'}] (${sa?.propertyCount ?? 0} params, ~${sa?.estimatedTokens ?? 0} tok${flags.length ? `, ${flags.join(', ')}` : ''})`
    );
    if (t.description) {
      lines.push(`    ${t.description}`);
    }
  }
  if (report.resources.length > 0) {
    lines.push('');
    lines.push('Resources:');
    for (const r of report.resources) {
      lines.push(`  - ${r.uri} (${r.name})`);
    }
  }
  if (report.prompts.length > 0) {
    lines.push('');
    lines.push('Prompts:');
    for (const p of report.prompts) {
      lines.push(`  - ${p.name}${p.description ? `: ${p.description}` : ''}`);
    }
  }
  return lines.join('\n');
}

/** Formats a ContractDiffReport in text, json, or markdown format. */
export function formatDiffReport(diff: ContractDiffReport, format: OutputFormat): string {
  if (format === 'json') {
    return JSON.stringify(diff, null, 2);
  }
  if (format === 'sarif') {
    return formatFindingsAsSarif(diff.findings, 'mcp-contract-diff');
  }
  if (format === 'markdown') {
    const lines = [
      `# MCP Contract Diff: **${diff.passed ? 'COMPATIBLE' : 'BREAKING'}**`,
      '',
      `- Breaking changes: ${diff.breakingCount}`,
      `- Non-breaking changes: ${diff.nonBreakingCount}`,
      `- Schema byte delta: ${diff.schemaBytesDelta >= 0 ? `+${diff.schemaBytesDelta}` : diff.schemaBytesDelta} B`,
      '',
    ];
    if (diff.changes.length === 0) {
      lines.push('No contract changes detected.');
    } else {
      lines.push('| Breaking | Kind | Target | Detail |');
      lines.push('| --- | --- | --- | --- |');
      for (const c of diff.changes) {
        lines.push(`| ${c.breaking ? 'YES' : 'no'} | \`${c.kind}\` | \`${c.target}\` | ${c.detail} |`);
      }
    }
    return lines.join('\n');
  }

  const lines: string[] = [];
  const badge = diff.passed ? colorize('COMPATIBLE', '32;1') : colorize('BREAKING', '31;1');
  lines.push(`mcpprobe diff: ${badge} (breaking=${diff.breakingCount}, non-breaking=${diff.nonBreakingCount}, schemaBytes=${diff.schemaBytesDelta >= 0 ? `+${diff.schemaBytesDelta}` : diff.schemaBytesDelta} B)`);
  if (diff.changes.length === 0) {
    lines.push('  No contract differences detected.');
  } else {
    for (const c of diff.changes) {
      const tag = c.breaking ? colorize('[BREAKING]', '31;1') : colorize('[INFO]', '36');
      lines.push(`  ${tag} ${c.kind} (${c.target}): ${c.detail}`);
    }
  }
  return lines.join('\n');
}

/** Formats an MCP configuration file audit (plus optional live probe summaries). */
export function formatConfigAuditReport(
  audit: ConfigAuditReport,
  liveReports: Array<{ name: string; report: ProbeReport }>,
  format: OutputFormat
): string {
  if (format === 'json') {
    return JSON.stringify({ audit, liveReports }, null, 2);
  }
  if (format === 'sarif') {
    const allFindings = [
      ...audit.findings,
      ...liveReports.flatMap((lr) => lr.report.findings),
    ];
    return formatFindingsAsSarif(allFindings, audit.filePath);
  }
  if (format === 'markdown') {
    const lines = [
      `# MCP Config Audit: \`${audit.filePath}\``,
      '',
      `- Servers discovered: ${audit.serverCount}`,
      `- Config audit: **${audit.passed ? 'PASS' : 'FAIL'}**`,
      '',
    ];
    for (const f of audit.findings) {
      lines.push(`- **${f.severity.toUpperCase()}** \`${f.target}\`: ${f.message}`);
    }
    for (const lr of liveReports) {
      lines.push('');
      lines.push(`## Live Probe: \`${lr.name}\` (${lr.report.verdict}, ${lr.report.score}/100)`);
      lines.push(`Tools: ${lr.report.totals.toolCount} | Findings: ${lr.report.findings.length}`);
    }
    return lines.join('\n');
  }

  const lines: string[] = [];
  lines.push(`mcpprobe audit-config: ${audit.passed ? colorize('PASS', '32;1') : colorize('FAIL', '31;1')} (${audit.serverCount} servers in ${audit.filePath})`);
  for (const s of audit.servers) {
    lines.push(`  - ${s.name} [${s.transport}${s.disabled ? ', disabled' : ''}] ${s.command ? `${s.command} ${(s.args ?? []).join(' ')}` : ''}`.trim());
  }
  if (audit.findings.length === 0) {
    lines.push(colorize('  No static config issues found.', '32'));
  } else {
    lines.push('');
    for (const f of audit.findings) {
      lines.push(`  ${severityTag(f.severity)} [${f.id}] ${f.target}: ${f.message}`);
      if (f.remediation) lines.push(`           fix: ${f.remediation}`);
    }
  }
  for (const lr of liveReports) {
    lines.push('');
    lines.push(`--- Live Probe: ${lr.name} ---`);
    lines.push(formatProbeText(lr.report));
  }
  return lines.join('\n');
}
