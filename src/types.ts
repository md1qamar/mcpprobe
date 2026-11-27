/** Severity levels for findings emitted by mcpprobe auditors. */
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

/** Logical audit domains covered by mcpprobe. */
export type AuditCategory =
  | 'protocol'
  | 'framing'
  | 'schema'
  | 'annotations'
  | 'capability'
  | 'fuzz'
  | 'config'
  | 'diff';

/** JSON-RPC 2.0 request envelope. */
export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id: number | string;
  method: string;
  params?: Record<string, unknown>;
}

/** JSON-RPC 2.0 notification envelope. */
export interface JsonRpcNotification {
  jsonrpc: '2.0';
  method: string;
  params?: Record<string, unknown>;
}

/** JSON-RPC 2.0 error payload. */
export interface JsonRpcError {
  code: number;
  message: string;
  data?: unknown;
}

/** JSON-RPC 2.0 response envelope. */
export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: number | string | null;
  result?: unknown;
  error?: JsonRpcError;
}

/** MCP ToolAnnotations hint metadata per the MCP specification. */
export interface McpToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
  [key: string]: unknown;
}

/** Normalized MCP tool definition returned by tools/list. */
export interface McpToolDefinition {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: McpToolAnnotations;
}

/** Normalized MCP resource definition returned by resources/list. */
export interface McpResourceDefinition {
  uri: string;
  name: string;
  description?: string;
  mimeType?: string;
}

/** Normalized MCP prompt definition returned by prompts/list. */
export interface McpPromptArgument {
  name: string;
  description?: string;
  required?: boolean;
}

/** Normalized MCP prompt definition returned by prompts/list. */
export interface McpPromptDefinition {
  name: string;
  description?: string;
  arguments?: McpPromptArgument[];
}

/** Result returned by MCP initialize handshake. */
export interface McpInitializeResult {
  protocolVersion: string;
  capabilities: Record<string, unknown>;
  serverInfo?: {
    name?: string;
    version?: string;
    title?: string;
  };
  instructions?: string;
}

/** Result returned by tools/call. */
export interface McpCallToolResult {
  content?: Array<Record<string, unknown>>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
  [key: string]: unknown;
}

/** Framing or protocol anomaly observed on the stdio transport. */
export interface TransportViolation {
  kind: 'stdout-pollution' | 'invalid-jsonrpc' | 'lsp-framing' | 'process-crash' | 'timeout';
  lineNumber?: number;
  snippet: string;
  detail: string;
}

/** Actionable diagnostic finding produced by any mcpprobe auditor. */
export interface Finding {
  id: string;
  severity: Severity;
  category: AuditCategory;
  target: string;
  message: string;
  remediation?: string;
  evidence?: string;
}

/** Schema audit metrics for a single MCP tool. */
export interface ToolSchemaAudit {
  toolName: string;
  valid: boolean;
  propertyCount: number;
  requiredCount: number;
  missingPropertyDescriptions: string[];
  maxDepth: number;
  schemaBytes: number;
  estimatedTokens: number;
  findings: Finding[];
}

/** Annotation consistency result for a single MCP tool. */
export interface ToolAnnotationAudit {
  toolName: string;
  inferredIntent: 'readonly' | 'write' | 'destructive' | 'execute' | 'unknown';
  hasAnnotations: boolean;
  safeForReadonlyFuzz: boolean;
  findings: Finding[];
}

/** Result for a single expected capability or tool check. */
export interface CapabilityCheckItem {
  expectation: string;
  status: 'pass' | 'missing';
  matchedTools: string[];
  notes: string;
}

/** Aggregated capability matrix check output. */
export interface CapabilityMatrixResult {
  expectations: CapabilityCheckItem[];
  passed: boolean;
  findings: Finding[];
}

/** Outcome classification for a single boundary/fuzz tool invocation. */
export type FuzzOutcome =
  | 'graceful-ok'
  | 'graceful-isError'
  | 'rpc-error'
  | 'crashed'
  | 'timeout'
  | 'protocol-violation'
  | 'skipped';

/** Category of generated boundary/fuzz input case. */
export type FuzzCaseKind =
  | 'boundary-minimal'
  | 'boundary-edge'
  | 'missing-required'
  | 'wrong-type'
  | 'path-traversal'
  | 'skipped-mutating';

/** Recorded execution result of one fuzz case against a tool. */
export interface FuzzCaseResult {
  toolName: string;
  kind: FuzzCaseKind;
  args: Record<string, unknown>;
  outcome: FuzzOutcome;
  durationMs: number;
  detail: string;
}

/** Aggregated summary of fuzz execution across tools. */
export interface FuzzSummary {
  enabled: boolean;
  allowMutating: boolean;
  casesRun: number;
  casesSkipped: number;
  passed: number;
  failures: number;
  results: FuzzCaseResult[];
  findings: Finding[];
}

/** Serializable snapshot of an MCP server's public contract. */
export interface ServerSnapshot {
  schemaVersion: 1;
  capturedAt: string;
  command: string;
  args: string[];
  protocolVersion: string;
  serverInfo: {
    name: string;
    version: string;
  };
  capabilities: Record<string, unknown>;
  tools: McpToolDefinition[];
  resources: McpResourceDefinition[];
  prompts: McpPromptDefinition[];
}

/** Single difference identified between two MCP server contract snapshots. */
export interface ContractDiffChange {
  kind:
    | 'tool-removed'
    | 'tool-added'
    | 'required-param-added'
    | 'param-removed'
    | 'param-type-changed'
    | 'enum-narrowed'
    | 'annotation-weakened'
    | 'description-removed'
    | 'optional-param-added'
    | 'enum-widened'
    | 'resource-removed'
    | 'resource-added'
    | 'prompt-removed'
    | 'prompt-added';
  breaking: boolean;
  target: string;
  detail: string;
}

/** Summary report produced by comparing two ServerSnapshot instances. */
export interface ContractDiffReport {
  breakingCount: number;
  nonBreakingCount: number;
  passed: boolean;
  schemaBytesDelta: number;
  changes: ContractDiffChange[];
  findings: Finding[];
}

/** Options controlling a live mcpprobe server probe run. */
export interface ProbeOptions {
  command: string;
  args: string[];
  cwd?: string;
  env?: Record<string, string>;
  timeoutMs?: number;
  fuzz?: boolean;
  allowMutating?: boolean;
  expectCapabilities?: string[];
  contractPath?: string;
  minScore?: number;
}

/** Protocol-level check results gathered during handshake and discovery. */
export interface ProtocolCheckSummary {
  initialized: boolean;
  protocolVersion: string;
  serverName: string;
  serverVersion: string;
  pingSupported: boolean;
  pingSucceeded: boolean;
  toolsListSucceeded: boolean;
  resourcesListSucceeded: boolean | null;
  promptsListSucceeded: boolean | null;
  unknownMethodHandled: boolean;
  unknownMethodCode?: number;
  handshakeMs: number;
}

/** Complete report produced by probing an MCP server. */
export interface ProbeReport {
  verdict: 'PASS' | 'WARN' | 'FAIL';
  score: number;
  command: string;
  args: string[];
  durationMs: number;
  protocol: ProtocolCheckSummary;
  framing: {
    stdoutJsonLines: number;
    stdoutViolations: TransportViolation[];
    stderrLines: string[];
  };
  tools: McpToolDefinition[];
  resources: McpResourceDefinition[];
  prompts: McpPromptDefinition[];
  schemaAudits: ToolSchemaAudit[];
  annotationAudits: ToolAnnotationAudit[];
  capabilityCheck?: CapabilityMatrixResult;
  fuzzSummary: FuzzSummary;
  totals: {
    toolCount: number;
    resourceCount: number;
    promptCount: number;
    totalSchemaBytes: number;
    estimatedContextTokens: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  findings: Finding[];
  snapshot: ServerSnapshot;
}

/** Audit result for an MCP JSON configuration file. */
export interface ConfigAuditReport {
  filePath: string;
  passed: boolean;
  serverCount: number;
  servers: Array<{
    name: string;
    transport: 'stdio' | 'remote' | 'unknown';
    command?: string;
    args?: string[];
    disabled?: boolean;
  }>;
  findings: Finding[];
}
