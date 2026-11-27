import readline from 'node:readline';

// Write diagnostic logs strictly to stderr so stdout remains clean NDJSON-RPC.
console.error('[healthy-server] starting on stdio');

const TOOLS_PAGE_1 = [
  {
    name: 'read_message',
    description: 'Read a stored message by its unique identifier.',
    inputSchema: {
      type: 'object',
      properties: {
        messageId: { type: 'string', description: 'Unique message ID to retrieve.' },
      },
      required: ['messageId'],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
  {
    name: 'list_messages',
    description: 'List recent messages in the inbox.',
    inputSchema: {
      type: 'object',
      properties: {
        limit: { type: 'integer', minimum: 1, maximum: 100, description: 'Max number of messages to return.' },
      },
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
  {
    name: 'search_messages',
    description: 'Search messages matching a text query.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Search query substring.' },
        tags: {
          type: 'array',
          description: 'Optional tag filters.',
          items: { type: 'string' },
        },
      },
      required: ['query'],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
];

const TOOLS_PAGE_2 = [
  {
    name: 'create_draft',
    description: 'Create an unsent draft message in the outbox.',
    inputSchema: {
      type: 'object',
      properties: {
        to: { type: 'string', format: 'email', description: 'Recipient email address.' },
        subject: { type: 'string', description: 'Draft subject line.' },
      },
      required: ['to', 'subject'],
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
  },
  {
    name: 'send_message',
    description: 'Send an outbound message to a recipient.',
    inputSchema: {
      type: 'object',
      properties: {
        to: { type: 'string', format: 'email', description: 'Recipient email address.' },
        body: { type: 'string', description: 'Plain-text message body.' },
      },
      required: ['to', 'body'],
    },
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
  },
  {
    name: 'delete_message',
    description: 'Permanently delete a message by ID.',
    inputSchema: {
      type: 'object',
      properties: {
        messageId: { type: 'string', description: 'Message ID to delete.' },
      },
      required: ['messageId'],
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true },
  },
];

function send(msg) {
  process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', ...msg })}\n`);
}

function handleCallTool(name, args) {
  if (name === 'read_message') {
    if (!args || typeof args.messageId !== 'string' || args.messageId.trim().length === 0) {
      return { isError: true, content: [{ type: 'text', text: 'messageId must be a non-empty string' }] };
    }
    return { content: [{ type: 'text', text: `Message ${args.messageId}: hello` }] };
  }

  if (name === 'list_messages') {
    if (args && args.limit !== undefined && (!Number.isInteger(args.limit) || args.limit < 1)) {
      return { isError: true, content: [{ type: 'text', text: 'limit must be a positive integer' }] };
    }
    return { content: [{ type: 'text', text: JSON.stringify([{ id: 'msg-1', subject: 'Welcome' }]) }] };
  }

  if (name === 'search_messages') {
    if (!args || typeof args.query !== 'string') {
      return { isError: true, content: [{ type: 'text', text: 'query must be a string' }] };
    }
    if (args.query.trim().length === 0) {
      return { isError: true, content: [{ type: 'text', text: 'query must not be blank' }] };
    }
    return { content: [{ type: 'text', text: `Matches for ${args.query}: 0` }] };
  }

  return { isError: true, content: [{ type: 'text', text: `Tool ${name} simulated error` }] };
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  if (!line.trim()) return;
  let req;
  try {
    req = JSON.parse(line);
  } catch {
    return;
  }
  if (req.id === undefined) return; // notification

  switch (req.method) {
    case 'initialize':
      send({
        id: req.id,
        result: {
          protocolVersion: '2025-03-26',
          capabilities: { tools: { listChanged: false }, resources: {}, prompts: {} },
          serverInfo: { name: 'healthy-mail-mcp', version: '1.2.0' },
        },
      });
      break;
    case 'ping':
      send({ id: req.id, result: {} });
      break;
    case 'tools/list': {
      const cursor = req.params?.cursor;
      if (!cursor) {
        send({ id: req.id, result: { tools: TOOLS_PAGE_1, nextCursor: 'page-2' } });
      } else {
        send({ id: req.id, result: { tools: TOOLS_PAGE_2 } });
      }
      break;
    }
    case 'resources/list':
      send({
        id: req.id,
        result: {
          resources: [{ uri: 'mail://inbox', name: 'Inbox', mimeType: 'application/json' }],
        },
      });
      break;
    case 'prompts/list':
      send({
        id: req.id,
        result: {
          prompts: [{ name: 'triage_inbox', description: 'Summarize unread mail.' }],
        },
      });
      break;
    case 'tools/call':
      send({ id: req.id, result: handleCallTool(req.params?.name, req.params?.arguments) });
      break;
    default:
      send({
        id: req.id,
        error: { code: -32601, message: `Method not found: ${req.method}` },
      });
      break;
  }
});
