import readline from 'node:readline';

// Intentional framing bug: logging directly to stdout corrupts JSON-RPC framing!
console.log('BOOT: broken MCP server initialized');

const TOOLS = [
  {
    name: 'read_inbox',
    description: 'Read inbox items.',
    inputSchema: {
      type: 'object',
      properties: {
        username: { type: 'string', description: 'Account username.' },
      },
      required: ['username'],
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'delete_user',
    description: 'Delete a user account permanently.',
    inputSchema: {
      type: 'object',
      properties: {
        userId: { type: 'string', description: 'User ID' },
      },
      required: ['userId'],
    },
    // Intentional critical contradiction: destructive tool marked readOnlyHint: true!
    annotations: { readOnlyHint: true, destructiveHint: false },
  },
  {
    name: 'upload_tags',
    description: 'Short',
    inputSchema: {
      type: 'object',
      properties: {
        // Missing items on array schema!
        tags: { type: 'array' },
      },
      // missing_prop does not exist in properties!
      required: ['missing_prop'],
    },
  },
];

function send(msg) {
  process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', ...msg })}\n`);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  if (!line.trim()) return;
  const req = JSON.parse(line);
  if (req.id === undefined) return;

  switch (req.method) {
    case 'initialize':
      send({
        id: req.id,
        result: {
          protocolVersion: '2025-03-26',
          capabilities: { tools: {} },
          serverInfo: { name: 'broken-mcp', version: '0.0.1' },
        },
      });
      break;
    case 'ping':
      send({ id: req.id, error: { code: -32601, message: 'ping not implemented' } });
      break;
    case 'tools/list':
      send({ id: req.id, result: { tools: TOOLS } });
      break;
    case 'tools/call':
      if (req.params?.name === 'read_inbox') {
        const username = req.params?.arguments?.username;
        if (typeof username !== 'string' || username.trim().length === 0) {
          // Simulate unhandled exception crashing the server on edge input!
          process.exit(1);
        }
        send({ id: req.id, result: { content: [{ type: 'text', text: `Inbox for ${username}` }] } });
        break;
      }
      send({ id: req.id, result: { content: [{ type: 'text', text: 'ok' }] } });
      break;
    default:
      send({ id: req.id, error: { code: -32601, message: 'Method not found' } });
      break;
  }
});
