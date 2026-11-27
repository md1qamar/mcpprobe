import readline from 'node:readline';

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
          serverInfo: { name: 'slow-mcp', version: '0.1.0' },
        },
      });
      break;
    case 'ping':
      send({ id: req.id, result: {} });
      break;
    case 'tools/list':
      send({
        id: req.id,
        result: {
          tools: [
            {
              name: 'slow_query',
              description: 'Read-only query that stalls intentionally.',
              inputSchema: {
                type: 'object',
                properties: {
                  q: { type: 'string', description: 'Query term.' },
                },
                required: ['q'],
              },
              annotations: { readOnlyHint: true },
            },
          ],
        },
      });
      break;
    case 'tools/call':
      // Intentionally never respond so timeout & cleanup logic are verified.
      break;
    default:
      send({ id: req.id, error: { code: -32601, message: 'Method not found' } });
      break;
  }
});
