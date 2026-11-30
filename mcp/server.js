#!/usr/bin/env node
// Mnemoward MCP server (stdio, JSON-RPC 2.0, no dependencies).
// The agent can list titles and read records. Every read is first written to
// the witnessed log; keys come only from 2 of 3 guardians. The agent cannot
// forget, grant, or see the feed: those are owner commands (mcp/cli.js).
'use strict';
const readline = require('readline');
const V = require('./vault');

const AGENT = process.env.MNEMOWARD_AGENT || 'claude-code';
const PROTOCOL = '2025-06-18';

const TOOLS = [
  {
    name: 'vault_list',
    description: 'List records in the owner\'s vault: id, title, tags. No contents. Use vault_read to open one; every read is logged and visible to the owner.',
    inputSchema: { type: 'object', properties: { tag: { type: 'string', description: 'only records with this tag' } } },
  },
  {
    name: 'vault_read',
    description: 'Read records by id. The request (who, which ids, why) is written to a witnessed transparency log before any key is released; the owner sees it. Denied requests are logged too. State the real purpose.',
    inputSchema: {
      type: 'object',
      properties: {
        ids: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 20 },
        purpose: { type: 'string', description: 'why you need these records, shown to the owner' },
      },
      required: ['ids', 'purpose'],
    },
  },
];

const text = (t, isError = false) => ({ content: [{ type: 'text', text: t }], isError });

function callTool(name, a = {}) {
  if (name === 'vault_list') {
    const rows = V.withVault((ctx) => [...ctx.index]
      .filter(([, m]) => !m.forgotten && (!a.tag || m.tags.includes(a.tag)))
      .map(([id, m]) => ({ id, title: m.title, tags: m.tags })));
    return text(JSON.stringify({ count: rows.length, records: rows }, null, 2));
  }
  if (name === 'vault_read') {
    if (!Array.isArray(a.ids) || !a.ids.length || typeof a.purpose !== 'string' || !a.purpose.trim())
      return text('need ids (non-empty array) and purpose', true);
    const r = V.withVault((ctx) => V.read(ctx, AGENT, a.ids.map(String), a.purpose.trim()));
    const s = r.summary;
    const head = `log entry #${s.logIndex} (log size ${s.logSize}, root ${s.root}..., ${s.witnessCosigs} witness cosignatures, ${s.requiredCosigs} required)`;
    if (!r.ok) return text(`DENIED: ${r.why}\nThe attempt is recorded: ${head}`, true);
    const body = a.ids.map((id) => `=== ${id} ===\n${r.data[id]}`).join('\n\n');
    return text(`${body}\n\n---\nread receipt: ${head}`);
  }
  throw Object.assign(new Error('unknown tool ' + name), { code: -32602 });
}

function handle(msg) {
  const { id, method, params } = msg;
  switch (method) {
    case 'initialize':
      return { protocolVersion: (params && params.protocolVersion) || PROTOCOL,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'mnemoward', version: '0.1.0' },
        instructions: 'Owner records behind a witnessed read log. List titles with vault_list, read with vault_read and a truthful purpose.' };
    case 'ping': return {};
    case 'tools/list': return { tools: TOOLS };
    case 'tools/call':
      try { return callTool(params && params.name, (params && params.arguments) || {}); }
      catch (e) { if (e.code) throw e; return text('error: ' + e.message, true); }
    default:
      if (id === undefined) return undefined; // notification
      throw Object.assign(new Error('method not found: ' + method), { code: -32601 });
  }
}

const send = (o) => process.stdout.write(JSON.stringify(o) + '\n');
const rl = readline.createInterface({ input: process.stdin });
rl.on('line', (line) => {
  if (!line.trim()) return;
  let msg;
  try { msg = JSON.parse(line); } catch { return send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } }); }
  if (msg.id === undefined || msg.id === null) { try { handle(msg); } catch { /* notifications get no reply */ } return; }
  try { send({ jsonrpc: '2.0', id: msg.id, result: handle(msg) }); }
  catch (e) { send({ jsonrpc: '2.0', id: msg.id, error: { code: e.code || -32603, message: e.message } }); }
});
rl.on('close', () => process.exit(0));
