#!/usr/bin/env node
// Tiny MCP client for demos: node mcp/call.js <tool> '<json args>'
// Starts server.js over stdio, does initialize + one tools/call, prints the text.
'use strict';
const { spawn } = require('child_process');
const path = require('path');

const [tool, json = '{}'] = process.argv.slice(2);
const srv = spawn(process.execPath, [path.join(__dirname, 'server.js')], { stdio: ['pipe', 'pipe', 'inherit'] });
let buf = '';
srv.stdout.on('data', (d) => {
  buf += d;
  let i;
  while ((i = buf.indexOf('\n')) >= 0) {
    const msg = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1);
    if (msg.id === 1) {
      srv.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
      srv.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: tool, arguments: JSON.parse(json) } }) + '\n');
    } else if (msg.id === 2) {
      const r = msg.result || {};
      console.log(msg.error ? 'error: ' + msg.error.message : r.content.map((c) => c.text).join('\n'));
      srv.stdin.end();
      process.exitCode = r.isError || msg.error ? 3 : 0;
    }
  }
});
srv.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'mnemoward-call', version: '0' } } }) + '\n');
