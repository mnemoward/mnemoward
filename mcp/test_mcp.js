// End-to-end test: real MCP server over stdio + owner CLI on a temp vault.
// Run: node mcp/test_mcp.js
'use strict';
const { spawn, execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mnemoward-test-'));
const env = { ...process.env, MNEMOWARD_VAULT: path.join(tmp, 'vault'), MNEMOWARD_AGENT: 'claude-code' };
const cli = (...a) => execFileSync(process.execPath, [path.join(__dirname, 'cli.js'), ...a], { env, encoding: 'utf8' });

let fails = 0, checks = 0;
const expect = (label, cond, detail = '') => {
  checks++; if (!cond) fails++;
  console.log(`${cond ? 'OK  ' : 'FAIL'} ${label}${detail ? '  ->  ' + detail : ''}`);
};

function server() {
  const p = spawn(process.execPath, [path.join(__dirname, 'server.js')], { env, stdio: ['pipe', 'pipe', 'inherit'] });
  let buf = '', next = 1;
  const waiting = new Map();
  p.stdout.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1);
      const w = waiting.get(m.id); if (w) { waiting.delete(m.id); w(m); }
    }
  });
  const rpc = (method, params) => new Promise((res) => {
    const id = next++; waiting.set(id, res);
    p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  });
  const call = async (name, args) => (await rpc('tools/call', { name, arguments: args })).result;
  const stop = () => new Promise((res) => { p.on('exit', res); p.stdin.end(); });
  return { rpc, call, stop, proc: p };
}

(async () => {
  // test data, no personal content
  for (const [dir, files] of Object.entries({
    notes: { 'idea.md': 'Idea: witnessed reads for AI memory.', 'todo.md': 'Buy milk.' },
    health: { 'ferritin.md': 'Ferritin 18 ng/mL (test value).' },
  })) {
    fs.mkdirSync(path.join(tmp, 'src', dir), { recursive: true });
    for (const [f, t] of Object.entries(files)) fs.writeFileSync(path.join(tmp, 'src', dir, f), t);
  }
  cli('init');
  expect('cli import notes', /added 2/.test(cli('import', path.join(tmp, 'src', 'notes'))));
  expect('cli import health', /added 1/.test(cli('import', path.join(tmp, 'src', 'health'))));
  expect('re-import is idempotent', /added 0, already present 2/.test(cli('import', path.join(tmp, 'src', 'notes'))));
  cli('grant', 'claude-code', '--scopes', 'notes', '--max', '10', '--days', '1');
  expect('vault file has no plaintext', !fs.readFileSync(path.join(tmp, 'vault', 'state.json'), 'utf8').includes('Ferritin'));

  let s = server();
  const init = await s.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '0' } });
  expect('initialize', init.result && init.result.serverInfo.name === 'mnemoward');
  const tl = await s.rpc('tools/list', {});
  expect('tools/list has vault_list and vault_read only', tl.result.tools.map((t) => t.name).join() === 'vault_list,vault_read');
  const unknown = await s.rpc('nope/method', {});
  expect('unknown method is a JSON-RPC error', unknown.error && unknown.error.code === -32601);

  const list = JSON.parse((await s.call('vault_list', {})).content[0].text);
  expect('vault_list shows 3 records', list.count === 3);
  const id = (title) => list.records.find((r) => r.title === title).id;
  const idea = id('idea.md'), todo = id('todo.md'), fer = id('ferritin.md');

  let r = await s.call('vault_read', { ids: [idea], purpose: 'test read in scope' });
  expect('read in scope works (2 of 3 guardians)', !r.isError && r.content[0].text.includes('witnessed reads'), r.content[0].text.split('\n').pop());
  r = await s.call('vault_read', { ids: [fer], purpose: 'curious' });
  expect('read out of scope is denied', r.isError && /outside scope/.test(r.content[0].text));
  expect('denied attempt is in the log', /recorded: log entry #1/.test(r.content[0].text));
  r = await s.call('vault_read', { ids: [idea] });
  expect('read without purpose rejected', r.isError);

  const fg = cli('forget', idea);
  expect('cli forget: 3 of 3 receipts, complete', /receipts 3 of 3, status: complete/.test(fg));
  process.env.MNEMOWARD_VAULT = env.MNEMOWARD_VAULT;
  const V = require('./vault');
  const keys = V.withVault((ctx) => ctx.tg.guardians.map((g) => [g.recordKey(idea), g.recordKey(todo)]));
  expect('saved key trees cannot derive the forgotten key', keys.every(([a]) => a === null));
  expect('saved key trees still derive other keys', keys.every(([, b]) => b && b.length === 32));
  const blobs = JSON.parse(fs.readFileSync(path.join(env.MNEMOWARD_VAULT, 'state.json'), 'utf8')).store.blobs.map(([k]) => k);
  expect('forgotten ciphertext and shares deleted', !blobs.some((k) => k.startsWith(idea)) && blobs.some((k) => k.startsWith(todo)));
  r = await s.call('vault_read', { ids: [idea], purpose: 'after forget' });
  expect('read after forget is denied', r.isError && /forgotten/.test(r.content[0].text), r.content[0].text.split('\n')[0]);

  const feed = cli('feed');
  expect('feed shows the read', /claude-code  read: idea\.md  purpose: "test read in scope"  ->  granted/.test(feed));
  expect('feed shows the denial', /ferritin\.md  purpose: "curious"  ->  DENIED/.test(feed));
  expect('feed shows the forget', /FORGET  idea\.md/.test(feed));
  expect('feed warns about reading forgotten record', /WARNING/.test(feed));

  // third party verification with public keys only, outside the vault
  const ext = path.join(tmp, 'auditor'); fs.mkdirSync(ext);
  fs.copyFileSync(path.join(tmp, 'vault', 'trust.json'), path.join(ext, 'trust.json'));
  fs.copyFileSync(path.join(tmp, 'vault', 'receipts', 'read-000000.json'), path.join(ext, 'read.json'));
  const fr = fs.readdirSync(path.join(tmp, 'vault', 'receipts')).find((f) => f.startsWith('forget-'));
  fs.copyFileSync(path.join(tmp, 'vault', 'receipts', fr), path.join(ext, 'forget.json'));
  const vx = (f) => cli('verify', path.join(ext, f), '--trust', path.join(ext, 'trust.json'));
  expect('read receipt verifies with public keys only', /read receipt valid/.test(vx('read.json')));
  expect('forget receipt verifies with public keys only', /forget receipt valid/.test(vx('forget.json')));
  const bad = JSON.parse(fs.readFileSync(path.join(ext, 'read.json'), 'utf8'));
  bad.request.purpose = 'something nicer'; fs.writeFileSync(path.join(ext, 'bad.json'), JSON.stringify(bad));
  let badOut = ''; try { vx('bad.json'); } catch (e) { badOut = e.stdout; }
  expect('tampered receipt fails', /INVALID/.test(badOut), badOut.trim());

  await s.stop();
  // restart: state survives, forgotten stays forgotten
  s = server();
  await s.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {} });
  r = await s.call('vault_read', { ids: [idea], purpose: 'after restart' });
  expect('after restart forgotten record still denied', r.isError && /forgotten/.test(r.content[0].text));
  r = await s.call('vault_read', { ids: [todo], purpose: 'after restart, other note' });
  expect('after restart other record still readable', !r.isError && r.content[0].text.includes('Buy milk'));
  const l2 = JSON.parse((await s.call('vault_list', {})).content[0].text);
  expect('forgotten record hidden from list', l2.count === 2);
  cli('revoke', 'claude-code');
  r = await s.call('vault_read', { ids: [todo], purpose: 'after revoke' });
  expect('revoked grant denied', r.isError && /revoked/.test(r.content[0].text));
  await s.stop();

  const sizeLine = cli('feed').trim().split('\n').pop();
  expect('log persisted across restarts', /log entries: 9/.test(sizeLine), sizeLine);

  fs.rmSync(tmp, { recursive: true, force: true });
  console.log(`\n${checks} checks, ${fails} failures`);
  process.exit(fails ? 1 : 0);
})().catch((e) => { console.error(e); fs.rmSync(tmp, { recursive: true, force: true }); process.exit(1); });
