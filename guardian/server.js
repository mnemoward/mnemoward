#!/usr/bin/env node
// Mnemoward guardian server: one guardian of a 2-of-3 threshold, on its own machine.
//
//   node guardian/server.js init <setup.json>   create state from the owner's setup file, print the guardian key
//   node guardian/server.js serve               HTTP JSON on HOST:PORT (default 127.0.0.1:7801)
//   node guardian/server.js status              print status of the local state
//
// State lives in MNEMOWARD_GUARDIAN_DIR (default ./guardian-state), file mode 0600.
// The guardian reads the public log itself and has no log write token.
// No dependencies; Node 20+.
'use strict';
const fs = require('fs');
const path = require('path');
const http = require('http');
const crypto = require('crypto');
const { GuardianService } = require('../src/guardian');
const { RemoteLog } = require('../src/remote');

const DIR = process.env.MNEMOWARD_GUARDIAN_DIR || path.join(process.cwd(), 'guardian-state');
const STATE = path.join(DIR, 'state.json');
const clock = () => Date.now();

function atomicWrite(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = file + '.tmp-' + process.pid + '-' + crypto.randomBytes(4).toString('hex');
  const fd = fs.openSync(tmp, 'w', 0o600);
  fs.writeSync(fd, text); fs.fsyncSync(fd); fs.closeSync(fd);
  fs.renameSync(tmp, file);
}

function makeLog(cfg) {
  if (cfg.url) return new RemoteLog({ url: cfg.url, vkey: cfg.vkey, token: null, clock });
  throw new Error('guardian needs a public log url');
}

function load() {
  const j = JSON.parse(fs.readFileSync(STATE, 'utf8'));
  return { svc: GuardianService.fromJSON(j.svc, { log: makeLog(j.log), clock }), logCfg: j.log };
}
function save(svc, logCfg) { atomicWrite(STATE, JSON.stringify({ svc, log: logCfg })); }

function init(setupFile) {
  if (fs.existsSync(STATE)) throw new Error('state already exists at ' + STATE);
  const s = JSON.parse(fs.readFileSync(setupFile, 'utf8'));
  const logCfg = { url: s.log.url, vkey: s.log.vkey };
  const log = makeLog(logCfg);
  log.fetchCheckpoint(); // fail early: log unreachable or signed by another key
  const svc = GuardianService.create({ index: s.index, ownerPub: s.ownerPub, trust: s.trust, log, clock, readMode: s.readMode || 'strict' });
  save(svc, logCfg);
  return svc.status();
}

function serve() {
  const host = process.env.HOST || '127.0.0.1';
  const port = Number(process.env.PORT || 7801);
  let { svc, logCfg } = load();
  save(svc, logCfg); // rewrite state in the current format (drops an old audit key)
  const server = http.createServer((req, res) => {
    const chunks = []; let size = 0;
    req.on('data', (c) => { size += c.length; if (size > 4 << 20) req.destroy(); else chunks.push(c); });
    req.on('end', () => {
      let body = null;
      if (chunks.length) { try { body = JSON.parse(Buffer.concat(chunks).toString()); } catch { body = null; } }
      const url = req.url.split('?')[0].replace(/\/+$/, '') || '/';
      let out;
      try {
        out = svc.handle(req.method, url, body);
        if (req.method === 'POST') save(svc, logCfg); // every change is on disk before the answer
      } catch (e) {
        out = { status: 500, json: { ok: false, why: 'guardian error: ' + e.message } };
        try { ({ svc, logCfg } = load()); } catch { /* keep the in-memory state */ }
      }
      const text = JSON.stringify(out.json);
      res.writeHead(out.status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(text);
      if (req.method === 'POST') console.log(new Date().toISOString(), req.method, url, out.json && out.json.ok === false ? 'refused: ' + out.json.why : 'ok');
    });
  });
  server.listen(port, host, () => console.log(`guardian ${svc.gate.name} ${svc.gate.pub} on http://${host}:${port}`));
}

const [cmd, arg] = process.argv.slice(2);
try {
  if (cmd === 'init') console.log(JSON.stringify(init(arg), null, 2));
  else if (cmd === 'serve') serve();
  else if (cmd === 'status') console.log(JSON.stringify(load().svc.status(), null, 2));
  else { console.error('usage: server.js init <setup.json> | serve | status'); process.exit(2); }
} catch (e) { console.error('error:', e.message); process.exit(1); }
