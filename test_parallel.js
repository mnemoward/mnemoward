// Parallel release transport: a hanging guardian must not slow a read down.
'use strict';
const { spawn } = require('child_process');
const { httpSyncAll } = require('./src/remote');
let fails = 0, n = 0;
const ok = (name, cond, info = '') => { n++; if (!cond) fails++; console.log(`${cond ? 'OK  ' : 'FAIL'} ${name}${info ? '  ->  ' + info : ''}`); };

// Servers live in a child process: this process blocks in Atomics.wait.
const child = spawn(process.execPath, ['-e', `
  const http = require('http');
  const mk = (h) => new Promise((r) => { const s = http.createServer(h).listen(0, '127.0.0.1', () => r(s.address().port)); });
  Promise.all([
    mk((q, s) => s.end(JSON.stringify({ ok: true, who: 'a' }))),
    mk((q, s) => setTimeout(() => s.end(JSON.stringify({ ok: true, who: 'b' })), 50)),
    mk(() => {}),                                                   // hangs forever
    mk((q, s) => s.end(JSON.stringify({ ok: false, why: 'denied' }))),
  ]).then((p) => console.log(p.join(',')));
`], { stdio: ['ignore', 'pipe', 'inherit'] });
child.stdout.once('data', (d) => {
  const [a, b, hang, deny] = String(d).trim().split(',').map((p) => `http://127.0.0.1:${p}/release`);
  const req = (url) => ({ method: 'POST', url, headers: { 'content-type': 'application/json' }, body: Buffer.from('{}') });
  try {
    let t0 = Date.now();
    let r = httpSyncAll([a, hang, b].map(req), { need: 2, timeout: 5000 });
    let ms = Date.now() - t0;
    ok('2 of 3 answer while the third hangs: returns at once', ms < 1000, ms + ' ms');
    ok('answers keep their order', JSON.parse(r[0].body).who === 'a' && JSON.parse(r[2].body).who === 'b');
    ok('the hanging one is reported as not answered yet', r[1].error === 'no answer yet', JSON.stringify(r[1]));
    t0 = Date.now();
    r = httpSyncAll([a, hang, deny].map(req), { need: 2, timeout: 1500 });
    ms = Date.now() - t0;
    ok('only 1 ok and one hangs: waits for the timeout, not forever', ms >= 1400 && ms < 4000, ms + ' ms');
    ok('a refusal is returned as is', JSON.parse(r[2].body).why === 'denied');
    r = httpSyncAll([a, 'http://127.0.0.1:1/release', b].map(req), { need: 3, timeout: 3000 });
    ok('a refused connection is an error, others still answer', !!r[1].error && r[1].error !== 'no answer yet' && r[0].status === 200 && r[2].status === 200, r[1].error);
  } catch (e) { ok('no exception', false, e.message); }
  child.kill();
  console.log(`\n${n} checks, ${fails} failures`);
  process.exit(fails ? 1 : 0);
});
