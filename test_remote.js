// Mnemoward: test against the public C2SP log (Tessera, tlog-tiles).
// Run: MNEMOWARD_LOG=https://mnemoward.org/log/dev MNEMOWARD_LOG_TOKEN=... node test_remote.js
// Without MNEMOWARD_LOG the test is skipped (other tests stay offline).
// Optional MNEMOWARD_LOG_VKEY for a log not listed in src/remote.js KNOWN_LOGS.
'use strict';
const crypto = require('crypto');
const { RemoteLog } = require('./src/remote');
const Note = require('./src/note');
const C = require('./src/crypto');
const { verifyInclusion, verifyConsistency, leafHash } = require('./src/merkle');
const { Witness, Store, ThresholdGate, Agent, verifyReceipt, verifyCheckpoint, completeReceipt } = require('./src/parties');

const url = process.env.MNEMOWARD_LOG;
if (!url) { console.log('SKIP: set MNEMOWARD_LOG (and MNEMOWARD_LOG_TOKEN) to test against a live log'); process.exit(0); }
const token = process.env.MNEMOWARD_LOG_TOKEN;
const clock = () => Date.now();
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

let n = 0, fail = 0;
function ok(label, cond, detail = '') { n++; if (!cond) fail++; console.log(`${cond ? 'OK  ' : 'FAIL'} ${label}${detail ? '  ->  ' + detail : ''}`); }
const section = (s) => console.log('\n== ' + s + ' ==');

const opts = { url, vkey: process.env.MNEMOWARD_LOG_VKEY, token, clock };
const log = new RemoteLog(opts);

function waitFor(size, maxMs = 60_000) {
  const t0 = Date.now();
  for (;;) {
    const h = log.fetchCheckpoint();
    if (h.size >= size) return h;
    if (Date.now() - t0 > maxMs) throw new Error(`checkpoint did not reach ${size} in ${maxMs} ms`);
    sleep(1500);
  }
}

section('checkpoint signed by the log key');
const cp1 = log.fetchCheckpoint();
ok('checkpoint verifies with our note code and the pinned vkey', !!cp1, `size ${cp1.size}`);
const lines = cp1.note.split('\n');
ok('note is origin, size, root, blank, signature', lines[0] === log.origin && /^[0-9]+$/.test(lines[1]) && lines[3] === '' && lines[4].startsWith('— ' + log.origin + ' '));
let threw = false;
try { Note.verifyNote(cp1.note, [Note.NoteSigner.generate(log.origin).vkey]); } catch { threw = true; }
ok('the same note fails under a different key', threw);
threw = false;
try { Note.verifyNote(cp1.note.replace(/\n[0-9]+\n/, `\n${cp1.size + 1}\n`), [log.vkey]); } catch { threw = true; }
ok('a changed tree size breaks the log signature', threw);

section('write through the token-gated add endpoint');
const mine = [0, 1, 2].map((i) => Buffer.from(`mnemoward test entry ${i} ${new Date().toISOString()} ${crypto.randomBytes(8).toString('hex')}`));
const idx = mine.map((e) => log.submit(e));
ok('three entries got consecutive indexes', idx[1] === idx[0] + 1 && idx[2] === idx[1] + 1, idx.join(', '));
if (url.startsWith('https://')) {
  const { httpSync } = require('./src/remote');
  const r = httpSync('POST', url + '/add', { body: Buffer.from('no token') });
  ok('add without token is refused', r.status === 403, 'HTTP ' + r.status);
  const r2 = httpSync('POST', url + '/add', { headers: { Authorization: 'Bearer wrong' }, body: Buffer.from('bad token') });
  ok('add with a wrong token is refused', r2.status === 403, 'HTTP ' + r2.status);
}

section('inclusion and consistency from public tiles only');
const cp2 = waitFor(idx[2] + 1);
ok('a newer checkpoint covers our entries', cp2.size > idx[2], `size ${cp2.size}`);
const fresh = new RemoteLog({ ...opts, token: null }); // no cache, no token: a third party
fresh.fetchCheckpoint();
const head = fresh.head;
ok('root rebuilt from hash tiles equals the signed root', fresh.root(head.size).equals(head.root));
for (let i = 0; i < 3; i++) {
  const proof = fresh.inclusionRaw(idx[i], head.size);
  ok(`entry #${idx[i]} is included`, verifyInclusion(idx[i], head.size, leafHash(mine[i]), proof, head.root));
  ok(`entry #${idx[i]} bytes from the entry bundle match`, fresh.entry(idx[i]).equals(mine[i]));
}
ok('a wrong leaf is not included', !verifyInclusion(idx[0], head.size, leafHash(Buffer.from('forged')), fresh.inclusionRaw(idx[0], head.size), head.root));
if (cp1.size > 0) {
  const p = fresh.consistencyRaw(cp1.size, head.size);
  ok(`checkpoint ${cp1.size} -> ${head.size} is consistent`, verifyConsistency(cp1.size, head.size, cp1.root, head.root, p));
  ok('a wrong old root fails consistency', !verifyConsistency(cp1.size, head.size, crypto.randomBytes(32), head.root, p));
} else ok('first checkpoint was empty, consistency from 0 is trivial', true);
for (let m = 1; m < head.size; m = m * 2 + 1) {
  const p = fresh.consistencyRaw(m, head.size);
  if (!verifyConsistency(m, head.size, fresh.root(m), head.root, p)) { ok(`consistency ${m} -> ${head.size}`, false); break; }
}
ok('consistency holds from sizes 1, 3, 7, 15, ... to the latest', true);

section('local witnesses cosign the remote checkpoint (C2SP add-checkpoint)');
const ws = ['w1', 'w2', 'w3'].map((x) => new Witness(x, clock).enableC2SP({ name: `witness.local/${x}`, logs: [{ origin: log.origin, vkey: log.vkey }] }));
const trust = { origin: log.origin, logPub: log.pub, logVkey: log.vkey, witnessVkeys: ws.map((w) => w.vkey), k: 2, maxAgeMs: 30_000 };
const wcp = log.checkpoint(ws);
ok('3 cosignatures on the remote checkpoint', wcp.cosigs.length === 3);
ok('checkpoint passes verifyCheckpoint (log key + 2 of 3 fresh cosignatures)', verifyCheckpoint(wcp, trust, clock()) === null);

section('full read and forget on the public log');
const store = new Store();
const tg = new ThresholdGate({ clock, store, log, trust, t: 2, n: 3 });
tg.put('bp', ['health'], 'Blood pressure 128/82 (test record).');
const doc = new Agent('doctor-ai', clock);
tg.grant(doc.pub, { encPub: doc.enc.pub, scopes: ['health'], maxReads: 5, expires: clock() + 3_600_000 });
const env = { log, witnesses: ws, auditPub: tg.auditPub };
const finish = (rc) => {
  const t0 = Date.now();
  while (rc.pending) { if (Date.now() - t0 > 60_000) throw new Error('receipt stuck'); sleep(Math.max(500, rc.readyAt - Date.now())); rc = completeReceipt(rc, log, ws); }
  return rc;
};
let rc = finish(doc.request({ ...env, ids: ['bp'], purpose: 'remote test' }));
let res = doc.finish({ receipt: rc, ids: ['bp'], gate: tg, store });
ok('read is released by 2 of 3 guardians after the public log includes it', res.ok && res.data.bp.startsWith('Blood'), res.why);
ok('read receipt verifies with public keys only', verifyReceipt(rc, trust, clock()) === null);
const f = tg.forget('bp', ws, 'remote test');
ok('forget: 3 of 3 guardians destroyed their keys', f.receipts.length === 3 && f.status !== 'pending', f.status);
const fr = f.receipts.map(finish);
ok('forget receipts complete on the public log', fr.every((x) => !x.pending && x.checkpoint.body.size > x.index));
ok('forget is complete: every witness cosigned it', tg.forgetResult('bp', fr).status === 'complete', tg.forgetResult('bp', fr).status);
rc = finish(doc.request({ ...env, ids: ['bp'], purpose: 'after forget' }));
res = doc.finish({ receipt: rc, ids: ['bp'], gate: tg, store });
ok('read after forget is refused', !res.ok, res.why);

console.log(`\n${n} checks, ${fail} failures`);
process.exit(fail ? 1 : 0);
