// Read modes: strict (witnessed checkpoint before release) and fast
// (log-signed checkpoint, witnesses checked afterwards by the owner's auditor).
// Run: node test_fast.js
'use strict';
const { Log, Witness, Store, ThresholdGate, Agent, Auditor, verifyReceipt, completeReceipt, witnessReceipt } = require('./src/parties');

let checks = 0, failures = 0;
function ok(label, cond, detail = '') {
  checks++;
  if (!cond) { failures++; console.log(`FAIL ${label}${detail ? '  ->  ' + detail : ''}`); }
}

function setup(mode) {
  let t = Date.parse('2026-12-01T10:00:00Z');
  const clock = () => t; const tick = (ms) => { t += ms; };
  const origin = 'mnemoward.org/log/test';
  const log = new Log('m', clock, { origin }); // witnesses at most once per 10 s
  const ws = ['w1', 'w2', 'w3'].map((n) => new Witness(n, clock).enableC2SP({ name: `witness.local/${n}`, logs: [{ origin, vkey: log.vkey }] }));
  const trust = { origin, logPub: log.pub, logVkey: log.vkey, witnessVkeys: ws.map((w) => w.vkey), k: 2, maxAgeMs: 30_000 };
  const store = new Store();
  const tg = new ThresholdGate({ clock, store, log, trust, t: 2, n: 3, mode });
  tg.put('bp', ['health'], 'Blood pressure 128/82.');
  tg.put('diary', ['diary'], 'Slept badly.');
  const doc = new Agent('doctor-ai', clock);
  tg.grant(doc.pub, { encPub: doc.enc.pub, scopes: ['health'], maxReads: 50, expires: t + 86_400_000 });
  const env = { log, witnesses: ws, gate: tg, store, auditPub: tg.auditPub, mode };
  const auditor = () => new Auditor({ auditPriv: tg.audit.priv, trust, witnesses: ws });
  return { clock, tick, log, ws, trust, store, tg, doc, env, auditor };
}

// ---- strict ----
{
  const s = setup('strict');
  let r = s.doc.read({ ...s.env, ids: ['bp'], purpose: 'warm up' });
  ok('strict: first read releases on a witnessed checkpoint', r.ok && r.receipt.checkpoint.cosigs.length === 3, r.why);
  s.tick(1000);
  r = s.doc.read({ ...s.env, ids: ['bp'], purpose: 'second' });
  ok('strict: a read 1 s later waits for the next witnessed checkpoint', !r.ok && r.pending);
  const fast = s.log.logCheckpointFor(r.receipt.index);
  const tryFast = s.tg.release({ ...r.receipt, checkpoint: fast, inclusion: s.log.inclusion(r.receipt.index, fast.body.size), pending: undefined });
  ok('strict: a log-only checkpoint is refused', !tryFast.ok && /0 of 2/.test(tryFast.why), tryFast.why);
  s.tick(9000);
  const done = s.doc.finish({ receipt: completeReceipt(r.receipt, s.log, s.ws), ids: ['bp'], gate: s.tg, store: s.store });
  ok('strict: after the interval the read succeeds', done.ok, done.why);
  ok('strict: nothing waits for witnesses', s.tg.guardians.every((g) => g.unwitnessed.length === 0));
}

// ---- fast ----
{
  const s = setup('fast');
  s.doc.read({ ...s.env, mode: 'strict', ids: ['bp'], purpose: 'warm up' }); // witnesses just cosigned
  s.tick(1000);
  const r = s.doc.read({ ...s.env, ids: ['bp'], purpose: 'check trend' });
  ok('fast: read 1 s after a cosign is released at once', r.ok && r.data.bp.startsWith('Blood'), r.why);
  ok('fast: the receipt carries a log-only checkpoint', r.receipt.checkpoint.logOnly && r.receipt.checkpoint.cosigs.length === 0);
  ok('fast: 3 guardians remember the unwitnessed release', s.tg.guardians.every((g) => g.unwitnessed.length === 1));
  ok('fast: a third party cannot verify it yet', verifyReceipt(r.receipt, s.trust, s.clock()) !== null);
  const denied = s.doc.read({ ...s.env, ids: ['diary'], purpose: 'curious' });
  ok('fast: policy still applies (out of scope refused)', !denied.ok && /outside scope/.test(denied.why), denied.why);

  // Auditor before witnesses cosign: pending, no warning yet.
  let a = s.auditor(); a.sync(s.log);
  let c = a.checkFast(s.tg.guardians, s.log, s.clock(), 60_000);
  ok('fast: before cosigning the release is pending', c.pending === 3 && c.warnings.length === 0 && c.alarms.length === 0, JSON.stringify(c));

  // Past the grace period without witnesses: warning.
  s.tick(61_000);
  a = s.auditor(); a.sync(s.log);
  c = a.checkFast(s.tg.guardians, s.log, s.clock(), 60_000);
  ok('fast: no witnessed checkpoint after the grace period -> warning', c.warnings.length === 3 && /not witnessed/.test(c.warnings[0]), JSON.stringify(c));

  // Witnesses cosign a later checkpoint: confirmed and cleared.
  const cp = s.log.checkpointFor(s.log.tree.size - 1, s.ws);
  ok('fast: witnesses cosign the next checkpoint', !cp.pending && cp.cosigs.length === 3);
  a = s.auditor(); a.sync(s.log);
  c = a.checkFast(s.tg.guardians, s.log, s.clock(), 60_000);
  ok('fast: auditor confirms all fast releases', c.confirmed === 3 && c.alarms.length === 0 && c.warnings.length === 0, JSON.stringify(c));
  ok('fast: lists are cleared', s.tg.guardians.every((g) => g.unwitnessed.length === 0));

  // The receipt can be upgraded for third parties.
  const up = witnessReceipt(r.receipt, s.log, s.ws);
  ok('fast: upgraded receipt verifies with public keys only', verifyReceipt(up, s.trust, s.clock()) === null);
}

// ---- fast: split view is caught afterwards ----
{
  const s = setup('fast');
  s.doc.read({ ...s.env, mode: 'strict', ids: ['bp'], purpose: 'warm up' });
  s.tick(1000);
  // A malicious operator shows the guardians a private fork with the request,
  // while the public log (the one witnesses see) gets a different entry.
  const fork = new Log('m', s.clock, { origin: s.log.origin });
  fork.noteKey = s.log.noteKey; fork.key = s.log.key;
  for (let i = 0; i < s.log.tree.size; i++) fork.submit(s.log.entry(i));
  s.tg.log = fork;
  const r = s.doc.read({ ...s.env, log: fork, ids: ['bp'], purpose: 'hidden read' });
  ok('split view: fast mode releases on the fork (expected weakness)', r.ok, r.why);
  s.tg.log = s.log;
  s.log.submit(Buffer.from('{"v":"other"}'));
  s.tick(10_000);
  s.log.checkpointFor(s.log.tree.size - 1, s.ws);
  const a = s.auditor(); a.sync(s.log);
  const c = a.checkFast(s.tg.guardians, s.log, s.clock(), 60_000);
  ok('split view: the owner auditor raises an alarm', c.alarms.length === 3 && /split view/.test(c.alarms[0]), JSON.stringify(c));
}

// ---- strict mode refuses the same attack up front ----
{
  const s = setup('strict');
  s.doc.read({ ...s.env, ids: ['bp'], purpose: 'warm up' });
  s.tick(1000);
  const fork = new Log('m', s.clock, { origin: s.log.origin });
  fork.noteKey = s.log.noteKey; fork.key = s.log.key;
  for (let i = 0; i < s.log.tree.size; i++) fork.submit(s.log.entry(i));
  const req = s.doc.request({ ...s.env, log: fork, ids: ['bp'], purpose: 'hidden read', mode: 'fast' });
  const res = s.tg.release(req);
  ok('strict: fork checkpoint without witnesses is refused', !res.ok && /0 of 2/.test(res.why), res.why);
}

// ---- persistence of the unwitnessed list ----
{
  const s = setup('fast');
  s.doc.read({ ...s.env, mode: 'strict', ids: ['bp'], purpose: 'warm up' });
  s.tick(1000);
  s.doc.read({ ...s.env, ids: ['bp'], purpose: 'x' });
  const j = JSON.parse(JSON.stringify(s.tg));
  const back = ThresholdGate.fromJSON(j, { clock: s.clock, store: s.store, log: s.log, trust: s.trust });
  ok('persist: mode and unwitnessed survive a restart', back.mode === 'fast' && back.guardians.every((g) => g.unwitnessed.length === 1));
}

console.log(`\n${checks} checks, ${failures} failures`);
process.exit(failures ? 1 : 0);
