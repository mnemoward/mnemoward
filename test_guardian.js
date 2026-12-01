// Guardians as separate services: RemoteGuardian <-> GuardianService over a
// JSON transport (in process here, HTTP in production). Runs offline.
'use strict';
const C = require('./src/crypto');
const { Log, Witness, Store, ThresholdGate, Agent, verifyForgetReceipt } = require('./src/parties');
const { GuardianService, RemoteGuardian } = require('./src/guardian');

let t = Date.parse('2026-12-01T10:00:00Z');
const clock = () => t;
const tick = (ms = 1000) => { t += ms; };
let checks = 0, failures = 0;
const ok = (label, cond, detail = '') => { checks++; if (!cond) { failures++; console.log('FAIL', label, detail); } else console.log('OK  ', label, detail ? '-> ' + detail : ''); };

const log = new Log('log.example', clock);
const ws = [new Witness('w1', clock), new Witness('w2', clock), new Witness('w3', clock)];
const trust = { logPub: log.pub, witnesses: ws.map((w) => w.pub), k: 2, maxAgeMs: 30_000 };
const audit = C.encKeypair();
const owner = C.signer();

// Three guardian services, each with its own state; JSON round trip = wire.
const services = [1, 2, 3].map((index) => GuardianService.create({ index, ownerPub: owner.pub, audit, trust, log, clock }));
const down = new Set();
const wire = (svc) => (method, path, body) => {
  if (down.has(svc.gate.index)) throw new Error('connection refused');
  const out = svc.handle(method, path, body === undefined ? undefined : JSON.parse(JSON.stringify(body)));
  return { status: out.status, json: JSON.parse(JSON.stringify(out.json)) };
};
const guardians = services.map((svc) => new RemoteGuardian({ url: 'test://g' + svc.gate.index, index: svc.gate.index, owner, log, clock, transport: wire(svc) }));
for (const g of guardians) g.connect();
for (const g of guardians) ok(`peers set on ${g.name}`, g.setPeers(guardians.map((x) => x.pub)).ok);

const store = new Store();
const tg = new ThresholdGate({ clock, store, log, trust, guardians, audit, owner });
tg.put('bp', ['health'], 'BP 128/82, trend flat.');
tg.put('diary', ['diary'], 'Slept badly.');
ok('owner device keeps no share: store holds only the record ciphertexts', [...store.blobs.keys()].sort().join() === 'bp,diary');
ok('each guardian holds its own encrypted share', services.every((s) => s.store.get(s.gate.shareRef('bp')) && s.gate.leafOf.size === 2));

const doc = new Agent('doctor', clock);
tg.grant(doc.pub, { encPub: doc.enc.pub, scopes: ['health'], maxReads: 10, expires: t + 86_400_000 });
const env = { log, witnesses: ws, gate: tg, store, auditPub: tg.auditPub };

console.log('\n== read, refusal ==');
tick();
let r = doc.read({ ...env, ids: ['bp'], purpose: 'trend' });
ok('read in scope works through remote guardians', r.ok && r.data.bp.startsWith('BP 128'), r.ok ? '' : r.why);
tick();
r = doc.read({ ...env, ids: ['diary'], purpose: 'context' });
ok('read out of scope refused by guardians', !r.ok && /outside scope/.test(r.why), r.why);

console.log('\n== owner authentication ==');
const g1 = guardians[0];
const stranger = C.signer();
const evil = new RemoteGuardian({ url: 'test://g1', index: 1, pub: g1.pub, encPub: g1.encPub, owner: stranger, log, clock, transport: wire(services[0]) });
ok('grant signed by someone else is rejected', /not signed by the owner/.test(evil.admin('grant', { agent: stranger.pub, grant: {} }).why || ''));
const req = { op: 'revoke', args: { agent: doc.pub }, guardian: g1.pub, ts: clock(), nonce: 'n1' };
const sig = owner.sign(req);
ok('owner command accepted once', services[0].admin({ req, sig }).ok);
ok('same command replayed is rejected', /replayed/.test(services[0].admin({ req, sig }).why));
services[0].admin({ req: { ...req, op: 'grant', args: { agent: doc.pub, grant: { encPub: doc.enc.pub, scopes: ['health'], maxReads: 10, expires: t + 86_400_000 } }, nonce: 'n2' },
  sig: owner.sign({ ...req, op: 'grant', args: { agent: doc.pub, grant: { encPub: doc.enc.pub, scopes: ['health'], maxReads: 10, expires: t + 86_400_000 } }, nonce: 'n2' }) });
ok('command for another guardian is rejected', /another guardian/.test(services[1].admin({ req: { ...req, nonce: 'n3' }, sig: owner.sign({ ...req, nonce: 'n3' }) }).why));
ok('stale command is rejected', /stale/.test(services[1].admin({ req: { ...req, guardian: guardians[1].pub, ts: t - 600_000, nonce: 'n4' },
  sig: owner.sign({ ...req, guardian: guardians[1].pub, ts: t - 600_000, nonce: 'n4' }) }).why));

console.log('\n== one guardian offline during forget ==');
down.add(3);
tick();
let f = tg.forget('bp', ws, 'owner request');
ok('forget with guardian 3 offline is pending', f.status === 'pending', f.status);
ok('two guardians punctured and signed', f.receipts.length === 2 && f.receipts.every((x) => verifyForgetReceipt(x, trust, x.statement.gate, clock()) === null));
tick();
r = doc.read({ ...env, ids: ['bp'], purpose: 'trend' });
ok('read after forget is refused even with guardian 3 offline', !r.ok, r.why);
down.delete(3);
tick();
r = doc.read({ ...env, ids: ['bp'], purpose: 'trend' });
ok('guardian 3 back: it syncs the forget from the log and refuses', !r.ok && /forgotten/.test(r.why), r.why);
ok('guardian 3 punctured on its own (synced from the log)', services[2].gate.forgotten.has('bp'));
tick();
f = tg.confirmForget(f, ws);
ok('confirmForget collects guardian 3 statement and completes', f.status === 'complete' && f.receipts.length === 3, f.status + ' ' + f.receipts.length);
ok('guardian 3 statement verifies and is in the log', verifyForgetReceipt(f.receipts.find((x) => x.statement.gate === guardians[2].pub), trust, guardians[2].pub, clock()) === null);

console.log('\n== forget without every witness stays incomplete (Tamarin attack 2 rule) ==');
tg.put('labs', ['health'], 'Ferritin 40.');
tick();
const f2 = tg.forget('labs', ws.slice(0, 2), 'only two witnesses reachable');
ok('all guardians punctured but only 2 of 3 witnesses: guardians_done', f2.status === 'guardians_done', f2.status);
tick();
const f3 = tg.confirmForget(f2, ws);
ok('after the third witness cosigns: complete', f3.status === 'complete', f3.status);

console.log('\n== persistence ==');
const saved = JSON.parse(JSON.stringify(services[1]));
const back = GuardianService.fromJSON(saved, { log, clock });
ok('guardian state survives save and load', back.gate.forgotten.has('bp') && back.gate.pub === services[1].gate.pub && back.enc.pub === services[1].enc.pub);
const tgBack = ThresholdGate.fromJSON(JSON.parse(JSON.stringify(tg)), { clock, store, log, trust });
ok('owner vault restores remote guardians', tgBack.guardians.every((g) => g instanceof RemoteGuardian) && tgBack.owner.pub === owner.pub);

console.log(`\n${checks} checks, ${failures} failures`);
process.exit(failures ? 1 : 0);
