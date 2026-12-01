// v0.3.1: guardians do not hold the owner's audit key.
// Checks: a guardian cannot read the owner's audit copies; it still refuses an
// entry whose audit copy is not signed by the agent; a copy the owner cannot
// read is pinned on the agent by the owner's auditor; forgets sync between
// guardians from public statements; owner commands to an offline guardian
// wait as pending and are delivered later, in order. Runs offline.
'use strict';
const C = require('./src/crypto');
const { sha } = require('./src/merkle');
const { Log, Witness, Store, ThresholdGate, Agent, Auditor } = require('./src/parties');
const { GuardianService, RemoteGuardian } = require('./src/guardian');

let t = Date.parse('2026-12-01T12:00:00Z');
const clock = () => t;
const tick = (ms = 1000) => { t += ms; };
let checks = 0, failures = 0;
const ok = (label, cond, detail = '') => { checks++; if (!cond) { failures++; console.log('FAIL', label, detail); } else console.log('OK  ', label, detail ? '-> ' + detail : ''); };

const log = new Log('log.example', clock);
const ws = [new Witness('w1', clock), new Witness('w2', clock), new Witness('w3', clock)];
const trust = { logPub: log.pub, witnesses: ws.map((w) => w.pub), k: 2, maxAgeMs: 30_000 };
const owner = C.signer();
const services = [1, 2, 3].map((index) => GuardianService.create({ index, ownerPub: owner.pub, trust, log, clock }));
const down = new Set();
const wire = (svc) => (method, path, body) => {
  if (down.has(svc.gate.index)) throw new Error('connection refused');
  const out = svc.handle(method, path, body === undefined ? undefined : JSON.parse(JSON.stringify(body)));
  return { status: out.status, json: JSON.parse(JSON.stringify(out.json)) };
};
const guardians = services.map((svc) => new RemoteGuardian({ url: 'test://g' + svc.gate.index, index: svc.gate.index, owner, log, clock, transport: wire(svc) }));
for (const g of guardians) g.connect();
for (const g of guardians) g.setPeers(guardians.map((x) => x.pub));
const store = new Store();
const tg = new ThresholdGate({ clock, store, log, trust, guardians, owner });
tg.put('bp', ['health'], 'BP 128/82.');
tg.put('lab', ['health'], 'Ferritin 40.');
const doc = new Agent('doctor', clock);
tg.grant(doc.pub, { encPub: doc.enc.pub, scopes: ['health'], maxReads: 20, expires: t + 86_400_000 });
const env = { log, witnesses: ws, gate: tg, store, auditPub: tg.auditPub };

console.log('\n== guardians hold no audit key ==');
const state = JSON.stringify(services.map((s) => s.toJSON()));
ok('no guardian state contains the owner audit key', !state.includes(JSON.stringify(tg.audit.toJSON ? tg.audit.toJSON() : tg.audit).slice(1, 40)) && services.every((s) => s.gate.audit === null));
tick();
const r1 = doc.read({ ...env, ids: ['bp'], purpose: 'trend before visit' });
ok('read works without guardians holding the audit key', r1.ok, r1.why);
const e1 = JSON.parse(r1.receipt.entry);
let opened = false;
for (const s of services) for (const k of [s.enc]) { try { C.openSealed(k.priv, e1.box, 'readmark/v0.1/audit'); opened = true; } catch { /* expected */ } }
ok('no guardian key opens the audit copy in the log', !opened);
ok('the owner opens it', JSON.parse(C.openSealed(tg.audit.priv, e1.box, 'readmark/v0.1/audit').toString()).request.purpose === 'trend before visit');

console.log('\n== binding of the audit copy ==');
// An agent that logs a copy without signing it is refused by every guardian.
function logEntry(agent, ids, purpose, mutate) {
  const request = { v: 'rm0.1/read', agent: agent.pub, name: agent.name, ids, purpose, ts: clock(), nonce: C.b64(require('crypto').randomBytes(16)), log: log.pub };
  const reqSig = agent.sig.sign(request);
  const inner = Buffer.from(C.canon({ request, reqSig }));
  const rc = C.b64(sha(inner));
  let box = C.sealTo(tg.auditPub, inner, 'readmark/v0.1/audit');
  let e = { v: 'rm0.1/entry', rc, box };
  e = mutate(e, request, reqSig) || e;
  const entry = Buffer.from(C.canon(e));
  const index = log.submit(entry);
  const checkpoint = log.checkpoint(ws);
  return { request, reqSig, index, entry: entry.toString(), checkpoint, inclusion: log.inclusion(index, checkpoint.body.size) };
}
const bindingOf = (rc, box) => ({ v: 'mnemoward/audit-copy', rc, h: C.b64(sha(Buffer.from(C.canon(box)))) });
tick();
let rc = logEntry(doc, ['bp'], 'no signature on the copy', () => null);
let res = tg.release(rc);
ok('entry without the agent signature over the copy is refused', !res.ok && /not signed by the agent/.test(res.why), res.why);
tick();
rc = logEntry(doc, ['bp'], 'copy swapped after signing', (e) => {
  const bs = doc.sig.sign(bindingOf(e.rc, e.box));
  return { ...e, box: C.sealTo(tg.auditPub, Buffer.from('something else'), 'readmark/v0.1/audit'), bs };
});
res = tg.release(rc);
ok('copy replaced after the agent signed is refused', !res.ok && /not signed by the agent/.test(res.why), res.why);
tick();
// v0.3.2: guardians check the copy with its ephemeral secret (ao).
const A = 'readmark/v0.1/audit';
const withCopy = (purpose, makeBox) => {
  let ao = null;
  const r = logEntry(doc, ['bp'], purpose, (e, request, reqSig) => {
    const o = makeBox(Buffer.from(C.canon({ request, reqSig })));
    ao = o.esk;
    return { ...e, box: o.box, bs: doc.sig.sign(bindingOf(e.rc, o.box)) };
  });
  return { ...r, ao };
};
rc = withCopy('garbage copy, honestly signed', () => C.sealToOpenable(C.encKeypair().pub, Buffer.from('junk'), A));
res = tg.release({ ...rc, ao: undefined });
ok('a signed copy without its opening is refused', !res.ok && /agent sent no opening/.test(res.why), res.why);
tick();
rc = withCopy('copy to another key', (inner) => C.sealToOpenable(C.encKeypair().pub, inner, A));
res = tg.release(rc);
ok('a copy encrypted to someone else is refused', !res.ok && /not encrypted to the owner/.test(res.why), res.why);
tick();
rc = withCopy('copy to the owner, wrong content', () => C.sealToOpenable(tg.auditPub, Buffer.from('junk'), A));
res = tg.release(rc);
ok('a copy to the owner with other content is refused', !res.ok && /does not match the request/.test(res.why), res.why);
tick();
rc = withCopy('honest copy, wrong opening', (inner) => C.sealToOpenable(tg.auditPub, inner, A));
res = tg.release({ ...rc, ao: C.sealToOpenable(tg.auditPub, Buffer.from('x'), A).esk });
ok('an opening that belongs to another box is refused', !res.ok && /not encrypted to the owner/.test(res.why), res.why);
tick();
rc = withCopy('honest copy', (inner) => C.sealToOpenable(tg.auditPub, inner, A));
res = tg.release(rc);
ok('an honest copy with its opening is released', res.ok, res.why);
const aud = new Auditor({ auditPriv: tg.audit.priv, trust, witnesses: ws, agents: { [doc.pub]: 'doctor' }, forgetters: guardians.map((g) => g.pub) });
const s = aud.sync(log);
ok('owner auditor syncs', s.ok, JSON.stringify(s));
ok('owner auditor still names the agent behind a refused unreadable copy', aud.warnings.some((w) => /doctor logged an audit copy you cannot read/.test(w)), aud.warnings.join(' | '));
ok('readable reads still show purpose', aud.reads.some((x) => x.kind === 'read' && x.purpose === 'trend before visit'));

console.log('\n== forget sync without the audit key ==');
down.add(3);
tick();
const f = tg.forget('lab', ws, 'private reason');
ok('forget with guardian 3 offline is pending', f.status === 'pending', f.status);
const fe = JSON.parse(f.receipts[0].entry);
ok('forget entry is public and carries no reason', fe.v === 'rm0.3/forget' && !('reason' in fe.statement) && !JSON.stringify(fe).includes('private reason'));
down.delete(3);
tick();
// guardian 1 and 2 forgot; agent asks guardian 3 + one of them: guardian 3 must sync first.
const r2 = doc.read({ ...env, ids: ['lab'], purpose: 'after forget' });
ok('guardian 3 applies the peers\' public forget and refuses', !r2.ok && services[2].gate.forgotten.has('lab'), r2.why);
const aud2 = new Auditor({ auditPriv: tg.audit.priv, trust, witnesses: ws, agents: { [doc.pub]: 'doctor' }, forgetters: guardians.map((g) => g.pub) });
aud2.sync(log);
ok('owner feed shows the forget', aud2.reads.some((x) => x.kind === 'forget' && x.ids[0] === 'lab'));
ok('owner feed warns about the late read', aud2.warnings.some((w) => /asked for forgotten lab/.test(w)), aud2.warnings.join(' | '));
const strangerAud = new Auditor({ auditPriv: C.encKeypair().priv, trust, witnesses: ws, forgetters: [C.signer().pub] });
strangerAud.sync(log);
ok('another owner does not count these forgets as its own', !strangerAud.reads.some((x) => x.kind === 'forget'));

console.log('\n== pending owner commands ==');
const nurse = new Agent('nurse', clock);
down.add(2);
let g = tg.grant(nurse.pub, { encPub: nurse.enc.pub, scopes: ['health'], maxReads: 5, expires: t + 86_400_000 });
ok('grant with guardian 2 offline: applied on 1 and 3, pending on 2', g.ok && g.applied.length === 2 && g.pending.join() === 'guardian2', JSON.stringify(g));
ok('pending command is kept in owner state', JSON.parse(JSON.stringify(tg)).pendingOps.length === 1);
g = tg.revoke(nurse.pub);
ok('revoke queues behind the pending grant for guardian 2', g.pending.join() === 'guardian2' && tg.pendingOps.length === 2, JSON.stringify(tg.pendingOps.map((p) => p.op)));
down.delete(2);
const rr = tg.retryPending();
ok('retry delivers both, in order', rr.done.join() === 'guardian2: grant,guardian2: revoke' && tg.pendingOps.length === 0, JSON.stringify(rr));
tick();
const r3 = nurse.read({ ...env, ids: ['bp'], purpose: 'after revoke' });
ok('revoked agent is refused by all guardians after delivery', !r3.ok && /revoked/.test(r3.why), r3.why);

console.log(`\n${checks} checks, ${failures} failures`);
process.exit(failures ? 1 : 0);
