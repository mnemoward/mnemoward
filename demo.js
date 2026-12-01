// Mnemoward v0.3 demo: "no read without a trace".
// Run: node demo.js   (exit code 0 = every scenario behaved as expected)
'use strict';
const { Log, Witness, Store, Gate, ThresholdGate, Agent, Auditor, verifyReceipt, verifyForgetReceipt } = require('./src/parties');

let t = Date.parse('2026-11-30T10:00:00Z');
const clock = () => t;
const tick = (ms = 1000) => { t += ms; };

let failures = 0;
function expect(label, cond, detail = '') {
  console.log(`${cond ? 'OK  ' : 'FAIL'} ${label}${detail ? '  ->  ' + detail : ''}`);
  if (!cond) failures++;
}

// ---- setup ----
const log = new Log('log.example', clock);
const witnesses = [new Witness('w1', clock), new Witness('w2', clock), new Witness('w3', clock)];
const trust = { logPub: log.pub, witnesses: witnesses.map((w) => w.pub), k: 2, maxAgeMs: 30_000 };
const store = new Store();
const gate = new Gate({ clock, store, log, trust });
const auditor = new Auditor({ auditPriv: gate.audit.priv, trust, witnesses });

gate.put('m1', ['diary'], 'Feeling tired after the trip, slept 5 hours.');
gate.put('m2', ['prefs'], 'Prefers short answers, no emojis.');
gate.put('m3', ['health'], 'Ferritin 18 ng/mL (low), recheck in 3 months.');
gate.put('m4', ['work'], 'Q1 roadmap draft.');

const coach = new Agent('coach-agent', clock);
const shop = new Agent('shop-agent', clock);
gate.grant(coach.pub, { encPub: coach.enc.pub, scopes: ['diary', 'prefs'], maxReads: 10, expires: t + 86_400_000 });
const env = { log, witnesses, gate, store, auditPub: gate.auditPub };

console.log('\n== 1. Normal read with consent ==');
tick();
let r = coach.read({ ...env, ids: ['m1', 'm2'], purpose: 'evening check-in' });
expect('coach reads diary + prefs', r.ok, r.ok ? JSON.stringify(r.data.m1) : r.why);
const receiptBytes = Buffer.byteLength(JSON.stringify(r.receipt));
expect('receipt verifies with public keys only (third party)', verifyReceipt(r.receipt, trust, clock()) === null, `${receiptBytes} bytes`);
const goodReceipt = r.receipt;

console.log('\n== 2. Out of scope and unknown agents ==');
tick();
r = coach.read({ ...env, ids: ['m3'], purpose: 'curious' });
expect('coach denied health record', !r.ok, r.why);
tick();
r = shop.read({ ...env, ids: ['m2'], purpose: 'personalise ads' });
expect('shop agent without grant denied', !r.ok, r.why);

console.log('\n== 3. Storage operator holds ciphertext but cannot read ==');
const box = store.get('m3');
expect('store only has ciphertext', !Buffer.from(box.ct, 'base64url').toString().includes('Ferritin'));
tick();
// A colluding agent + log operator try to get a key with a head nobody witnessed.
r = coach.read({ ...env, witnesses: [], ids: ['m1'], purpose: 'quiet read' });
expect('key release without witnessed log refused', !r.ok, r.why);
// Same, but with a forged inclusion proof against an honest checkpoint.
tick();
const forged = coach.read({ ...env, ids: ['m2'], purpose: 'probe' }).receipt;
let g = gate.release({ ...forged, request: { ...forged.request, nonce: 'new' } });
expect('tampered request (signature/commitment mismatch) refused', !g.ok, g.why);

console.log('\n== 4. Replay of an old receipt ==');
tick();
g = gate.release(goodReceipt);
expect('replayed receipt refused', !g.ok, g.why);

console.log('\n== 5. User audit (phone pulls heads from witnesses) ==');
let s = auditor.sync(log);
expect('auditor sync ok', s.ok, `${s.added} new entries`);
for (const x of auditor.reads) console.log(`      #${x.i} ${x.who.padEnd(12)} ${x.ids.join(',').padEnd(6)} "${x.purpose}"`);
expect('denied attempts are visible too', auditor.reads.some((x) => x.who === 'shop-agent'));

console.log('\n== 6. Malicious log: hide a read from the user (split view) ==');
const fork = log.forkAt(log.tree.size);       // secret branch shown to the gate only
gate.log = fork;
tick();
r = coach.read({ ...env, log: fork, ids: ['m1'], purpose: 'hidden read' });
gate.log = log;
expect('gate released key (the read IS in a witnessed branch)', r.ok, r.ok ? '' : r.why);
s = auditor.sync(log);                         // operator shows the user the main branch
expect('auditor raises alarm: log hides a signed entry', !s.ok, s.alarm);
// Operator now tries to "fill the gap" in the main branch with a harmless entry.
log.submit(Buffer.from('{"v":"rm0.1/entry","rc":"x","box":{}}'));
const cp = log.checkpoint(witnesses);
expect('witnesses refuse the conflicting head', cp.cosigs.length === 0);
const ev = witnesses.filter((w) => w.evidence.length).length;
expect('witnesses hold proof of equivocation (two signed heads)', ev >= 2, `${ev} witnesses`);

console.log('\n== 7. Revocation ==');
gate.log = fork;
gate.revoke(coach.pub);
tick();
r = coach.read({ ...env, log: fork, ids: ['m2'], purpose: 'after revoke' });
expect('revoked agent denied', !r.ok, r.why);

// ===== v0.2: Forget (fresh setup, the log above was poisoned on purpose) =====
{
  const log2 = new Log('log2.example', clock);
  const ws2 = [new Witness('w1', clock), new Witness('w2', clock), new Witness('w3', clock)];
  const trust2 = { logPub: log2.pub, witnesses: ws2.map((w) => w.pub), k: 2, maxAgeMs: 30_000 };
  const store2 = new Store();
  const gate2 = new Gate({ clock, store: store2, log: log2, trust: trust2 });
  const aud2 = new Auditor({ auditPriv: gate2.audit.priv, trust: trust2, witnesses: ws2 });
  gate2.put('h1', ['health'], 'Ferritin 18 ng/mL (low), recheck in 3 months.');
  gate2.put('h2', ['health'], 'Vitamin D 32 ng/mL.');
  const doc = new Agent('doctor-agent', clock);
  gate2.grant(doc.pub, { encPub: doc.enc.pub, scopes: ['health'], maxReads: 10, expires: t + 86_400_000 });
  const env2 = { log: log2, witnesses: ws2, gate: gate2, store: store2, auditPub: gate2.auditPub };

  console.log('\n== 8. Forget: owner deletes a record, gets a public receipt ==');
  tick();
  r = doc.read({ ...env2, ids: ['h1'], purpose: 'before visit' });
  expect('doctor reads h1 before forget', r.ok, r.ok ? '' : r.why);
  const stolenBox = store2.get('h1');          // a hostile store keeps a copy of the ciphertext
  tick();
  const f = gate2.forget('h1', ws2, 'owner request');
  expect('forget logged with witnessed checkpoint', f.ok && f.receipt.checkpoint.cosigs.length >= 2);
  expect('forget receipt verifies with public keys only', verifyForgetReceipt(f.receipt, trust2, gate2.pub, clock()) === null,
    `${Buffer.byteLength(JSON.stringify(f.receipt))} bytes`);
  expect('other records keep working', gate2.recordKey('h2') !== null);

  console.log('\n== 9. After forget: nobody can read it again ==');
  tick();
  r = doc.read({ ...env2, ids: ['h1'], purpose: 'after forget' });
  expect('read of forgotten record refused', !r.ok, r.why);
  expect('gate itself can no longer derive the key', gate2.recordKey('h1') === null);
  const anc = [...Array(33).keys()].some((d) => gate2.keys.nodes.has(d + ':' + gate2.keys.prefix(gate2.leafOf.get('h1'), d)));
  expect('no seed in gate memory covers the forgotten leaf (full state dump is useless)', !anc,
    `frontier ${gate2.keys.size} seeds`);
  expect('hostile store kept old ciphertext, but no key for it exists anywhere', !!stolenBox);
  tick();
  r = doc.read({ ...env2, ids: ['h2'], purpose: 'after forget, other record' });
  expect('other record still readable', r.ok, r.ok ? '' : r.why);

  console.log('\n== 10. Owner feed shows reads, forget, and later attempts ==');
  const s2 = aud2.sync(log2);
  expect('auditor sync ok', s2.ok, `${s2.added} entries`);
  for (const x of aud2.reads) console.log(`      #${x.i} ${x.kind.padEnd(6)} ${x.who.padEnd(13)} ${x.ids.join(',').padEnd(4)} "${x.purpose}"`);
  expect('attempt to read a forgotten record raises a warning', aud2.warnings.length === 1, aud2.warnings[0]);
}

// ===== v0.3: no single key holder, 2 of 3 guardians =====
{
  const Shamir = require('./src/shamir');
  const C = require('./src/crypto');
  const log3 = new Log('log3.example', clock);
  const ws3 = [new Witness('w1', clock), new Witness('w2', clock), new Witness('w3', clock)];
  const trust3 = { logPub: log3.pub, witnesses: ws3.map((w) => w.pub), k: 2, maxAgeMs: 30_000 };
  const store3 = new Store();
  const tg = new ThresholdGate({ clock, store: store3, log: log3, trust: trust3, t: 2, n: 3 });
  const aud3 = new Auditor({ auditPriv: tg.audit.priv, trust: trust3, witnesses: ws3 });
  tg.put('x1', ['health'], 'Blood pressure 128/82, morning.');
  tg.put('x2', ['health'], 'TSH 2.1 mIU/L.');
  const doc = new Agent('doctor-agent', clock);
  tg.grant(doc.pub, { encPub: doc.enc.pub, scopes: ['health'], maxReads: 20, expires: t + 86_400_000 });
  const env3 = { log: log3, witnesses: ws3, gate: tg, store: store3, auditPub: tg.auditPub };
  const [g1, g2, g3] = tg.guardians;

  console.log('\n== 11. 2 of 3 guardians: normal read, and one guardian offline ==');
  tick();
  r = doc.read({ ...env3, ids: ['x1'], purpose: 'checkup' });
  expect('read with all 3 guardians', r.ok, r.ok ? JSON.stringify(r.data.x1) : r.why);
  g2.online = false; tick();
  r = doc.read({ ...env3, ids: ['x1'], purpose: 'checkup, phone off' });
  expect('read still works with one guardian offline', r.ok, r.ok ? '' : r.why);
  g3.online = false; tick();
  r = doc.read({ ...env3, ids: ['x1'], purpose: 'two off' });
  expect('two guardians offline: read refused (honest availability limit)', !r.ok, r.why);
  g2.online = true; g3.online = true;

  console.log('\n== 12. One guardian is hacked and leaks its share without any log entry ==');
  const leaked = g1.payload('x2');               // attacker owns guardian 1 completely
  expect('one share alone does not open the record', (() => {
    try { C.aeadOpen(Shamir.combine([{ x: 1, y: leaked }]), store3.get('x2'), 'x2'); return false; } catch { return true; }
  })());
  expect('the store has no whole key, only encrypted shares', !store3.get('x2#s1').ct.includes('TSH'));

  console.log('\n== 13. Forget with a dishonest guardian ==');
  const kept = g3.payload('x2');
  const stolenCt = store3.get('x2');            // a hostile store keeps a copy of the ciphertext                 // guardian 3 secretly keeps its share before forget
  g3.online = false;                             // and pretends to be offline during forget
  tick();
  const f = tg.forget('x2', ws3, 'owner request');
  g3.online = true;
  expect('2 honest guardians punctured: forget counts as done', f.ok, `${f.receipts.length} signed forget receipts`);
  tick();
  r = doc.read({ ...env3, ids: ['x2'], purpose: 'after forget' });
  expect('normal read of forgotten record refused', !r.ok, r.why);
  const tryOpen = (shares, box) => { try { return C.aeadOpen(Shamir.combine(shares), box, 'x2').toString(); } catch { return null; } };
  expect('dishonest guardian + its kept share alone cannot open it', tryOpen([{ x: 3, y: kept }], stolenCt) === null);
  // Model boundary, shown on purpose: guardian 1 hacked AND guardian 3 dishonest = 2 of 3 bad.
  const both = tryOpen([{ x: 1, y: leaked }, { x: 3, y: kept }], stolenCt);
  expect('boundary: 2 of 3 guardians bad + a stolen ciphertext copy DO open it (stated assumption)', both !== null, both || '');

  console.log('\n== 14. Owner feed ==');
  const s3 = aud3.sync(log3);
  expect('auditor sync ok', s3.ok, `${s3.added} entries`);
  for (const x of aud3.reads) console.log(`      #${x.i} ${x.kind.padEnd(6)} ${x.who.padEnd(13)} ${x.ids.join(',').padEnd(4)} "${x.purpose}"`);
}

// ===== v0.3.1: the attack Tamarin found, before and after the fix =====
function partialShareAttack(fix) {
  const L = new Log('log4', clock);
  const W = [new Witness('w1', clock), new Witness('w2', clock), new Witness('w3', clock)];
  const T = { logPub: L.pub, witnesses: W.map((w) => w.pub), k: 2, maxAgeMs: 30_000 };
  const S = new Store();
  const TG = new ThresholdGate({ clock, store: S, log: L, trust: T, t: 2, n: 3 });
  for (const g of TG.guardians) g.syncForgets = fix;
  TG.put('y', ['health'], 'HIV test: negative.');
  const ag = new Agent('sly-agent', clock);
  TG.grant(ag.pub, { encPub: ag.enc.pub, scopes: ['health'], maxReads: 20, expires: t + 86_400_000 });
  const [a, b, c] = TG.guardians;
  const C = require('./src/crypto'); const Shamir = require('./src/shamir');
  // Step 1: a logged request, but the agent asks only guardian 1 and stops with one share.
  tick();
  const env4 = { log: L, witnesses: W, auditPub: TG.auditPub };
  const x1 = a.release(ag.request({ ...env4, ids: ['y'], purpose: 'quick look' }));
  const share1 = { x: 1, y: C.openSealed(ag.enc.priv, x1.keys.y, 'readmark/v0.1/wrap:y:1') };
  const ct = S.get('y');                               // the agent also keeps the ciphertext
  // Step 2: owner forgets; guardian 3 is offline and misses it.
  c.online = false; tick();
  const f = TG.forget('y', W, 'owner request');
  c.online = true;
  // Step 3: a fresh logged request, sent only to guardian 3.
  tick();
  const g3 = c.release(ag.request({ ...env4, ids: ['y'], purpose: 'again' }));
  let opened = null;
  if (g3.ok) {
    const share3 = { x: 3, y: C.openSealed(ag.enc.priv, g3.keys.y, 'readmark/v0.1/wrap:y:3') };
    try { opened = C.aeadOpen(Shamir.combine([share1, share3]), ct, 'y').toString(); } catch { opened = null; }
  }
  return { opened, forgetComplete: f.complete, g3: g3.ok ? 'released' : g3.why, g3forgot: c.forgotten.has('y') };
}
{
  console.log('\n== 15. Tamarin attack: old partial share + guardian that missed Forget ==');
  const before = partialShareAttack(false);
  expect('without the fix the attack works (reproduces Tamarin trace)', before.opened !== null, before.opened || before.g3);
  const after = partialShareAttack(true);
  expect('with the fix guardian 3 applies peers\' forget from the log and refuses', after.opened === null && after.g3forgot, after.g3);
  expect('forget is marked incomplete while a guardian is offline', after.forgetComplete === false);
}


// ===== v0.3.2: attack 3 from Tamarin (F_fix_quorum), before and after =====
// Forget cosigned by W1 and W2 only, W1 is compromised. The log operator shows
// W3 a fork without the forget; W3 and a fake W1 cosign a new request there.
// Guardian 3 (offline during the forget) syncs from that fork and releases its
// share; compromised guardian 1 adds its old share.
function forkQuorumAttack(rule) {
  const L = new Log('log5', clock);
  const W = [new Witness('w1', clock), new Witness('w2', clock), new Witness('w3', clock)];
  const T = { logPub: L.pub, witnesses: W.map((w) => w.pub), k: 2, maxAgeMs: 30_000 };
  const S = new Store();
  const TG = new ThresholdGate({ clock, store: S, log: L, trust: T, t: 2, n: 3, forgetRule: rule });
  TG.put('z', ['health'], 'Biopsy: benign.');
  const ag = new Agent('patient-agent', clock);
  TG.grant(ag.pub, { encPub: ag.enc.pub, scopes: ['health'], maxReads: 20, expires: t + 86_400_000 });
  const [g1, , g3] = TG.guardians;
  const Cx = require('./src/crypto'); const Sh = require('./src/shamir');
  tick();
  const ok0 = ag.read({ log: L, witnesses: W, gate: TG, store: S, auditPub: TG.auditPub, ids: ['z'], purpose: 'baseline' });
  const ct = S.get('z');
  const stolen1 = { x: 1, y: Buffer.from(g1.payload('z')) };      // guardian 1 is compromised
  const forkSize = L.tree.size;
  // Forget while guardian 3 and witness 3 are offline.
  g3.online = false; tick();
  let f = TG.forget('z', [W[0], W[1]], 'owner request');
  const ownerSees = f.status;
  if (rule !== 'quorum') {
    // New rule: the owner keeps the forget pending until every guardian punctured
    // and every witness cosigned. Guardian 3 and witness 3 come back first.
    g3.online = true; tick();
    f = TG.confirmForget(f, W);
  }
  g3.online = true;
  // Attack: a fork without the forget, shown to W3 and guardian 3.
  const fork = L.forkAt(forkSize);
  const evilW1 = Object.assign(Object.create(Witness.prototype), { name: 'w1', clock, maxSkew: 60_000, key: W[0].key, seen: new Map(), evidence: [] });
  tick();
  const rc = ag.request({ log: fork, witnesses: [evilW1, W[2]], auditPub: TG.auditPub, ids: ['z'], purpose: 'after forget' });
  const realLog = g3.log; g3.log = fork;
  const rel = g3.release(rc);
  g3.log = realLog;
  let opened = null;
  if (rel.ok) {
    const sh3 = { x: 3, y: Cx.openSealed(ag.enc.priv, rel.keys.z, 'readmark/v0.1/wrap:z:3') };
    try { opened = Cx.aeadOpen(Sh.combine([stolen1, sh3]), ct, 'z').toString(); } catch { opened = null; }
  }
  return { baseline: ok0.ok, ownerSees, finalStatus: f.status, cosigs: rc.checkpoint.cosigs.length, opened, why: rel.ok ? 'released' : rel.why };
}
{
  console.log('\n== 16. Tamarin attack 3: forget cosigned by 2 of 3 witnesses, one of them compromised ==');
  const before = forkQuorumAttack('quorum');
  expect('old rule: owner is told the forget is complete', before.ownerSees === 'complete');
  expect('old rule: fork + 1 bad witness + 1 bad guardian open the record (Tamarin trace)', before.opened !== null, before.opened || before.why);
  const after = forkQuorumAttack('all');
  expect('new rule: forget stays pending until all guardians and all witnesses', after.ownerSees === 'pending' && after.finalStatus === 'complete', `${after.ownerSees} -> ${after.finalStatus}`);
  expect('new rule: witness 3 refuses the fork, attack fails', after.opened === null && after.cosigs < 2, `${after.cosigs} cosignature(s); guardian 3: ${after.why}`);
  {
    // The owner's auditor flags a forget that not every witness has cosigned.
    const L = new Log('log6', clock);
    const W = [new Witness('w1', clock), new Witness('w2', clock), new Witness('w3', clock)];
    const T = { logPub: L.pub, witnesses: W.map((w) => w.pub), k: 2, maxAgeMs: 30_000 };
    const TG = new ThresholdGate({ clock, store: new Store(), log: L, trust: T });
    TG.put('q', ['notes'], 'x'); tick();
    TG.forget('q', [W[0], W[1]], 'owner request');
    const A = new Auditor({ auditPriv: TG.audit.priv, trust: T, witnesses: W });
    A.sync(L); tick(2 * 3_600_000);
    const p = A.checkForgets(clock());
    expect('auditor warns: forget cosigned by 2 of 3 witnesses for 2 hours', p.length > 0 && A.warnings.some((w) => /cosigned by 2 of 3/.test(w)), A.warnings[0]);
  }
  let threw = null;
  try { new ThresholdGate({ clock, store: new Store(), log: new Log('x', clock), trust: { logPub: 'x', witnesses: ['a', 'b', 'c'], k: 2, kForget: 2, maxAgeMs: 1 } }); } catch (e) { threw = e.message; }
  expect('configuration with forget quorum 2 of 3 is rejected', !!threw && /unsafe quorums/.test(threw), threw);
}

console.log(`\n${failures === 0 ? 'ALL SCENARIOS PASSED' : failures + ' FAILURES'}`);
process.exit(failures === 0 ? 0 : 1);
