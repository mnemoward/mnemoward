// C2SP compatibility tests: signed notes, checkpoints, cosignatures,
// tlog-witness add-checkpoint, official RFC 6962 Merkle vectors, batching.
// Run: node test_c2sp.js   (ML-DSA-44 cosignatures are tested under Bun or Node 24+)
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const N = require('./src/note');
const M = require('./src/merkle');
const { Log, Witness, Store, ThresholdGate, Agent, Auditor, verifyReceipt, verifyForgetReceipt, completeReceipt } = require('./src/parties');

let checks = 0, failures = 0;
function ok(label, cond, detail = '') {
  checks++;
  if (!cond) { failures++; console.log(`FAIL ${label}${detail ? '  ->  ' + detail : ''}`); }
}
const section = (s) => console.log('== ' + s);
const throws = (fn) => { try { fn(); return false; } catch { return true; } };

// ---------- 1. signed-note vectors ----------
section('signed note: reference vectors');
{
  // golang.org/x/mod/sumdb/note TestSign: byte-exact output.
  const s = N.NoteSigner.fromSkey('PRIVATE+KEY+PeterNeumann+c74f20a3+AYEKFALVFGyNhPJEMzD1QIDr+Y7hfZx09iUvxdXHKDFz');
  ok('Go skey -> expected vkey', s.vkey === 'PeterNeumann+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW');
  const text = "If you think cryptography is the answer to your problem,\nthen you don't know what your problem is.\n";
  const want = text + '\n\u2014 PeterNeumann x08go/ZJkuBS9UG/SffcvIAQxVBtiFupLLr8pAcElZInNIuGUgYN1FFYC2pZSNXgKvqfqdngotpRZb6KE6RyyBwJnAM=\n';
  ok('Go TestSign output is byte-identical', N.signNote(text, [s]) === want);
  ok('our note verifies with Go vkey', N.verifyNote(want, [s.vkey]).verifiedBy[0] === 'PeterNeumann');
  // C2SP signed-note spec example.
  const ex = 'This is an example message.\n\n\u2014 example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n';
  ok('C2SP spec example verifies', N.verifyNote(ex, ['example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k']).verifiedBy.length === 1);
  ok('tampered text rejected', throws(() => N.verifyNote(ex.replace('example', 'exempla'), ['example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k'])));
  ok('unknown keys only -> rejected', throws(() => N.verifyNote(ex, [s.vkey])));
  ok('vkey with wrong id rejected', throws(() => N.parseVkey('PeterNeumann+c74f20a4+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW')));
  ok('vkey with plus in name rejected', throws(() => N.parseVkey('a+b+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW')));
  ok('control chars rejected', throws(() => N.openNote('a\tb\n\n\u2014 x AAAAAAA=\n')));
}

// ---------- 2. checkpoint text ----------
section('checkpoint format');
{
  const root = crypto.randomBytes(32);
  const t = N.formatCheckpoint({ origin: 'mnemoward.org/log/dev', size: 42, root });
  ok('three lines, standard base64', t === `mnemoward.org/log/dev\n42\n${root.toString('base64')}\n`);
  const p = N.parseCheckpoint(t);
  ok('round trip', p.origin === 'mnemoward.org/log/dev' && p.size === 42 && p.root.equals(root));
  ok('leading zero size rejected', throws(() => N.parseCheckpoint(`o\n042\n${root.toString('base64')}\n`)));
  ok('base64url root rejected', throws(() => N.parseCheckpoint(`o\n1\n${Buffer.alloc(32, 0xfb).toString('base64url')}\n`)));
  ok('short root rejected', throws(() => N.parseCheckpoint(`o\n1\n${Buffer.alloc(31).toString('base64')}\n`)));
  ok('empty extension line rejected', throws(() => N.parseCheckpoint(`o\n1\n${root.toString('base64')}\n\n`)));
}

// ---------- 3. Merkle: official RFC 6962 vectors ----------
section('Merkle tree vs transparency-dev/merkle vectors');
{
  const leaves = ['', '00', '10', '2021', '3031', '40414243', '5051525354555657', '606162636465666768696a6b6c6d6e6f'].map((h) => Buffer.from(h, 'hex'));
  const roots = ['e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    '6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d',
    'fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125',
    'aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77',
    'd37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7',
    '4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4',
    '76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef',
    'ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c',
    '5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328'];
  const tree = new M.MerkleTree();
  ok('empty root', tree.root().toString('hex') === roots[0]);
  for (let n = 1; n <= 8; n++) {
    tree.append(leaves[n - 1]);
    ok(`root for ${n} leaves`, tree.root().toString('hex') === roots[n]);
  }
  // Our proofs for every (leaf, size) and (m, n) verify against the official roots.
  for (let n = 1; n <= 8; n++) {
    const R = Buffer.from(roots[n], 'hex');
    for (let i = 0; i < n; i++)
      ok(`inclusion ${i}/${n}`, M.verifyInclusion(i, n, M.leafHash(leaves[i]), tree.inclusionProof(i, n), R));
    for (let m = 1; m <= n; m++)
      ok(`consistency ${m}->${n}`, M.verifyConsistency(m, n, Buffer.from(roots[m], 'hex'), R, tree.consistencyProof(m, n)));
  }
  // Spot check exact proof bytes from transparency-dev/merkle reference tests.
  const P = (i, n) => tree.inclusionProof(i, n).map((h) => h.toString('hex'));
  ok('inclusion proof bytes leaf 5 of 8', P(5, 8).join() === ['bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b',
    'ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0', 'd37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7'].join());
  ok('consistency proof bytes 6 -> 8', tree.consistencyProof(6, 8).map((h) => h.toString('hex')).join() === ['0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a',
    'ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0', 'd37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7'].join());

  // The 196 JSON probes from transparency-dev/merkle testdata (happy paths and attacks).
  const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? walk(path.join(d, e.name)) : e.name.endsWith('.json') ? [path.join(d, e.name)] : []);
  const b = (s) => Buffer.from(s || '', 'base64');
  const base = path.join(__dirname, 'test/vectors/merkle');
  let n = 0;
  for (const f of walk(path.join(base, 'inclusion'))) {
    const v = JSON.parse(fs.readFileSync(f)); n++;
    ok('vector ' + path.relative(base, f), M.verifyInclusion(v.leafIdx, v.treeSize, b(v.leafHash), (v.proof || []).map(b), b(v.root)) === !v.wantErr);
  }
  for (const f of walk(path.join(base, 'consistency'))) {
    const v = JSON.parse(fs.readFileSync(f)); n++;
    ok('vector ' + path.relative(base, f), M.verifyConsistency(v.size1, v.size2, b(v.root1), b(v.root2), (v.proof || []).map(b)) === !v.wantErr);
  }
  ok('all official JSON vectors loaded', n === 196, String(n));
}

// ---------- 4. cosignatures ----------
section('cosignature/v1');
const mldsa = (() => { try { crypto.generateKeyPairSync('ml-dsa-44'); return true; } catch { return false; } })();
{
  const root = crypto.randomBytes(32);
  const text = N.formatCheckpoint({ origin: 'example.com/behind-the-sofa', size: 20852163, root });
  for (const alg of ['ed25519', ...(mldsa ? ['ml-dsa-44'] : [])]) {
    const c = N.Cosigner.generate('witness.example/w1', alg);
    const line = c.cosign(text, 1679315147);
    const sig = N.openNote(text + '\n' + line).sigs[0];
    const v = N.verifyCosignature(sig, c.vkey, text);
    ok(`${alg}: verifies, time recovered`, v.known && v.ok && v.time === 1679315147);
    ok(`${alg}: vkey type`, N.parseVkey(c.vkey).type === (alg === 'ed25519' ? 0x04 : 0x06));
    const other = N.formatCheckpoint({ origin: 'example.com/behind-the-sofa', size: 20852164, root });
    ok(`${alg}: other checkpoint fails`, !N.verifyCosignature(sig, c.vkey, other).ok);
    const forged = { ...sig, sig: Buffer.concat([Buffer.from([0, 0, 0, 0, 0x64, 0x18, 0x1c, 0xcc]), sig.sig.subarray(8)]) };
    ok(`${alg}: changed timestamp fails`, !N.verifyCosignature(forged, c.vkey, text).ok);
    ok(`${alg}: other key -> unknown`, !N.verifyCosignature(sig, N.Cosigner.generate('witness.example/w2', alg).vkey, text).known);
  }
  if (!mldsa) console.log('   (ML-DSA-44 cosignatures skipped: runtime has no ml-dsa-44, run with bun)');
  // Ed25519 message layout from c2sp.org/tlog-cosignature (example in the spec).
  const k = crypto.generateKeyPairSync('ed25519');
  const c = new N.Cosigner('w', 'ed25519', k.privateKey);
  const ex = 'example.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n';
  const raw = N.openNote(ex + '\n' + c.cosign(ex, 1679315147)).sigs[0].sig;
  const msg = 'cosignature/v1\ntime 1679315147\nexample.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n';
  ok('Ed25519 signs the exact spec message', crypto.verify(null, Buffer.from(msg), k.publicKey, raw.subarray(8)));
}

// ---------- 5. witness add-checkpoint ----------
section('tlog-witness add-checkpoint');
{
  let t = Date.parse('2026-11-30T10:00:00Z'); const clock = () => t;
  const origin = 'mnemoward.org/log/dev';
  const log = new Log('mnemoward', clock, { origin, minIntervalMs: 0 });
  const w = new Witness('w1', clock).enableC2SP({ name: 'witness.local/w1', logs: [{ origin, vkey: log.vkey }] });
  const note = (size) => N.signNote(N.formatCheckpoint({ origin, size, root: log.tree.root(size) }), [log.noteKey]);
  for (let i = 0; i < 5; i++) log.submit(Buffer.from('e' + i));
  let r = w.addCheckpoint(N.formatAddCheckpoint(0, [], note(3)));
  ok('200 for first checkpoint with old 0', r.status === 200 && r.body.startsWith('\u2014 witness.local/w1 '));
  ok('response is one cosignature line', r.body.split('\n').filter(Boolean).length === 1);
  r = w.addCheckpoint(N.formatAddCheckpoint(0, [], note(5)));
  ok('409 when old does not match', r.status === 409 && r.body === '3\n' && r.contentType === 'text/x.tlog.size');
  r = w.addCheckpoint(N.formatAddCheckpoint(3, [crypto.randomBytes(32)], note(5)));
  ok('422 for a bad consistency proof', r.status === 422);
  r = w.addCheckpoint(N.formatAddCheckpoint(3, log.tree.consistencyProof(3, 5), note(5)));
  ok('200 with a valid proof 3 -> 5', r.status === 200);
  r = w.addCheckpoint(N.formatAddCheckpoint(6, [], note(5)));
  ok('400 when old > size', r.status === 400);
  const other = new Log('x', clock, { origin: 'other.example/log' });
  r = w.addCheckpoint(N.formatAddCheckpoint(0, [], N.signNote(N.formatCheckpoint({ origin: 'other.example/log', size: 0, root: other.tree.root() }), [other.noteKey])));
  ok('404 for unknown origin', r.status === 404);
  const imposter = new N.NoteSigner(origin, crypto.generateKeyPairSync('ed25519').privateKey);
  r = w.addCheckpoint(N.formatAddCheckpoint(5, [], N.signNote(N.formatCheckpoint({ origin, size: 5, root: log.tree.root(5) }), [imposter])));
  ok('403 when no trusted log signature', r.status === 403);
  const bad = note(5).replace(/ (\S+)\n$/, (m, s) => ' ' + Buffer.from(Buffer.from(s, 'base64').map((x, i) => (i === 10 ? x ^ 1 : x))).toString('base64') + '\n');
  r = w.addCheckpoint(N.formatAddCheckpoint(5, [], bad));
  ok('403 when trusted signature is invalid', r.status === 403);
  // Equivocation: same size, different root, signed by the real log key.
  const ev0 = w.evidence.length;
  const fork = log.forkAt(4); fork.submit(Buffer.from('evil'));
  r = w.addCheckpoint(N.formatAddCheckpoint(5, [], N.signNote(N.formatCheckpoint({ origin, size: 5, root: fork.tree.root() }), [log.noteKey])));
  ok('422 and evidence for split view at same size', r.status === 422 && w.evidence.length === ev0 + 1);
  r = w.addCheckpoint(N.formatAddCheckpoint(0, [crypto.randomBytes(32)], note(5)));
  ok('409 before proof checks when old is stale', r.status === 409);
  const w2 = new Witness('w2', clock).enableC2SP({ name: 'witness.local/w2', logs: [{ origin, vkey: log.vkey }] });
  r = w2.addCheckpoint(N.formatAddCheckpoint(0, [crypto.randomBytes(32)], note(5)));
  ok('422 when old 0 carries a proof', r.status === 422);
  // Persistence of witness state.
  const w3 = Witness.fromJSON(JSON.parse(JSON.stringify(w)), clock);
  r = w3.addCheckpoint(N.formatAddCheckpoint(0, [], note(5)));
  ok('restored witness remembers size 5', r.status === 409 && r.body === '5\n' && w3.vkey === w.vkey);
}

// ---------- 6. end to end with C2SP checkpoints and batching ----------
section('end to end: threshold gate, C2SP witnesses, batching');
{
  let t = Date.parse('2026-11-30T10:00:00Z'); const clock = () => t; const tick = (ms) => { t += ms; };
  const origin = 'mnemoward.org/log/dev';
  const log = new Log('mnemoward', clock, { origin }); // minIntervalMs 10 000 by default
  const ws = ['w1', 'w2', 'w3'].map((n) => new Witness(n, clock).enableC2SP({ name: `witness.local/${n}`, logs: [{ origin, vkey: log.vkey }] }));
  const trust = { origin, logPub: log.pub, logVkey: log.vkey, witnessVkeys: ws.map((w) => w.vkey), k: 2, maxAgeMs: 30_000 };
  const store = new Store();
  const tg = new ThresholdGate({ clock, store, log, trust, t: 2, n: 3 });
  tg.put('bp', ['health'], 'Blood pressure 128/82.');
  tg.put('tsh', ['health'], 'TSH 2.1.');
  const doc = new Agent('doctor-ai', clock);
  tg.grant(doc.pub, { encPub: doc.enc.pub, scopes: ['health'], maxReads: 20, expires: t + 86_400_000 });
  const env = { log, witnesses: ws, gate: tg, store, auditPub: tg.auditPub };

  let r = doc.read({ ...env, ids: ['bp'], purpose: 'visit prep' });
  ok('first read publishes a checkpoint at once', r.ok && r.data.bp.startsWith('Blood'), r.why);
  ok('checkpoint is a C2SP note with 3 cosignatures', r.receipt.checkpoint.format === 'c2sp' && r.receipt.checkpoint.cosigs.length === 3);
  const lines = r.receipt.checkpoint.note.split('\n');
  ok('note starts with origin, size, root', lines[0] === origin && /^[1-9][0-9]*$/.test(lines[1]) && Buffer.from(lines[2], 'base64').length === 32);
  ok('receipt verifies with public keys only', verifyReceipt(r.receipt, trust, clock()) === null);
  const first = r.receipt;

  tick(2000);
  r = doc.read({ ...env, ids: ['tsh'], purpose: 'visit prep 2' });
  ok('second read within 10 s waits for the next checkpoint', !r.ok && r.pending && r.readyAt === t + 8000, r.why);
  ok('log did not publish a second checkpoint', log.lastCp.body.size === first.checkpoint.body.size);
  tick(8000);
  const done = completeReceipt(r.receipt, log, ws);
  ok('after 10 s the receipt completes', !done.pending && done.checkpoint.body.size > done.index);
  const fin = doc.finish({ receipt: done, ids: ['tsh'], gate: tg, store });
  ok('read succeeds on the batched checkpoint', fin.ok && fin.data.tsh === 'TSH 2.1.', fin.why);

  // Several requests share one checkpoint.
  tick(10_000);
  const a = doc.request({ ...env, ids: ['bp'], purpose: 'p1' });
  const b = doc.request({ ...env, ids: ['bp'], purpose: 'p2' });
  ok('request right after publish is pending, then two share one checkpoint', !a.pending && b.pending);
  tick(10_000);
  const b2 = completeReceipt(b, log, ws);
  const c = doc.request({ ...env, ids: ['bp'], purpose: 'p3' });
  ok('a new request is pending again until the interval passes', c.pending);
  ok('witnesses were asked only once per interval', ws.every((w) => w.c2sp.latest.get(origin).size === b2.checkpoint.body.size));

  // Freshness comes from cosignature time.
  tick(31_000);
  const stale = tg.release(b2);
  ok('checkpoint with cosignatures older than 30 s is refused', !stale.ok && /fresh witness cosignatures/.test(stale.why), stale.why);
  // Too few witnesses.
  const lonely = { ...trust, witnessVkeys: [ws[0].vkey] };
  ok('one witness is not enough', /only 1 of required 2/.test(require('./src/parties').verifyCheckpoint(b2.checkpoint, lonely, clock() - 31_000) || ''));
  // A forged cosignature from a trusted witness rejects the checkpoint.
  const cp = b2.checkpoint;
  const forgedNote = cp.note.replace(/(\u2014 witness\.local\/w1 )(\S+)/, (m, p, s) => p + Buffer.from(Buffer.from(s, 'base64').map((x, i) => (i === 20 ? x ^ 1 : x))).toString('base64'));
  ok('tampered cosignature rejects the checkpoint', /invalid cosignature/.test(require('./src/parties').verifyCheckpoint({ ...cp, note: forgedNote }, trust, clock() - 31_000) || ''));
  // Body must match the signed note.
  ok('body that does not match the note is refused', /does not match/.test(require('./src/parties').verifyCheckpoint({ ...cp, body: { ...cp.body, size: cp.body.size + 1 } }, trust, clock() - 31_000) || ''));

  // Forget with batching: keys die at once, receipts complete later.
  tick(1000);
  const f = tg.forget('bp', ws, 'owner request');
  ok('all guardians punctured at once, forget not yet witnessed', f.ok && f.status === 'guardians_done', f.status);
  const pend = f.receipts.filter((x) => x.pending).length;
  tick(10_000);
  const fr = f.receipts.map((x) => (x.pending ? completeReceipt(x, log, ws) : x));
  ok('forget receipts complete after the interval and verify', fr.every((x, i) => verifyForgetReceipt(x, trust, tg.guardians[i].pub, clock()) === null), `pending before: ${pend}`);
  ok('forget is complete once all witnesses cosigned it', tg.forgetResult('bp', fr).status === 'complete');
  r = doc.read({ ...env, ids: ['bp'], purpose: 'after forget' });
  const r2 = r.pending ? (tick(10_000), doc.finish({ receipt: completeReceipt(r.receipt, log, ws), ids: ['bp'], gate: tg, store })) : r;
  ok('forgotten record stays closed', !r2.ok && /forgotten/.test(r2.why), r2.why);

  // Auditor follows the witnesses' view of a C2SP log.
  const aud = new Auditor({ auditPriv: tg.audit.priv, trust, witnesses: ws });
  const s = aud.sync(log);
  ok('auditor syncs from witness heads', s.ok && aud.reads.some((x) => x.kind === 'forget') && aud.reads.some((x) => x.kind === 'read'), JSON.stringify(s));

  // 409 recovery: the log forgot what witnesses signed.
  log.witnessOld.clear();
  tick(10_000);
  log.submit(Buffer.from('probe'));
  const cp2 = log.checkpoint(ws);
  ok('log recovers from 409 and still gets 3 cosignatures', cp2.cosigs.length === 3);

  // Persistence of a C2SP log.
  const l2 = Log.fromJSON(JSON.parse(JSON.stringify(log)), clock);
  ok('restored log keeps origin, key and witness sizes', l2.vkey === log.vkey && l2.witnessOld.get('witness.local/w1') === log.tree.size && l2.tree.root().equals(log.tree.root()));
}

console.log(`\n${checks} checks, ${failures} failures`);
process.exit(failures ? 1 : 0);
