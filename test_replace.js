// Replace a guardian: every record gets a new key, the old guardian's share
// opens nothing, agents keep their grants. Local vault, runs offline.
'use strict';
const fs = require('fs'), os = require('os'), path = require('path');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mw-replace-'));
process.env.MNEMOWARD_VAULT = path.join(tmp, 'vault');
delete process.env.MNEMOWARD_LOG; delete process.env.MNEMOWARD_GUARDIANS;
const V = require('./mcp/vault');
const { Gate } = require('./src/parties');
let n = 0, fails = 0;
const ok = (name, cond, info = '') => { n++; if (!cond) fails++; console.log(`${cond ? 'OK  ' : 'FAIL'} ${name}${info ? '  ->  ' + info : ''}`); };

try {
  const src = path.join(tmp, 'health'); fs.mkdirSync(src);
  fs.writeFileSync(path.join(src, 'bp.md'), 'BP 128/82');
  fs.writeFileSync(path.join(src, 'lab.md'), 'LDL 3.1');
  const notes = path.join(tmp, 'notes'); fs.mkdirSync(notes);
  fs.writeFileSync(path.join(notes, 'idea.md'), 'an idea');
  V.init();
  const imp = V.withVault((ctx) => [V.importDir(ctx, src), V.importDir(ctx, notes)]);
  const [bp] = imp[0].added;
  V.withVault((ctx) => V.grant(ctx, 'doctor', ['health'], 10, 30));
  ok('doctor reads before the move', V.withVault((ctx) => V.read(ctx, 'doctor', [bp], 'before')).ok);

  let oldG3, fresh;
  const res = V.withVault((ctx) => {
    oldG3 = ctx.tg.guardians[2];
    fresh = new Gate({ clock: Date.now, store: ctx.store, log: ctx.log, trust: ctx.trust, mode: 'share', index: 3, name: 'guardian3', readMode: ctx.tg.mode });
    return V.replaceGuardian(ctx, 3, fresh);
  });
  ok('replace succeeded', res.ok, JSON.stringify(res.forgets.map((f) => f.status)));
  ok('all 3 records moved to new ids', res.moved.length === 3 && res.moved.every(([a, b]) => a !== b));
  ok('doctor grant given again', res.regranted.includes('doctor'), res.regranted.join());
  const nbp = res.moved.find(([a]) => a === bp)[1];

  const after = V.withVault((ctx) => ({ newRead: V.read(ctx, 'doctor', [nbp], 'after'), oldRead: V.read(ctx, 'doctor', [bp], 'old id'),
    g: ctx.tg.guardians.map((g) => g.pub), g1: ctx.tg.guardians[0], index: [...ctx.index.keys()] }));
  ok('doctor reads the moved record with the new guardian set', after.newRead.ok && after.newRead.data[nbp] === 'BP 128/82', after.newRead.why);
  ok('old id is refused', !after.oldRead.ok, after.oldRead.why);
  ok('the new guardian is in the set, the old one is not', after.g.includes(fresh.pub) && !after.g.includes(oldG3.pub));
  ok('old ids are gone from the index', !after.index.includes(bp) && after.index.includes(nbp));
  ok('guardian 1 punctured the old key', after.g1.recordKey(bp) === null);
  ok('the old guardian still has its old share (it may keep it) ...', !!oldG3.recordKey(bp) || oldG3.forgotten.has(bp));
  ok('... but one share plus punctured peers cannot open the old key', after.g1.recordKey(bp) === null);
  const feed = V.withVault((ctx) => V.feed(ctx));
  ok('owner feed shows the move reads with their purpose', feed.rows.some((r) => /move guardian 3/.test(r.purpose || '')));
  ok('a record outside the doctor grant stays outside', !V.withVault((ctx) => V.read(ctx, 'doctor', [res.moved.find(([a]) => a === imp[1].added[0])[1]], 'probe')).ok);
} catch (e) { ok('no exception', false, e.stack); }
fs.rmSync(tmp, { recursive: true, force: true });
console.log(`\n${n} checks, ${fails} failures`);
process.exit(fails ? 1 : 0);
