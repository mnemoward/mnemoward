// Puncturable key tree: every live leaf keeps its key, forgotten leaves have
// no ancestor left in the frontier, frontier stays small.
'use strict';
const crypto = require('crypto');
const { KeyTree } = require('./src/keytree');

let checks = 0, bad = 0;
const ok = (c, msg) => { checks++; if (!c) { bad++; console.log('FAIL', msg); } };

function hasAncestor(tree, leaf) {
  for (let d = 0; d <= tree.depth; d++) if (tree.nodes.has(d + ':' + tree.prefix(leaf, d))) return true;
  return false;
}

// 1. Exhaustive on a small tree: depth 6 = 64 leaves, puncture in random order.
for (let trial = 0; trial < 50; trial++) {
  const seed = crypto.randomBytes(32);
  const t = new KeyTree(seed, 6), ref = new KeyTree(seed, 6);
  const keys = Array.from({ length: 64 }, (_, i) => ref.leaf(i).toString('hex'));
  const order = [...Array(64).keys()].sort(() => Math.random() - 0.5);
  const gone = new Set();
  for (const x of order) {
    ok(t.puncture(x), 'puncture ' + x);
    ok(!t.puncture(x), 'second puncture is a no-op ' + x);
    gone.add(x);
    for (let i = 0; i < 64; i++) {
      if (gone.has(i)) { ok(t.leaf(i) === null && !hasAncestor(t, i), `leaf ${i} forgotten`); }
      else ok(t.leaf(i).toString('hex') === keys[i], `leaf ${i} unchanged`);
    }
    ok(t.size <= gone.size * 6, 'frontier bound');
  }
  ok(t.size === 0, 'all forgotten -> empty frontier');
}

// 2. Real depth 32, 5000 records, forget 1000 of them.
const seed = crypto.randomBytes(32);
const t = new KeyTree(seed, 32);
const N = 5000;
const keys = Array.from({ length: N }, (_, i) => t.leaf(i).toString('hex'));
const gone = new Set();
while (gone.size < 1000) gone.add(Math.floor(Math.random() * N));
let t0 = process.hrtime.bigint();
for (const x of gone) t.puncture(x);
const punctUs = Number(process.hrtime.bigint() - t0) / 1e3 / gone.size;
t0 = process.hrtime.bigint();
for (let i = 0; i < N; i++) {
  const k = t.leaf(i);
  if (gone.has(i)) ok(k === null && !hasAncestor(t, i), 'd32 forgotten ' + i);
  else ok(k.toString('hex') === keys[i], 'd32 unchanged ' + i);
}
const deriveUs = Number(process.hrtime.bigint() - t0) / 1e3 / N;
ok(t.size <= gone.size * 32, 'd32 frontier bound');
console.log(`depth 32: ${gone.size} of ${N} forgotten, frontier ${t.size} seeds = ${(t.size * 32 / 1024).toFixed(1)} KB, puncture ${punctUs.toFixed(1)} us, derive ${deriveUs.toFixed(1)} us`);
console.log(`${checks} checks, ${bad} failures`);
process.exit(bad ? 1 : 0);
