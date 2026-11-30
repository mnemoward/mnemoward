// Merkle proofs vs a naive RFC 9162 implementation, plus negative tests.
'use strict';
const { MerkleTree, leafHash, nodeHash, verifyInclusion, verifyConsistency, sha } = require('./src/merkle');

function naiveMTH(leaves) {
  if (leaves.length === 0) return sha(Buffer.alloc(0));
  if (leaves.length === 1) return leafHash(leaves[0]);
  let k = 1; while (k * 2 < leaves.length) k *= 2;
  return nodeHash(naiveMTH(leaves.slice(0, k)), naiveMTH(leaves.slice(k)));
}

let checks = 0, bad = 0;
const ok = (c, msg) => { checks++; if (!c) { bad++; console.log('FAIL', msg); } };
const N = 70;
const leaves = Array.from({ length: N }, (_, i) => Buffer.from('leaf-' + i));
const t = new MerkleTree();
for (const l of leaves) t.append(l);

for (let n = 1; n <= N; n++) {
  const root = t.root(n);
  ok(root.equals(naiveMTH(leaves.slice(0, n))), `root n=${n}`);
  for (let m = 0; m < n; m++) {
    const p = t.inclusionProof(m, n);
    ok(verifyInclusion(m, n, leafHash(leaves[m]), p, root), `incl m=${m} n=${n}`);
    ok(!verifyInclusion(m, n, leafHash(Buffer.from('x')), p, root), `incl neg m=${m} n=${n}`);
    if (p.length) ok(!verifyInclusion((m + 1) % n, n, leafHash(leaves[m]), p, root) || n === 1, `incl wrong idx m=${m} n=${n}`);
  }
  for (let m = 1; m <= n; m++) {
    const p = t.consistencyProof(m, n);
    ok(verifyConsistency(m, n, t.root(m), root, p), `cons m=${m} n=${n}`);
    if (m < n) ok(!verifyConsistency(m, n, sha(Buffer.from('evil')), root, p), `cons neg m=${m} n=${n}`);
  }
}
console.log(`${checks} checks, ${bad} failures`);
process.exit(bad ? 1 : 0);
