// Merkle tree per RFC 9162 (Certificate Transparency v2), section 2.1.
// leaf hash = SHA-256(0x00 || data), node hash = SHA-256(0x01 || left || right).
'use strict';
const crypto = require('crypto');

const sha = (...bufs) => crypto.createHash('sha256').update(Buffer.concat(bufs)).digest();
const leafHash = (data) => sha(Buffer.from([0]), data);
const nodeHash = (l, r) => sha(Buffer.from([1]), l, r);
const EMPTY = sha(Buffer.alloc(0));

// largest power of two strictly smaller than n (n >= 2)
function splitPoint(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

class MerkleTree {
  constructor() {
    this.levels = [[]]; // levels[h][i] = hash of complete aligned subtree of 2^h leaves
  }
  get size() { return this.levels[0].length; }

  append(data) {
    let h = leafHash(data);
    this.levels[0].push(h);
    let idx = this.levels[0].length - 1;
    let lvl = 0;
    while (idx % 2 === 1) { // completed a pair
      const left = this.levels[lvl][idx - 1];
      h = nodeHash(left, h);
      lvl += 1;
      idx = (idx - 1) / 2;
      if (!this.levels[lvl]) this.levels[lvl] = [];
      this.levels[lvl][idx] = h;
    }
    return this.levels[0].length - 1;
  }

  // MTH over leaves [start, end)
  hash(start, end) {
    const n = end - start;
    if (n === 0) return EMPTY;
    if ((n & (n - 1)) === 0 && start % n === 0) {
      const h = Math.log2(n);
      const v = this.levels[h] && this.levels[h][start / n];
      if (v) return v;
    }
    if (n === 1) return this.levels[0][start];
    const k = splitPoint(n);
    return nodeHash(this.hash(start, start + k), this.hash(start + k, end));
  }

  root(size = this.size) { return this.hash(0, size); }

  // RFC 9162 2.1.3.1 PATH(m, D[n])
  inclusionProof(m, size = this.size) {
    const path = (m, start, end) => {
      const n = end - start;
      if (n <= 1) return [];
      const k = splitPoint(n);
      if (m < k) return [...path(m, start, start + k), this.hash(start + k, end)];
      return [...path(m - k, start + k, end), this.hash(start, start + k)];
    };
    if (m >= size) throw new Error('index out of range');
    return path(m, 0, size);
  }

  // RFC 9162 2.1.4.1 PROOF(m, D[n])
  consistencyProof(m, n = this.size) {
    if (m < 1 || m > n) throw new Error('bad sizes');
    const sub = (m, start, end, b) => {
      const n = end - start;
      if (m === n) return b ? [] : [this.hash(start, end)];
      const k = splitPoint(n);
      if (m <= k) return [...sub(m, start, start + k, b), this.hash(start + k, end)];
      return [...sub(m - k, start + k, end, false), this.hash(start, start + k)];
    };
    return sub(m, 0, n, true);
  }
}

// RFC 9162 2.1.3.2
// Hash sizes are checked first (official vectors at test/vectors/merkle
// include an empty leaf hash plus empty root that must be rejected).
const is32 = (h) => Buffer.isBuffer(h) && h.length === 32;
function verifyInclusion(leafIndex, treeSize, leafHashValue, path, root) {
  if (leafIndex >= treeSize) return false;
  if (!is32(leafHashValue) || !is32(root) || !path.every(is32)) return false;
  let fn = leafIndex, sn = treeSize - 1, r = leafHashValue;
  for (const p of path) {
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      r = nodeHash(p, r);
      if ((fn & 1) === 0) {
        while ((fn & 1) === 0 && fn !== 0) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); }
      }
    } else {
      r = nodeHash(r, p);
    }
    fn = Math.floor(fn / 2); sn = Math.floor(sn / 2);
  }
  return sn === 0 && r.equals(root);
}

// RFC 9162 2.1.4.2
function verifyConsistency(first, second, firstRoot, secondRoot, path) {
  // As in transparency-dev/merkle: a proof from the empty tree is meaningless,
  // and equal sizes need an empty proof and byte-identical roots.
  if (first === 0) return false;
  if (first === second) return path.length === 0 && firstRoot.equals(secondRoot);
  if (!is32(firstRoot) || !is32(secondRoot) || !path.every(is32)) return false;
  if (first < 1 || first > second) return false;
  if (path.length === 0) return false;
  let c = path.slice();
  if ((first & (first - 1)) === 0) c = [firstRoot, ...c];
  let fn = first - 1, sn = second - 1;
  while ((fn & 1) === 1) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); }
  let fr = c[0], sr = c[0];
  for (const x of c.slice(1)) {
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      fr = nodeHash(x, fr); sr = nodeHash(x, sr);
      if ((fn & 1) === 0) {
        while ((fn & 1) === 0 && fn !== 0) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); }
      }
    } else {
      sr = nodeHash(sr, x);
    }
    fn = Math.floor(fn / 2); sn = Math.floor(sn / 2);
  }
  return sn === 0 && fr.equals(firstRoot) && sr.equals(secondRoot);
}

module.exports = { MerkleTree, leafHash, nodeHash, verifyInclusion, verifyConsistency, sha };
