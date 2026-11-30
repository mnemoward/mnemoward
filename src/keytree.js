// Puncturable key tree (GGM tree, Goldreich-Goldwasser-Micali 1986).
// Each record gets a leaf index. A node seed s has two children
// HMAC(s,"L") and HMAC(s,"R"). The Gate keeps a "frontier": a set of nodes
// whose subtrees cover every leaf that is still alive. To forget leaf i the
// Gate removes the node that covers i and keeps only the siblings along the
// path down to i. After that no stored seed can derive leaf i (that would
// mean inverting HMAC), while every other leaf still derives exactly the
// same key as before. Frontier size is at most (number of punctures) * depth.
'use strict';
const crypto = require('crypto');

const child = (seed, bit) => crypto.createHmac('sha256', seed).update(bit ? 'R' : 'L').digest();
const k = (d, p) => d + ':' + p;

class KeyTree {
  constructor(rootSeed, depth = 32) {
    if (depth > 48) throw new Error('depth > 48 not supported (float-safe index math)');
    this.depth = depth;
    this.nodes = new Map([[k(0, 0), Buffer.from(rootSeed)]]); // frontier
    this.punctured = 0;
  }
  get capacity() { return 2 ** this.depth; }
  prefix(leaf, d) { return Math.floor(leaf / 2 ** (this.depth - d)); }

  // Find the frontier node that covers this leaf, or null if punctured.
  cover(leaf) {
    for (let d = 0; d <= this.depth; d++) {
      const p = this.prefix(leaf, d);
      const s = this.nodes.get(k(d, p));
      if (s) return { d, p, s };
    }
    return null;
  }

  // 32-byte leaf seed, or null if this leaf was forgotten.
  leaf(leaf) {
    this.check(leaf);
    const c = this.cover(leaf);
    if (!c) return null;
    let s = c.s;
    for (let d = c.d; d < this.depth; d++) {
      const bit = this.prefix(leaf, d + 1) & 1;
      s = child(s, bit);
    }
    return s;
  }

  // Forget one leaf for good. Returns false if it was already gone.
  puncture(leaf) {
    this.check(leaf);
    const c = this.cover(leaf);
    if (!c) return false;
    this.nodes.delete(k(c.d, c.p));
    let s = c.s;
    for (let d = c.d; d < this.depth; d++) {
      const p = this.prefix(leaf, d + 1);
      const bit = p & 1;
      const sib = p ^ 1;
      this.nodes.set(k(d + 1, sib), child(s, bit ^ 1));
      const next = child(s, bit);
      s.fill(0); // best effort wipe of the parent seed in memory
      s = next;
    }
    s.fill(0);
    this.punctured++;
    return true;
  }

  check(leaf) {
    if (!Number.isInteger(leaf) || leaf < 0 || leaf >= this.capacity) throw new Error('bad leaf ' + leaf);
  }

  // Public commitment to the current frontier (hash of sorted node ids only,
  // never the seeds). Goes into forget receipts so the owner can see that the
  // Gate state changed exactly where it should.
  shape() {
    const ids = [...this.nodes.keys()].sort();
    return crypto.createHash('sha256').update(ids.join(',')).digest('base64url');
  }
  get size() { return this.nodes.size; }

  // Persistence: only the frontier is saved, never the punctured seeds.
  toJSON() {
    return { depth: this.depth, punctured: this.punctured,
      nodes: [...this.nodes].map(([id, s]) => [id, s.toString('base64url')]) };
  }
  static fromJSON(j) {
    const t = new KeyTree(Buffer.alloc(32), j.depth);
    t.nodes = new Map(j.nodes.map(([id, s]) => [id, Buffer.from(s, 'base64url')]));
    t.punctured = j.punctured;
    return t;
  }
}

module.exports = { KeyTree };
