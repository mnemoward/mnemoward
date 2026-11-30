// Small benchmark: log append rate, proof sizes, full read cost. Single thread, a few seconds.
'use strict';
const { MerkleTree, leafHash, verifyInclusion } = require('./src/merkle');
const { Log, Witness, Store, Gate, Agent } = require('./src/parties');

const N = Number(process.argv[2] || 1_000_000);
let t0 = process.hrtime.bigint();
const tree = new MerkleTree();
const buf = Buffer.alloc(200, 7);
for (let i = 0; i < N; i++) { buf.writeUInt32BE(i, 0); tree.append(buf); }
const ms = (a) => Number(process.hrtime.bigint() - a) / 1e6;
const appendMs = ms(t0);
const root = tree.root();
const proof = tree.inclusionProof(12345 % N);
t0 = process.hrtime.bigint();
const reps = 10_000;
buf.writeUInt32BE(12345 % N, 0);
const lh = leafHash(buf);
for (let i = 0; i < reps; i++) verifyInclusion(12345 % N, N, lh, proof, root);
const verUs = (ms(t0) * 1000) / reps;
const cons = tree.consistencyProof(Math.floor(N / 3), N);
console.log(`log of ${N.toLocaleString()} entries: append ${(N / appendMs * 1000 | 0).toLocaleString()} entries/s`);
console.log(`inclusion proof: ${proof.length} hashes = ${proof.length * 32} bytes, verify ${verUs.toFixed(1)} us`);
console.log(`consistency proof (N/3 -> N): ${cons.length} hashes = ${cons.length * 32} bytes`);

// End-to-end reads (sign, seal audit copy, log, 2-of-3 cosign, gate checks, unwrap, decrypt)
let t = Date.now();
const clock = () => t;
const log = new Log('l', clock);
const ws = [new Witness('a', clock), new Witness('b', clock), new Witness('c', clock)];
const trust = { logPub: log.pub, witnesses: ws.map((w) => w.pub), k: 2, maxAgeMs: 30_000 };
const store = new Store();
const gate = new Gate({ clock, store, log, trust });
gate.put('r', ['x'], 'hello');
const ag = new Agent('a', clock);
gate.grant(ag.pub, { encPub: ag.enc.pub, scopes: ['x'], maxReads: 1e9, expires: t + 1e9 });
const R = 300;
t0 = process.hrtime.bigint();
let size = 0;
for (let i = 0; i < R; i++) {
  t += 1;
  const r = ag.read({ log, witnesses: ws, gate, store, auditPub: gate.auditPub, ids: ['r'], purpose: 'bench' });
  if (!r.ok) throw new Error(r.why);
  size = Buffer.byteLength(JSON.stringify(r.receipt));
}
console.log(`end-to-end read (all parties in one process): ${(ms(t0) / R).toFixed(2)} ms, receipt ${size} bytes (JSON, small log)`);
