// Read latency against a live log, strict vs fast.
// Run: MNEMOWARD_LOG=https://mnemoward.org/log/dev MNEMOWARD_LOG_TOKEN=... node bench_remote.js [reads] [gapMs]
// Writes test entries (hashes and ciphertext only) to the log.
'use strict';
const { RemoteLog } = require('./src/remote');
const { Witness, Store, ThresholdGate, Agent, completeReceipt } = require('./src/parties');

const url = process.env.MNEMOWARD_LOG;
if (!url) { console.log('SKIP: set MNEMOWARD_LOG and MNEMOWARD_LOG_TOKEN'); process.exit(0); }
const N = Number(process.argv[2] || 5), GAP = Number(process.argv[3] || 12_000);
const clock = () => Date.now();
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

function run(mode) {
  const log = new RemoteLog({ url, token: process.env.MNEMOWARD_LOG_TOKEN, clock });
  log.fetchCheckpoint();
  const ws = ['b1', 'b2', 'b3'].map((n) => new Witness(n, clock).enableC2SP({ name: `bench.local/${n}`, logs: [{ origin: log.origin, vkey: log.vkey }] }));
  const trust = { origin: log.origin, logPub: log.pub, logVkey: log.vkey, witnessVkeys: ws.map((w) => w.vkey), k: 2, maxAgeMs: 30_000 };
  const store = new Store();
  const tg = new ThresholdGate({ clock, store, log, trust, t: 2, n: 3, mode });
  tg.put('bp', ['health'], 'bench record');
  const ag = new Agent('bench', clock);
  tg.grant(ag.pub, { encPub: ag.enc.pub, scopes: ['health'], maxReads: 1000, expires: clock() + 3_600_000 });
  const times = [];
  for (let i = 0; i < N; i++) {
    const t0 = Date.now();
    let rc = ag.request({ ids: ['bp'], purpose: 'latency bench', log, witnesses: ws, auditPub: tg.auditPub, mode });
    while (rc.pending) { sleep(Math.min(2000, Math.max(100, rc.readyAt - Date.now()))); rc = completeReceipt(rc, log, ws); }
    const r = ag.finish({ receipt: rc, ids: ['bp'], gate: tg, store });
    if (!r.ok) throw new Error(r.why);
    times.push(Date.now() - t0);
    if (i < N - 1) sleep(GAP);
  }
  times.sort((a, b) => a - b);
  const med = times[Math.floor(times.length / 2)];
  console.log(`${mode.padEnd(6)} reads=${N} gap=${GAP}ms  median ${med} ms  min ${times[0]}  max ${times[times.length - 1]}  [${times.join(', ')}]`);
}

run(process.argv[4] || 'strict');
if (!process.argv[4]) run('fast');
