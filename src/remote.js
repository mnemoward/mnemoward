// RemoteLog: the same synchronous interface as Log (submit, checkpointFor,
// inclusion, consistency, entry), backed by a public C2SP log served as
// tlog-tiles (c2sp.org/tlog-tiles), e.g. Tessera at https://mnemoward.org/log/dev.
//
// Writes go to POST <url>/add with a bearer token (only the vault may write).
// Reads use the public checkpoint, hash tiles and entry bundles, so anyone can
// rebuild every proof from static files. The log key never leaves the server;
// we only hold its vkey and check every checkpoint against it.
//
// HTTP is synchronous here (a short child process per request) because the
// protocol code is synchronous. Fine for a prototype, not for heavy load.
'use strict';
const { spawnSync } = require('child_process');
const C = require('./crypto');
const Note = require('./note');
const { MerkleTree, verifyConsistency, leafHash, sha } = require('./merkle');

// Logs we know out of band (trust anchors). The vkey must never be fetched
// from the log itself.
const KNOWN_LOGS = {
  'https://mnemoward.org/log/dev': 'mnemoward.org/log/dev+c8ef29ae+AbXhBnIL2KlmZp50+RePY+FkzfWk/X+P9SCUDxS06igZ',
};

// Child-process HTTP helper. MNEMOWARD_RESOLVE="host:ip,host2:ip2" pins DNS
// like curl --resolve (useful while a fresh domain is still negatively cached).
const FETCH = `
const chunks = []; process.stdin.on('data', (c) => chunks.push(c)); process.stdin.on('end', () => {
  const q = JSON.parse(Buffer.concat(chunks).toString());
  const u = new URL(q.url);
  const mod = require(u.protocol === 'https:' ? 'https' : 'http');
  const pin = q.resolve[u.hostname];
  const lookup = pin ? (h, o, cb) => (o && o.all ? cb(null, [{ address: pin, family: 4 }]) : cb(null, pin, 4)) : undefined;
  const body = q.body ? Buffer.from(q.body, 'base64') : null;
  const headers = { ...q.headers, ...(body ? { 'content-length': body.length } : {}) };
  const req = mod.request(u, { method: q.method, headers, lookup, timeout: q.timeout }, (res) => {
    const out = []; res.on('data', (c) => out.push(c));
    res.on('end', () => process.stdout.write(JSON.stringify({ status: res.statusCode, body: Buffer.concat(out).toString('base64') })));
  });
  req.on('timeout', () => req.destroy(new Error('timeout')));
  req.on('error', (e) => process.stdout.write(JSON.stringify({ error: String(e && e.message || e) })));
  if (body) req.write(body);
  req.end();
});`;

const RESOLVE = Object.fromEntries((process.env.MNEMOWARD_RESOLVE || '').split(',').filter(Boolean).map((p) => p.split(':')));

function httpSync(method, url, { headers = {}, body = null, timeout = 20_000 } = {}) {
  const input = JSON.stringify({ method, url, headers, body: body ? Buffer.from(body).toString('base64') : null, timeout, resolve: RESOLVE });
  const r = spawnSync(process.execPath, ['-e', FETCH], { input, maxBuffer: 64 << 20, timeout: timeout + 5000 });
  if (r.status !== 0 && !r.stdout.length) throw new Error('http helper failed: ' + (r.stderr || '').toString().slice(0, 200));
  const out = JSON.parse(r.stdout.toString());
  if (out.error) throw new Error(`${method} ${url}: ${out.error}`);
  return { status: out.status, body: Buffer.from(out.body, 'base64') };
}

// tlog-tiles index path: 1234067 -> x001/x234/067
function tilePath(n) {
  let s = String(n);
  while (s.length % 3) s = '0' + s;
  const parts = s.match(/.{3}/g);
  return parts.map((p, i) => (i < parts.length - 1 ? 'x' + p : p)).join('/');
}

class RemoteLog {
  constructor({ url, vkey, token = null, clock, pollMs = 2000 }) {
    this.url = url.replace(/\/+$/, '');
    this.vkey = vkey || KNOWN_LOGS[this.url];
    if (!this.vkey) throw new Error('no trusted vkey for ' + this.url);
    this.key = Note.parseVkey(this.vkey);
    this.origin = this.key.name;
    this.name = this.origin;
    this.token = token;
    this.clock = clock;
    this.pollMs = pollMs;
    this.witnessOld = new Map();
    this.lastCp = null; this.lastCpAt = -Infinity;
    this.head = null;            // latest verified remote checkpoint { size, root, note }
    this.tiles = new Map();      // "L/N" -> Buffer of 256*32 (full tiles only, immutable)
    this.partials = new Map();   // "L/N" -> { width, data } (latest partial seen)
    this.entries = new Map();    // index -> Buffer
  }
  get format() { return 'c2sp'; }
  get pub() { return this.vkey; }
  get remote() { return true; }

  get(path) { return httpSync('GET', this.url + '/' + path); }

  // ---- checkpoint ----
  fetchCheckpoint() {
    const r = this.get('checkpoint');
    if (r.status !== 200) throw new Error('checkpoint: HTTP ' + r.status);
    const note = r.body.toString();
    const v = Note.verifyNote(note, [this.vkey]);          // throws on a bad or missing log signature
    const cp = Note.parseCheckpoint(v.text);
    if (cp.origin !== this.origin) throw new Error('checkpoint origin mismatch: ' + cp.origin);
    if (this.head) {
      if (cp.size < this.head.size) throw new Error(`log rolled back: ${cp.size} < ${this.head.size}`);
      if (cp.size === this.head.size && !cp.root.equals(this.head.root)) throw new Error('log split view: same size, different root');
    }
    const prev = this.head;
    this.head = { size: cp.size, root: cp.root, note, text: v.text };
    // Our own consistency check against the last head we saw.
    if (prev && prev.size > 0 && prev.size < cp.size) {
      const proof = this.consistencyRaw(prev.size, cp.size);
      if (!verifyConsistency(prev.size, cp.size, prev.root, cp.root, proof)) throw new Error('log is not consistent with its previous checkpoint');
    }
    return this.head;
  }
  get size() { return this.head ? this.head.size : 0; }

  // ---- tiles ----
  tileWidth(level, n, size) {
    const count = Math.floor(size / 256 ** level);
    return Math.min(256, count - n * 256);
  }
  tile(level, n, need) {
    const k = level + '/' + n;
    if (this.tiles.has(k)) return this.tiles.get(k);
    const p = this.partials.get(k);
    if (p && p.width >= need) return p.data;
    for (let attempt = 0; attempt < 2; attempt++) {
      const w = this.tileWidth(level, n, this.size);
      if (w < need) { this.fetchCheckpoint(); continue; }
      const path = `tile/${level}/${tilePath(n)}` + (w < 256 ? `.p/${w}` : '');
      const r = this.get(path);
      if (r.status === 404 && attempt === 0) { this.fetchCheckpoint(); continue; }
      if (r.status !== 200) throw new Error(path + ': HTTP ' + r.status);
      if (r.body.length !== w * 32) throw new Error(path + ': bad tile length ' + r.body.length);
      if (w === 256) this.tiles.set(k, r.body); else this.partials.set(k, { width: w, data: r.body });
      return r.body;
    }
    throw new Error(`tile ${k} not available for width ${need}`);
  }
  // Hash of the complete subtree of 2^h leaves starting at leaf i*2^h.
  subtree(h, i) {
    const t = Math.floor(h / 8), base = 8 * t, span = 2 ** (h - base);
    const start = i * span, n = Math.floor(start / 256), off = start % 256;
    const data = this.tile(t, n, off + span);
    let hs = [];
    for (let j = 0; j < span; j++) hs.push(data.subarray((off + j) * 32, (off + j + 1) * 32));
    while (hs.length > 1) {
      const up = [];
      for (let j = 0; j < hs.length; j += 2) up.push(sha(Buffer.from([1]), hs[j], hs[j + 1]));
      hs = up;
    }
    return Buffer.from(hs[0]);
  }
  // MTH over leaves [start, end), built only from complete aligned subtrees.
  hash(start, end) {
    const n = end - start;
    if (n === 0) return sha(Buffer.alloc(0));
    if ((n & (n - 1)) === 0 && start % n === 0) return this.subtree(Math.log2(n), start / n);
    let k = 1; while (k * 2 < n) k *= 2;
    return sha(Buffer.from([1]), this.hash(start, start + k), this.hash(start + k, end));
  }
  ensureSize(size) {
    if (size > this.size) this.fetchCheckpoint();
    if (size > this.size) throw new Error('log cannot prove size ' + size);
  }
  root(size) { this.ensureSize(size); return this.hash(0, size); }
  inclusionRaw(index, size) { this.ensureSize(size); return MerkleTree.prototype.inclusionProof.call(this, index, size); }
  consistencyRaw(m, n) { this.ensureSize(n); return MerkleTree.prototype.consistencyProof.call(this, m, n); }
  inclusion(index, size) { return this.inclusionRaw(index, size).map(C.b64); }
  consistency(m, n) { return this.consistencyRaw(m, n).map(C.b64); }

  // ---- entries (tlog-tiles entry bundles: uint16 big-endian length + data) ----
  entry(i) {
    if (this.entries.has(i)) return this.entries.get(i);
    if (i >= this.size) this.fetchCheckpoint();
    if (i >= this.size) return undefined;
    const n = Math.floor(i / 256);
    const w = Math.min(256, this.size - n * 256);
    const path = `tile/entries/${tilePath(n)}` + (w < 256 ? `.p/${w}` : '');
    let r = this.get(path);
    if (r.status === 404) { this.fetchCheckpoint(); return this.entry(i); }
    if (r.status !== 200) throw new Error(path + ': HTTP ' + r.status);
    const hashes = this.tile(0, n, w);
    let off = 0;
    for (let j = 0; j < w; j++) {
      const len = r.body.readUInt16BE(off); off += 2;
      const data = Buffer.from(r.body.subarray(off, off + len)); off += len;
      // Keep an entry only if its leaf hash matches the hash tile.
      if (!leafHash(data).equals(hashes.subarray(j * 32, (j + 1) * 32))) throw new Error(`entry ${n * 256 + j} does not match its leaf hash`);
      this.entries.set(n * 256 + j, data);
    }
    return this.entries.get(i);
  }

  // ---- writes ----
  submit(entryBytes) {
    if (!this.token) throw new Error('no write token for ' + this.url);
    const r = httpSync('POST', this.url + '/add', { headers: { Authorization: 'Bearer ' + this.token }, body: Buffer.from(entryBytes) });
    const text = r.body.toString().trim();
    if (r.status !== 200 || !/^[0-9]+$/.test(text)) throw new Error('add failed: HTTP ' + r.status + ' ' + text.slice(0, 100));
    const index = Number(text);
    this.entries.set(index, Buffer.from(entryBytes));
    return index;
  }

  // ---- witnessing ----
  // Take the latest remote checkpoint and run add-checkpoint against each
  // witness (old size + consistency proof from tiles, retry once on 409).
  checkpoint(witnesses) {
    const head = this.fetchCheckpoint();
    const cosigs = [];
    for (const w of witnesses) {
      if (!w.addCheckpoint) continue;
      let old = this.witnessOld.get(w.c2sp?.name) || 0;
      for (let attempt = 0; attempt < 2; attempt++) {
        if (old > head.size) break;
        const proof = old > 0 && old < head.size ? this.consistencyRaw(old, head.size) : [];
        const res = w.addCheckpoint(Note.formatAddCheckpoint(old, proof, head.note));
        if (res.status === 409) { old = Number(String(res.body).trim()); continue; }
        if (res.status === 200) {
          this.witnessOld.set(w.c2sp.name, head.size);
          cosigs.push(...res.body.split('\n').filter(Boolean).map((l) => l + '\n'));
        }
        break;
      }
    }
    const cp = { format: 'c2sp', note: head.note + cosigs.join(''), cosigs,
      body: { origin: this.origin, size: head.size, root: C.b64(head.root) } };
    this.lastCp = cp; this.lastCpAt = this.clock();
    return cp;
  }
  // Batching lives on the server (Tessera publishes a checkpoint every 10 s).
  checkpointFor(index, witnesses) {
    if (this.lastCp && this.lastCp.body.size > index) return this.lastCp;
    const head = this.fetchCheckpoint();
    if (head.size > index) return this.checkpoint(witnesses);
    return { pending: true, readyAt: this.clock() + this.pollMs };
  }

  toJSON() {
    return { remote: true, url: this.url, vkey: this.vkey, witnessOld: [...this.witnessOld],
      lastCp: this.lastCp, lastCpAt: this.lastCpAt,
      head: this.head ? { size: this.head.size, root: C.b64(this.head.root), note: this.head.note } : null,
      entries: [...this.entries].map(([i, e]) => [i, C.b64(e)]),
      tiles: [...this.tiles].map(([k, b]) => [k, b.toString('base64')]) };
  }
  static fromJSON(j, clock, token = null) {
    const l = new RemoteLog({ url: j.url, vkey: j.vkey, token, clock });
    l.witnessOld = new Map(j.witnessOld || []);
    l.lastCp = j.lastCp || null; l.lastCpAt = j.lastCpAt ?? -Infinity;
    if (j.head) l.head = { size: j.head.size, root: C.unb64(j.head.root), note: j.head.note };
    for (const [i, e] of j.entries || []) l.entries.set(i, C.unb64(e));
    for (const [k, b] of j.tiles || []) l.tiles.set(k, Buffer.from(b, 'base64'));
    return l;
  }
}

module.exports = { RemoteLog, KNOWN_LOGS, httpSync, tilePath };
