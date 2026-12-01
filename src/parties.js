// Mnemoward reference parties (v0.3): Log, Witness, Store, Gate, Agent, Auditor.
// Everything runs in one process; "network" is a method call. No party trusts
// the data it receives: every proof is checked.
'use strict';
const crypto = require('crypto');
const { MerkleTree, leafHash, verifyInclusion, verifyConsistency, sha, } = require('./merkle');
const C = require('./crypto');
const { KeyTree } = require('./keytree');
const Shamir = require('./shamir');
const Note = require('./note');
// Witness key id (like C2SP key hashes): cosignatures name the key by hash, not by the full key.
const keyId = (pub) => C.b64(sha(Buffer.from(pub))).slice(0, 16);

const INFO_AUDIT = 'readmark/v0.1/audit';
const INFO_WRAP = 'readmark/v0.1/wrap';
const INFO_FORGET = 'readmark/v0.2/forget';

// ---------- Log (untrusted operator, append-only Merkle log) ----------
// Two checkpoint formats:
//  - 'json' (v0.1-v0.3): signed JSON head, one checkpoint per request.
//  - 'c2sp' (opts.origin set): C2SP signed-note checkpoint signed with an
//    Ed25519 note key, cosigned through the tlog-witness add-checkpoint
//    protocol, published at most once per minIntervalMs (default 10 s).
//    Freshness comes from the witnesses' cosignature timestamps.
class Log {
  constructor(name, clock, opts = {}) {
    this.name = name;
    this.clock = clock;
    this.key = C.signer();
    this.tree = new MerkleTree();
    this.entries = [];
    this.origin = opts.origin || null;
    this.noteKey = this.origin ? Note.NoteSigner.generate(this.origin) : null;
    this.minIntervalMs = opts.minIntervalMs ?? (this.origin ? 10_000 : 0);
    this.witnessOld = new Map(); // witness name -> size it last cosigned (c2sp)
    this.lastCp = null; this.lastCpAt = -Infinity;
  }
  get format() { return this.origin ? 'c2sp' : 'json'; }
  get vkey() { return this.noteKey ? this.noteKey.vkey : null; }
  get pub() { return this.key.pub; }
  submit(entryBytes) { this.entries.push(entryBytes); return this.tree.append(entryBytes); }
  head() {
    const body = { v: 'rm0.1', log: this.pub, size: this.tree.size, root: C.b64(this.tree.root()), ts: this.clock() };
    return { body, sig: this.key.sign(body) };
  }
  // Ask witnesses to cosign the current head. Returns a checkpoint.
  checkpoint(witnesses) {
    if (this.origin) return this.c2spCheckpoint(witnesses);
    const h = this.head();
    const cosigs = [];
    for (const w of witnesses) {
      const r = w.cosign(h, this);
      if (r.ok) cosigs.push(r.cosig);
    }
    return { ...h, cosigs };
  }
  // C2SP: sign the checkpoint note, then run add-checkpoint against each
  // witness (old size + RFC 6962 consistency proof), retrying once on 409.
  c2spCheckpoint(witnesses) {
    const size = this.tree.size, root = this.tree.root();
    const text = Note.formatCheckpoint({ origin: this.origin, size, root });
    const note = Note.signNote(text, [this.noteKey]);
    const cosigs = [];
    for (const w of witnesses) {
      if (!w.addCheckpoint) continue;
      let old = this.witnessOld.get(w.c2sp?.name) || 0;
      for (let attempt = 0; attempt < 2; attempt++) {
        if (old > size) break;
        const proof = old > 0 && old < size ? this.tree.consistencyProof(old, size) : [];
        const res = w.addCheckpoint(Note.formatAddCheckpoint(old, proof, note));
        if (res.status === 409) { old = Number(res.body.trim()); continue; }
        if (res.status === 200) {
          this.witnessOld.set(w.c2sp.name, size);
          cosigs.push(...res.body.split('\n').filter(Boolean).map((l) => l + '\n'));
        }
        break;
      }
    }
    const cp = { format: 'c2sp', note: note + cosigs.join(''), cosigs,
      body: { origin: this.origin, size, root: C.b64(root) } };
    this.lastCp = cp; this.lastCpAt = this.clock();
    return cp;
  }
  // Batching: reuse the last checkpoint if it already covers entry `index`;
  // otherwise publish a new one, but not more often than minIntervalMs.
  // Returns a checkpoint, or { pending: true, readyAt } if the caller must wait.
  checkpointFor(index, witnesses) {
    if (this.lastCp && this.lastCp.body.size > index) return this.lastCp;
    const now = this.clock();
    if (now - this.lastCpAt < this.minIntervalMs) return { pending: true, readyAt: this.lastCpAt + this.minIntervalMs };
    return this.checkpoint(witnesses);
  }
  // Fast mode: a checkpoint signed by the log alone, published at once, with
  // no witness cosignatures. Witnesses cosign later on the normal cadence.
  logCheckpointFor(index) {
    if (index >= this.tree.size) return { pending: true, readyAt: this.clock() + 250 };
    if (!this.origin) return { ...this.head(), cosigs: [], logOnly: true };
    const size = this.tree.size, root = this.tree.root();
    const note = Note.signNote(Note.formatCheckpoint({ origin: this.origin, size, root }), [this.noteKey]);
    return { format: 'c2sp', note, cosigs: [], logOnly: true, body: { origin: this.origin, size, root: C.b64(root) } };
  }
  inclusion(index, size) {
    if (size > this.tree.size) throw new Error('log cannot prove size ' + size);
    return this.tree.inclusionProof(index, size).map(C.b64);
  }
  consistency(m, n) {
    if (n > this.tree.size) throw new Error('log cannot prove size ' + n);
    return this.tree.consistencyProof(m, n).map(C.b64);
  }
  entry(i) { return this.entries[i]; }
  toJSON() {
    const j = { name: this.name, key: this.key, entries: this.entries.map((e) => C.b64(e)) };
    if (this.origin) Object.assign(j, { origin: this.origin, noteKey: this.noteKey, minIntervalMs: this.minIntervalMs,
      witnessOld: [...this.witnessOld], lastCp: this.lastCp, lastCpAt: this.lastCpAt });
    return j;
  }
  static fromJSON(j, clock) {
    const l = new Log(j.name, clock, j.origin ? { origin: j.origin, minIntervalMs: j.minIntervalMs } : {});
    l.key = C.signerFromJSON(j.key);
    if (j.origin) {
      l.noteKey = Note.NoteSigner.fromJSON(j.noteKey);
      l.witnessOld = new Map(j.witnessOld || []);
      l.lastCp = j.lastCp || null; l.lastCpAt = j.lastCpAt ?? -Infinity;
    }
    for (const e of j.entries) l.submit(C.unb64(e));
    return l;
  }
  // Test helper: a malicious operator makes a second, diverging copy of the log
  // that shares the same signing key (a "split view").
  forkAt(size) {
    const f = new Log(this.name + '-fork', this.clock);
    f.key = this.key;
    for (let i = 0; i < size; i++) f.submit(this.entries[i]);
    return f;
  }
}

// ---------- Witness (independent, keeps one linear view per log) ----------
class Witness {
  constructor(name, clock, maxSkewMs = 60_000) {
    this.name = name; this.clock = clock; this.maxSkew = maxSkewMs;
    this.key = C.signer();
    this.seen = new Map(); // logPub -> signed head
    this.evidence = [];    // proofs of log misbehavior
  }
  get pub() { return this.key.pub; }
  cosign(signedHead, logApi) {
    const { body, sig } = signedHead;
    if (!C.verifySig(body.log, body, sig)) return { ok: false, why: 'bad log signature' };
    if (Math.abs(this.clock() - body.ts) > this.maxSkew) return { ok: false, why: 'stale head' };
    const last = this.seen.get(body.log);
    if (last) {
      const lb = last.body;
      if (body.size < lb.size) return { ok: false, why: 'rollback' };
      if (body.size === lb.size && body.root !== lb.root) {
        this.evidence.push({ a: last, b: signedHead });
        return { ok: false, why: 'EQUIVOCATION: two signed heads, same size, different roots' };
      }
      if (body.size > lb.size) {
        let proof = [];
        try { proof = logApi.consistency(lb.size, body.size).map(C.unb64); } catch { /* fall through */ }
        if (!verifyConsistency(lb.size, body.size, C.unb64(lb.root), C.unb64(body.root), proof)) {
          this.evidence.push({ a: last, b: signedHead });
          return { ok: false, why: 'EQUIVOCATION: new head does not extend old one' };
        }
      }
    }
    this.seen.set(body.log, signedHead);
    const cbody = { v: 'rm0.1/cosig', log: body.log, size: body.size, root: body.root, ts: body.ts };
    return { ok: true, cosig: { w: keyId(this.pub), sig: this.key.sign(cbody) } };
  }
  // Latest head this witness signed for a log, by JSON log key or C2SP origin.
  latest(logKey) {
    const j = this.seen.get(logKey);
    if (j) return j;
    const c = this.c2sp && this.c2sp.latest.get(logKey);
    return c ? { body: { origin: logKey, size: c.size, root: c.root } } : undefined;
  }

  // ---- C2SP mode (c2sp.org/tlog-witness), optional, next to the JSON mode ----
  // name: cosigner name, e.g. 'mnemoward.local/w1'. logs: [{ origin, vkey }].
  enableC2SP({ name, logs = [], alg = 'ed25519' }) {
    this.c2sp = { name, cosigner: Note.Cosigner.generate(name, alg), logs: new Map(), latest: new Map() };
    for (const l of logs) this.trustLog(l.origin, l.vkey);
    return this;
  }
  trustLog(origin, vkey) { this.c2sp.logs.set(origin, Note.parseVkey(vkey)); }
  get vkey() { return this.c2sp ? this.c2sp.cosigner.vkey : null; }
  // POST <prefix>/add-checkpoint. Returns { status, body, contentType }.
  addCheckpoint(reqBody) {
    const r = (status, body = '', contentType = 'text/plain') => ({ status, body, contentType });
    if (!this.c2sp) return r(404, 'c2sp mode off\n');
    let req, note, cp;
    try { req = Note.parseAddCheckpoint(reqBody); note = Note.openNote(req.note); cp = Note.parseCheckpoint(note.text); }
    catch (e) { return r(400, e.message + '\n'); }
    const logKey = this.c2sp.logs.get(cp.origin);
    if (!logKey) return r(404, 'unknown origin\n');
    let signed = false;
    for (const sg of note.sigs) {
      if (sg.name !== logKey.name || !sg.id.equals(logKey.id)) continue;
      if (!crypto.verify(null, Buffer.from(note.text), Note.edPubFromRaw(logKey.pub), sg.sig)) return r(403, 'bad log signature\n');
      signed = true;
    }
    if (!signed) return r(403, 'no signature from a trusted log key\n');
    if (req.oldSize > cp.size) return r(400, 'old size is larger than checkpoint size\n');
    // Check-and-update is atomic here (single-threaded, no await in between).
    const last = this.c2sp.latest.get(cp.origin) || { size: 0, root: null };
    if (req.oldSize !== last.size) return r(409, last.size + '\n', 'text/x.tlog.size');
    const rootB64 = Note.b64(cp.root);
    if (cp.size === 0 && !cp.root.equals(sha(Buffer.alloc(0)))) return r(422, 'size 0 needs the empty root\n');
    if (req.oldSize === 0) {
      if (req.proof.length) return r(422, 'proof must be empty for old size 0\n');
    } else if (req.oldSize === cp.size) {
      if (rootB64 !== last.root) { this.evidence.push({ origin: cp.origin, a: last, b: req.note }); return r(422, 'same size, different root\n'); }
    } else if (!verifyConsistency(req.oldSize, cp.size, Note.unb64(last.root), cp.root, req.proof)) {
      this.evidence.push({ origin: cp.origin, a: last, b: req.note });
      return r(422, 'consistency proof does not verify\n');
    }
    this.c2sp.latest.set(cp.origin, { size: cp.size, root: rootB64 });
    return r(200, this.c2sp.cosigner.cosign(note.text, Math.floor(this.clock() / 1000)));
  }

  toJSON() {
    const j = { name: this.name, maxSkew: this.maxSkew, key: this.key, seen: [...this.seen], evidence: this.evidence };
    if (this.c2sp) j.c2sp = { name: this.c2sp.name, cosigner: this.c2sp.cosigner,
      logs: [...this.c2sp.logs].map(([o, k]) => [o, Note.vkeyOf(k.name, k.type, k.pub)]), latest: [...this.c2sp.latest] };
    return j;
  }
  static fromJSON(j, clock) {
    const w = new Witness(j.name, clock, j.maxSkew);
    w.key = C.signerFromJSON(j.key);
    w.seen = new Map(j.seen); w.evidence = j.evidence || [];
    if (j.c2sp) {
      w.c2sp = { name: j.c2sp.name, cosigner: Note.Cosigner.fromJSON(j.c2sp.cosigner), logs: new Map(), latest: new Map(j.c2sp.latest) };
      for (const [o, v] of j.c2sp.logs) w.trustLog(o, v);
    }
    return w;
  }
}

// C2SP checkpoint check. trust: { logVkey, witnessVkeys, k, maxAgeMs }.
// Needs the log's note signature and k witness cosignatures whose timestamps
// are not older than maxAgeMs (the checkpoint itself carries no time).
function verifyC2SPCheckpoint(cp, trust, now) {
  let note, c;
  try {
    note = Note.verifyNote(cp.note, [trust.logVkey]);
    c = Note.parseCheckpoint(note.text);
  } catch (e) { return 'log note: ' + e.message; }
  if (c.origin !== cp.body.origin || c.size !== cp.body.size || C.b64(c.root) !== cp.body.root)
    return 'checkpoint body does not match the signed note';
  const keys = (trust.witnessVkeys || []).map(Note.parseVkey);
  const fresh = new Set();
  let stale = 0;
  for (const sg of note.sigs) {
    for (const k of keys) {
      const v = Note.verifyCosignature(sg, k, note.text);
      if (!v.known) continue;
      if (!v.ok) return 'invalid cosignature from ' + k.name;
      const t = v.time * 1000;
      if (t > now + 60_000) return 'cosignature from the future: ' + k.name;
      if (now - t > trust.maxAgeMs) { stale++; continue; }
      fresh.add(k.name);
    }
  }
  if (fresh.size < trust.k) return `only ${fresh.size} of required ${trust.k} fresh witness cosignatures` + (stale ? ` (${stale} too old)` : '');
  return null;
}

function verifyCheckpoint(cp, trust, now) {
  if (cp && cp.format === 'c2sp') return verifyC2SPCheckpoint(cp, trust, now);
  const { body, sig, cosigs } = cp;
  if (body.log !== trust.logPub) return 'unknown log';
  if (!C.verifySig(body.log, body, sig)) return 'bad log signature';
  if (now - body.ts > trust.maxAgeMs) return 'checkpoint too old';
  const cbody = { v: 'rm0.1/cosig', log: body.log, size: body.size, root: body.root, ts: body.ts };
  const good = new Set();
  for (const c of cosigs || []) {
    const pub = trust.witnesses.find((w) => keyId(w) === c.w);
    if (pub && C.verifySig(pub, cbody, c.sig)) good.add(pub);
  }
  if (good.size < trust.k) return `only ${good.size} of required ${trust.k} witness cosignatures`;
  return null;
}

// Number of distinct trusted witnesses that validly cosigned a checkpoint
// (freshness is not required here: used to judge whether a forget is complete).
function cosigners(cp, trust) {
  if (!cp || cp.pending) return 0;
  if (cp.format === 'c2sp') {
    let note;
    try { note = Note.verifyNote(cp.note, [trust.logVkey]); } catch { return 0; }
    const keys = (trust.witnessVkeys || []).map(Note.parseVkey);
    const ok = new Set();
    for (const sg of note.sigs) for (const k of keys) {
      const v = Note.verifyCosignature(sg, k, note.text);
      if (v.known && v.ok) ok.add(k.name);
    }
    return ok.size;
  }
  const { body, sig, cosigs } = cp;
  if (!body || body.log !== trust.logPub || !C.verifySig(body.log, body, sig)) return 0;
  const cbody = { v: 'rm0.1/cosig', log: body.log, size: body.size, root: body.root, ts: body.ts };
  const ok = new Set();
  for (const c of cosigs || []) {
    const pub = (trust.witnesses || []).find((w) => keyId(w) === c.w);
    if (pub && C.verifySig(pub, cbody, c.sig)) ok.add(pub);
  }
  return ok.size;
}

// Quorum rule found with Tamarin (F_fix_quorum): a forget quorum and every read
// quorum must share more than f witnesses, i.e. q_forget + q_read - n > f.
// Defaults: q_read = trust.k, q_forget = n (all witnesses), f = 1.
function quorums(trust) {
  const n = (trust.witnessVkeys || trust.witnesses || []).length;
  const qRead = trust.k, qForget = trust.kForget ?? n, f = trust.f ?? 1;
  return { n, qRead, qForget, f };
}
function quorumError(trust) {
  const { n, qRead, qForget, f } = quorums(trust);
  if (!n) return null;
  if (qForget > n || qRead > n) return `quorum larger than the ${n} witnesses`;
  if (qForget + qRead - n <= f)
    return `unsafe quorums: forget ${qForget} + read ${qRead} - ${n} witnesses = ${qForget + qRead - n}, must exceed f = ${f}`;
  return null;
}

// ---------- Store (untrusted, holds ciphertext only) ----------
class Store {
  constructor() { this.blobs = new Map(); }
  // Storage interface for v0.2: put/get/delete by opaque ref. A Blind Recall
  // store (private retrieval) implements the same three calls.
  put(id, box) { this.blobs.set(id, box); }
  get(id) { return this.blobs.get(id); }
  delete(id) { return this.blobs.delete(id); }
  toJSON() { return { blobs: [...this.blobs] }; }
  static fromJSON(j) { const st = new Store(); st.blobs = new Map(j.blobs); return st; }
}

// The agent signs this to bind the owner's audit copy to the logged request.
const boxBinding = (rc, box) => ({ v: 'mnemoward/audit-copy', rc, h: C.b64(sha(Buffer.from(C.canon(box)))) });

// A forget entry, in either format: v0.3.1 public { statement, sig }, or the
// older one sealed to the owner's audit key (readable only with that key).
function forgetOf(e, auditPriv) {
  if (e.v === 'rm0.3/forget' && e.statement && e.sig) return { statement: e.statement, sig: e.sig };
  if (e.v === 'rm0.2/forget' && auditPriv) {
    try { return JSON.parse(C.openSealed(auditPriv, e.box, INFO_FORGET).toString()); } catch { return null; }
  }
  return null;
}

// ---------- Gate (the user's key holder: phone, TEE, or t-of-n in v0.2) ----------
class Gate {
  // mode 'single': this Gate holds whole record keys (v0.1/v0.2).
  // mode 'share': this Gate is guardian #index of a ThresholdGate and holds
  // only a key that opens its Shamir share of each record key (v0.3).
  // readMode 'strict': release only on a checkpoint with k fresh witness
  // cosignatures. 'fast': a log-signed checkpoint is enough; the release is
  // remembered in `unwitnessed` until the owner's auditor sees witnesses
  // cosign a consistent checkpoint that covers it (Auditor.checkFast).
  constructor({ clock, store, log, trust, audit, mode = 'single', index = 0, name = 'gate', readMode = 'strict' }) {
    this.clock = clock; this.store = store; this.log = log; this.trust = trust;
    this.mode = mode; this.index = index; this.name = name; this.online = true;
    this.readMode = readMode;
    this.unwitnessed = [];            // fast releases waiting for witnesses: { index, size, root, at }
    this.peers = [];                  // other guardians' signing keys (share mode)
    this.synced = 0;                  // log entries already scanned for peers' forgets
    this.syncForgets = true;          // v0.3 fix found by Tamarin; false only to show the attack
    this.keys = new KeyTree(crypto.randomBytes(32), 32); // v0.2: puncturable tree instead of HKDF(master)
    this.leafOf = new Map();          // record id -> leaf index (never reused)
    this.nextLeaf = 0;
    this.forgotten = new Set();
    this.sig = C.signer();            // gate signs forget statements
    // The owner's audit key. A single-mode Gate is the owner's own device and
    // holds it. Guardians (share mode) do not since v0.3.1: they check that the
    // audit copy is signed by the agent and bound to the request, but cannot
    // read it, so they never see the owner's access history.
    this.audit = audit || (mode === 'single' ? C.encKeypair() : null);
    this.catalog = new Map();         // record id -> tags
    this.grants = new Map();          // agent pub -> grant
    this.nonces = new Set();
    this.view = null;                 // gate's own last verified head
    this.unlogged = new Map();        // id -> forget statement not yet in the log (guardian servers)
  }
  get auditPub() { return this.audit ? this.audit.pub : null; }
  get pub() { return this.sig.pub; }
  recordKey(id) {
    const leaf = this.leafOf.get(id);
    if (leaf === undefined) return null;
    const seed = this.keys.leaf(leaf);
    return seed ? C.hkdf(seed, 'rec:' + id) : null;
  }

  put(id, tags, text) {
    if (this.leafOf.has(id)) throw new Error('record id already used: ' + id);
    this.leafOf.set(id, this.nextLeaf++);
    this.catalog.set(id, tags);
    this.store.put(id, C.aeadSeal(this.recordKey(id), Buffer.from(text), id));
  }
  // share mode: allocate a leaf for this record and hand the share-wrapping key
  // to the owner's device once, at write time.
  issue(id, tags) {
    if (this.leafOf.has(id)) throw new Error('record id already used: ' + id);
    this.leafOf.set(id, this.nextLeaf++);
    this.catalog.set(id, tags);
    return this.recordKey(id);
  }
  shareRef(id) { return id + '#s' + this.index; }
  payload(id) {
    if (this.mode === 'single') return this.recordKey(id);
    return C.aeadOpen(this.recordKey(id), this.store.get(this.shareRef(id)), this.shareRef(id));
  }
  grant(agentPub, g) { this.grants.set(agentPub, { ...g, used: 0, revoked: false }); }
  revoke(agentPub) { const g = this.grants.get(agentPub); if (g) g.revoked = true; }

  // Persistence (the audit key is saved by the ThresholdGate that owns it).
  toJSON() {
    return { mode: this.mode, index: this.index, name: this.name, peers: this.peers, synced: this.synced,
      keys: this.keys, leafOf: [...this.leafOf], nextLeaf: this.nextLeaf, forgotten: [...this.forgotten],
      sig: this.sig, catalog: [...this.catalog], grants: [...this.grants], nonces: [...this.nonces], view: this.view,
      readMode: this.readMode, unwitnessed: this.unwitnessed, unlogged: [...this.unlogged] };
  }
  static fromJSON(j, { clock, store, log, trust, audit }) {
    const g = new Gate({ clock, store, log, trust, audit, mode: j.mode, index: j.index, name: j.name, readMode: j.readMode || 'strict' });
    g.unwitnessed = j.unwitnessed || [];
    g.unlogged = new Map(j.unlogged || []);
    Object.assign(g, { peers: j.peers, synced: j.synced, nextLeaf: j.nextLeaf, view: j.view });
    g.keys = KeyTree.fromJSON(j.keys);
    g.leafOf = new Map(j.leafOf); g.forgotten = new Set(j.forgotten);
    g.sig = C.signerFromJSON(j.sig); g.catalog = new Map(j.catalog);
    g.grants = new Map(j.grants); g.nonces = new Set(j.nonces);
    return g;
  }

  applyPeerForgets(head) {
    for (let i = this.synced; i < head.size; i++) {
      const bytes = this.log.entry(i);
      let proof;
      try { proof = this.log.inclusion(i, head.size).map(C.unb64); } catch { return `log cannot prove entry #${i}`; }
      if (!bytes || !verifyInclusion(i, head.size, leafHash(Buffer.from(bytes)), proof, C.unb64(head.root)))
        return `log hides entry #${i}`;
      let e; try { e = JSON.parse(Buffer.from(bytes).toString()); } catch { continue; }
      const st = forgetOf(e, this.audit && this.audit.priv);
      if (!st) continue;
      if (!this.peers.includes(st.statement.gate) || !C.verifySig(st.statement.gate, st.statement, st.sig)) continue;
      const id = st.statement.id;
      if (this.leafOf.has(id) && !this.forgotten.has(id)) {
        // A guardian server holds no log write token: it punctures now and
        // keeps the signed statement for the owner's device to log.
        if (this.noLogWrites || (this.log.remote && !this.log.token)) { const st = this.forgetStatement(id, `synced from log #${i}`); if (st.ok) this.unlogged.set(id, st); }
        else this.forget(id, [], `synced from log #${i}`);
      }
    }
    this.synced = Math.max(this.synced, head.size);
    return null;
  }

  // Forget: puncture the key tree at this record's leaf, drop the ciphertext,
  // and log a signed statement readable by the owner. Returns a receipt that
  // anyone can check with public keys (like a read receipt).
  forget(id, witnesses, reason = '') {
    const st = this.forgetStatement(id, reason);
    if (!st.ok) return st;
    const index = this.log.submit(Buffer.from(st.entry));
    // The key is already destroyed; with C2SP batching the receipt may wait
    // for the next checkpoint (complete it later with completeReceipt).
    return { ok: true, receipt: attachCheckpoint({ statement: st.statement, sig: st.sig, index, entry: st.entry }, this.log, witnesses) };
  }
  // Puncture and sign, without touching the log. A remote guardian returns
  // this to the owner's device, which logs it (guardians hold no write token).
  forgetStatement(id, reason = '') {
    const leaf = this.leafOf.get(id);
    if (leaf === undefined || this.forgotten.has(id)) return { ok: false, why: 'unknown or already forgotten' };
    const before = this.keys.shape();
    this.keys.puncture(leaf);
    this.forgotten.add(id);
    this.store.delete(this.mode === 'single' ? id : this.shareRef(id));
    // v0.3.1: the statement is public so that peer guardians can apply it
    // without the owner's audit key. It names only the record id (an opaque
    // hash), the leaf and tree shapes; the owner's reason stays on the device.
    void reason;
    const statement = { v: 'rm0.3/forget', gate: this.pub, name: this.name, id, leaf, ts: this.clock(),
      before, after: this.keys.shape(), frontier: this.keys.size };
    const sig = this.sig.sign(statement);
    const entry = Buffer.from(C.canon({ v: 'rm0.3/forget', statement, sig }));
    return { ok: true, statement, sig, entry: entry.toString() };
  }

  // Release record keys only if the read request is provably in a witnessed log.
  release({ request, reqSig, index, entry, checkpoint, inclusion, ao }) {
    const now = this.clock();
    const deny = (why) => ({ ok: false, why });
    if (!this.online) return deny(this.name + ' offline');
    // 1. request authenticity and freshness
    if (!C.verifySig(request.agent, request, reqSig)) return deny('bad agent signature');
    if (Math.abs(now - request.ts) > 60_000) return deny('stale request');
    if (this.nonces.has(request.nonce)) return deny('replay: nonce already used');
    // 2. the request is logged in a witnessed checkpoint
    const strictErr = verifyCheckpoint(checkpoint, this.trust, now);
    const cpErr = this.readMode === 'fast' && strictErr ? verifyCheckpoint(checkpoint, { ...this.trust, k: 0 }, now) : strictErr;
    if (cpErr) return deny('checkpoint: ' + cpErr);
    const entryBytes = Buffer.from(entry);
    const { body } = checkpoint;
    if (!verifyInclusion(index, body.size, leafHash(entryBytes), inclusion.map(C.unb64), C.unb64(body.root)))
      return deny('request is not in the log (bad inclusion proof)');
    // 3. the logged entry is exactly this request, and its audit copy (sealed
    // to the owner, unreadable here) is signed by the requesting agent. If the
    // copy is garbage, the owner's auditor proves which agent logged it.
    let e;
    try { e = JSON.parse(entryBytes.toString()); } catch { return deny('malformed entry'); }
    const rc = C.b64(sha(Buffer.from(C.canon({ request, reqSig }))));
    if (e.rc !== rc) return deny('logged entry commits to a different request');
    if (!e.box || typeof e.box.epk !== 'string' || typeof e.box.ct !== 'string') return deny('entry has no audit copy for the owner');
    if (!e.bs || !C.verifySig(request.agent, boxBinding(rc, e.box), e.bs)) return deny('audit copy is not signed by the agent');
    // 3b. v0.3 fix (Tamarin attack F): before releasing anything, apply every
    // forget that peers logged up to this witnessed checkpoint. Otherwise a
    // guardian that was offline during Forget hands out a share that completes
    // an old partial read.
    if (this.mode === 'share' && this.syncForgets) {
      const err = this.applyPeerForgets(body);
      if (err) return deny(err);
    }
    // 4. gate's own view must be consistent (it acts as one more witness)
    if (this.view && body.size < this.view.size) return deny('log rolled back');
    if (this.view && body.size >= this.view.size) {
      let p = [];
      try { if (body.size > this.view.size) p = this.log.consistency(this.view.size, body.size).map(C.unb64); } catch { /* fail below */ }
      const same = body.size === this.view.size;
      if (same ? body.root !== this.view.root
        : !verifyConsistency(this.view.size, body.size, C.unb64(this.view.root), C.unb64(body.root), p))
        return deny('log split view detected');
    }
    if (!this.view || body.size > this.view.size) this.view = { size: body.size, root: body.root };
    // 5. policy: grant, scope, expiry, quota (checked after logging, so denied attempts stay visible)
    this.nonces.add(request.nonce);
    const g = this.grants.get(request.agent);
    if (!g) return deny('no grant for this agent');
    if (g.revoked) return deny('grant revoked by user');
    if (now > g.expires) return deny('grant expired');
    // 5b. v0.3.2: the audit copy must really be the request, encrypted to the
    // owner's audit key named in the owner's grant. The agent hands over the
    // copy's ephemeral secret `ao`; it opens only this copy, whose content
    // (request and signature) this guardian already has, so it learns nothing new.
    const ownerAudit = g.auditPub || this.auditPub;
    if (!ownerAudit) return deny('grant names no owner audit key: grant this agent again');
    if (typeof ao !== 'string') return deny('audit copy cannot be checked: agent sent no opening');
    let copy;
    try { copy = C.openWithEphemeral(ao, ownerAudit, e.box, INFO_AUDIT); } catch { return deny('audit copy is not encrypted to the owner'); }
    if (!copy.equals(Buffer.from(C.canon({ request, reqSig })))) return deny('audit copy does not match the request');
    for (const id of request.ids) {
      if (this.forgotten.has(id)) return deny(`record ${id} was forgotten: key no longer exists`);
      const tags = this.catalog.get(id);
      if (!tags) return deny('unknown record ' + id);
      if (!tags.every((t) => g.scopes.includes(t))) return deny(`record ${id} [${tags}] is outside scope [${g.scopes}]`);
    }
    if (g.used + request.ids.length > g.maxReads) return deny('quota exceeded');
    g.used += request.ids.length;
    if (strictErr) this.unwitnessed.push({ index, size: body.size, root: body.root, at: now });
    const keys = {};
    for (const id of request.ids) keys[id] = C.sealTo(g.encPub, this.payload(id), INFO_WRAP + ':' + id + ':' + this.index);
    return { ok: true, keys, index: this.index };
  }
}

// ---------- ThresholdGate (v0.3): t of n guardians, no single key holder ----------
// The record key DK is random and never stored anywhere. It is split by Shamir
// into n shares; share i lives in the Store encrypted under guardian i's
// puncturable leaf key. Each guardian checks the logged receipt on its own and
// seals only its share to the agent. Any t shares rebuild DK on the agent side.
class ThresholdGate {
  // guardians: optional prebuilt list (for example RemoteGuardian objects that
  // talk to guardian servers on other machines); default is n local Gates.
  constructor({ clock, store, log, trust, t = 2, n = 3, mode = 'strict', forgetRule = 'all', guardians = null, audit = null, owner = null }) {
    // forgetRule 'quorum' is the pre-Tamarin rule, kept only to reproduce attack 3.
    if (forgetRule !== 'quorum') { const qe = quorumError(trust); if (qe) throw new Error(qe); }
    this.t = t; this.n = n; this.store = store; this.trust = trust; this.forgetRule = forgetRule;
    this.audit = audit || C.encKeypair();
    this.owner = owner || C.signer();  // signs owner commands to remote guardians
    this.guardians = guardians || Array.from({ length: n }, (_, i) =>
      new Gate({ clock, store, log, trust, mode: 'share', index: i + 1, name: 'guardian' + (i + 1), readMode: mode }));
    this.pendingOps = [];
    this.n = this.guardians.length;
    if (!guardians) for (const g of this.guardians) g.peers = this.guardians.filter((x) => x !== g).map((x) => x.pub);
  }
  get auditPub() { return this.audit.pub; }
  get mode() { return this.guardians[0].readMode; }
  set log(l) { for (const g of this.guardians) g.log = l; }
  put(id, tags, text) {
    const dk = crypto.randomBytes(32);
    this.store.put(id, C.aeadSeal(dk, Buffer.from(text), id));
    const shares = Shamir.split(dk, this.t, this.n);
    for (const g of this.guardians) {
      const sh = shares[g.index - 1];
      if (g.putShare) { g.putShare(id, tags, sh.y); sh.y.fill(0); continue; }
      const k = g.issue(id, tags);
      this.store.put(g.shareRef(id), C.aeadSeal(k, sh.y, g.shareRef(id)));
      k.fill(0); sh.y.fill(0);
    }
    dk.fill(0); // the owner's device keeps nothing
  }
  // Owner commands reach every guardian. A guardian that is offline gets the
  // command later: it waits in pendingOps and is retried before the next
  // command (and by `retryPending`). Order per guardian is kept.
  grant(agentPub, g) { return this.ownerOp({ op: 'grant', agent: agentPub, grant: { auditPub: this.audit.pub, ...g } }); }
  revoke(agentPub) { return this.ownerOp({ op: 'revoke', agent: agentPub }); }
  ownerOp(cmd) {
    this.retryPending();
    const applied = [], pending = [];
    for (const x of this.guardians) {
      if (this.pendingOps.some((p) => p.guardian === x.index)) { this.pendingOps.push({ ...cmd, guardian: x.index }); pending.push(x.name); continue; }
      try { this.applyOp(x, cmd); applied.push(x.name); }
      catch (err) { this.pendingOps.push({ ...cmd, guardian: x.index, why: err.message }); pending.push(x.name); }
    }
    return { ok: applied.length > 0, applied, pending };
  }
  applyOp(x, cmd) {
    if (!x.online && !x.putShare) throw new Error(x.name + ' offline');
    if (cmd.op === 'grant') x.grant(cmd.agent, cmd.grant); else x.revoke(cmd.agent);
  }
  retryPending() {
    const keep = [], done = [];
    for (const p of this.pendingOps) {
      if (keep.some((k) => k.guardian === p.guardian)) { keep.push(p); continue; }
      const x = this.guardians.find((g) => g.index === p.guardian);
      try { this.applyOp(x, p); done.push(`${x.name}: ${p.op}`); }
      catch (err) { keep.push({ ...p, why: err.message }); }
    }
    this.pendingOps = keep;
    return { done, pending: keep.map((p) => ({ guardian: p.guardian, op: p.op, why: p.why })) };
  }
  toJSON() { return { t: this.t, n: this.n, audit: this.audit, auditOld: this.auditOld || [], owner: this.owner,
    guardians: this.guardians, pendingOps: this.pendingOps || [] }; }
  static fromJSON(j, { clock, store, log, trust }) {
    const tg = Object.create(ThresholdGate.prototype);
    tg.t = j.t; tg.n = j.n; tg.store = store; tg.trust = trust; tg.forgetRule = 'all';
    tg.audit = C.encKeypair(j.audit);
    tg.auditOld = (j.auditOld || []).map((a) => C.encKeypair(a)); // rotated keys, kept to read older entries
    tg.pendingOps = j.pendingOps || [];
    tg.owner = j.owner ? C.signerFromJSON(j.owner) : C.signer();
    tg.guardians = j.guardians.map((gj) => (gj.kind === 'remote'
      ? require('./guardian').RemoteGuardian.fromJSON(gj, { log, owner: tg.owner, clock })
      : Gate.fromJSON(gj, { clock, store, log, trust })));
    return tg;
  }
  release(receipt) {
    const parts = [], why = [];
    // Remote guardians over HTTP are asked all at once; the read goes on as
    // soon as t of them released, so a slow or dead guardian costs nothing.
    // The checks are the same: each guardian still verifies on its own.
    const answers = this.guardians.length && this.guardians.every((g) => g.http)
      ? require('./remote').httpSyncAll(this.guardians.map((g) => g.releaseRequest(receipt)), { need: this.t, timeout: this.releaseTimeoutMs || 15_000 })
        .map((r, i) => this.guardians[i].releaseAnswer(r))
      : null;
    this.guardians.forEach((g, i) => {
      const r = answers ? answers[i] : g.release(receipt);
      if (r.ok) parts.push(r); else why.push(`${g.name}: ${r.why}`);
    });
    if (parts.length < this.t) return { ok: false, why: `only ${parts.length} of ${this.t} guardians released (${why.join('; ')})` };
    return { ok: true, t: this.t, parts };
  }
  // Each guardian punctures its own tree and logs its own signed statement.
  // Status (Tamarin, F_fix_all_witnesses / F_fix_quorum):
  //   pending         not every guardian has punctured yet
  //   guardians_done  all n punctured, but no checkpoint holding every forget
  //                   statement is cosigned by the forget quorum (default: all n witnesses)
  //   complete        both hold; only now does the forget guarantee apply
  forget(id, witnesses, reason = '') {
    const receipts = [];
    for (const g of this.guardians) if (g.online) { const r = g.forget(id, witnesses, reason); if (r.ok) receipts.push(r.receipt); }
    this.store.delete(id);
    return this.forgetResult(id, receipts);
  }
  forgetResult(id, receipts) {
    const status = this.forgetStatus(receipts);
    return { id, ok: receipts.length >= this.n - this.t + 1, status, complete: status === 'complete', receipts };
  }
  forgetStatus(receipts) {
    const q = quorums(this.trust);
    if (this.forgetRule === 'quorum') {
      // Old rule: n-t+1 guardians and a read quorum of witnesses. Unsafe, see attack 3.
      const done = receipts.length >= this.n - this.t + 1 && receipts.some((r) => cosigners(r.checkpoint, this.trust) >= q.qRead);
      return done ? 'complete' : 'pending';
    }
    if (receipts.length < this.n) return 'pending';
    const last = Math.max(...receipts.map((r) => r.index));
    const covered = receipts.some((r) => r.checkpoint && !r.pending && r.checkpoint.body.size > last
      && cosigners(r.checkpoint, this.trust) >= q.qForget);
    return covered ? 'complete' : 'guardians_done';
  }
  // Finish a forget later: guardians that were offline puncture now, and a
  // fresh checkpoint over every forget statement is put to the witnesses.
  confirmForget(prev, witnesses) {
    const receipts = [...prev.receipts];
    const have = new Set(receipts.map((r) => r.statement.gate));
    for (const g of this.guardians) {
      if (!g.online || have.has(g.pub)) continue;
      // A remote guardian may already have punctured (synced from the log); it
      // then returns its stored statement so the owner can log it.
      if (g.putShare || !g.forgotten.has(prev.id)) { const r = g.forget(prev.id, witnesses, 'completing forget'); if (r.ok) receipts.push(r.receipt); }
    }
    const log = this.guardians[0].log;
    const cp = log.checkpoint(witnesses);
    const out = receipts.map((r) => (r.index < cp.body.size
      ? { ...r, pending: undefined, readyAt: undefined, checkpoint: cp, inclusion: log.inclusion(r.index, cp.body.size) } : r));
    return this.forgetResult(prev.id, out);
  }
}

// ---------- Agent (reader) ----------
class Agent {
  constructor(name, clock) {
    this.name = name; this.clock = clock;
    this.sig = C.signer(); this.enc = C.encKeypair();
  }
  toJSON() { return { name: this.name, sig: this.sig, enc: this.enc }; }
  static fromJSON(j, clock) {
    const a = new Agent(j.name, clock);
    a.sig = C.signerFromJSON(j.sig); a.enc = C.encKeypair(j.enc);
    return a;
  }
  get pub() { return this.sig.pub; }

  // Full read: log the request, get a witnessed checkpoint, ask the gate, decrypt.
  read({ ids, purpose, log, witnesses, gate, store, auditPub, mode }) {
    const receipt = this.request({ ids, purpose, log, witnesses, auditPub, mode });
    return this.finish({ receipt, ids, gate, store });
  }
  // Build, log and get a witnessed checkpoint for a read request.
  request({ ids, purpose, log, witnesses, auditPub, mode = 'strict' }) {
    const request = { v: 'rm0.1/read', agent: this.pub, name: this.name, ids, purpose,
      ts: this.clock(), nonce: C.b64(crypto.randomBytes(16)), log: log.pub };
    const reqSig = this.sig.sign(request);
    const inner = Buffer.from(C.canon({ request, reqSig }));
    const rc = C.b64(sha(inner));
    const { box, esk } = C.sealToOpenable(auditPub, inner, INFO_AUDIT);
    const entry = Buffer.from(C.canon({ v: 'rm0.1/entry', rc, box, bs: this.sig.sign(boxBinding(rc, box)) }));
    const index = log.submit(entry);
    // `ao` opens the audit copy for the guardians only; finish() drops it.
    const partial = { request, reqSig, index, entry: entry.toString(), ao: esk };
    if (mode === 'fast') partial.mode = 'fast';
    return attachCheckpoint(partial, log, witnesses);
  }
  finish({ receipt, ids, gate, store }) {
    if (receipt.pending) return { ok: false, pending: true, why: 'waiting for the next checkpoint', readyAt: receipt.readyAt, receipt };
    const res = gate.release(receipt);
    receipt = publicReceipt(receipt);
    if (!res.ok) return { ok: false, why: res.why, receipt };
    const data = {};
    for (const id of ids) {
      let dk;
      if (res.parts) {
        const shares = res.parts.slice(0, res.t).map((p) =>
          ({ x: p.index, y: C.openSealed(this.enc.priv, p.keys[id], INFO_WRAP + ':' + id + ':' + p.index) }));
        dk = Shamir.combine(shares);
      } else dk = C.openSealed(this.enc.priv, res.keys[id], INFO_WRAP + ':' + id + ':0');
      data[id] = C.aeadOpen(dk, store.get(id), id).toString();
    }
    return { ok: true, data, receipt };
  }
}

// Add a witnessed checkpoint and inclusion proof to a logged entry. With a
// batching log this can return { ...partial, pending: true, readyAt }; call
// completeReceipt(partial, log, witnesses) after readyAt.
// A fast receipt carries a log-only checkpoint; witnessReceipt() later swaps
// in a witnessed one so that third parties can verify it.
function attachCheckpoint(partial, log, witnesses) {
  const checkpoint = partial.mode === 'fast' && log.logCheckpointFor ? log.logCheckpointFor(partial.index)
    : log.checkpointFor ? log.checkpointFor(partial.index, witnesses) : log.checkpoint(witnesses);
  if (checkpoint.pending) return { ...partial, pending: true, readyAt: checkpoint.readyAt };
  const { pending, readyAt, ...rest } = partial;
  return { ...rest, checkpoint, inclusion: log.inclusion(partial.index, checkpoint.body.size) };
}
const completeReceipt = (partial, log, witnesses) => attachCheckpoint(partial, log, witnesses);
const witnessReceipt = (receipt, log, witnesses) => {
  const { mode, checkpoint, inclusion, ...rest } = receipt;
  return attachCheckpoint(rest, log, witnesses);
};

// The receipt to keep or show: without `ao`, which would open the audit copy.
const publicReceipt = ({ ao, ...rest }) => rest;

// Anyone (regulator, counterparty) can check a receipt with public keys only.
function verifyReceipt(receipt, trust, now) {
  const { request, reqSig, index, entry, checkpoint, inclusion } = receipt;
  if (!C.verifySig(request.agent, request, reqSig)) return 'bad agent signature';
  const err = verifyCheckpoint(checkpoint, { ...trust, maxAgeMs: Infinity }, now);
  if (err) return err;
  const e = JSON.parse(entry);
  if (e.rc !== C.b64(sha(Buffer.from(C.canon({ request, reqSig }))))) return 'entry does not commit to request';
  const ok = verifyInclusion(index, checkpoint.body.size, leafHash(Buffer.from(entry)), inclusion.map(C.unb64), C.unb64(checkpoint.body.root));
  return ok ? null : 'not included';
}

function verifyForgetReceipt(receipt, trust, gatePub, now) {
  const { statement, sig, index, entry, checkpoint, inclusion } = receipt;
  if (statement.gate !== gatePub || !C.verifySig(gatePub, statement, sig)) return 'bad gate signature';
  const err = verifyCheckpoint(checkpoint, { ...trust, maxAgeMs: Infinity }, now);
  if (err) return err;
  const e = JSON.parse(entry);
  const commits = e.v === 'rm0.3/forget'
    ? C.canon(e.statement) === C.canon(statement) && e.sig === sig
    : e.v === 'rm0.2/forget' && e.rc === C.b64(sha(Buffer.from(C.canon({ statement, sig }))));
  if (!commits) return 'entry does not commit to statement';
  const ok = verifyInclusion(index, checkpoint.body.size, leafHash(Buffer.from(entry)), inclusion.map(C.unb64), C.unb64(checkpoint.body.root));
  return ok ? null : 'not included';
}

// ---------- Auditor (the user's monitor, e.g. on the phone) ----------
class Auditor {
  // auditPriv: one key or a list (current first, then rotated ones).
  // agents: { pub: name } of agents the owner granted; lets the auditor name
  // the agent behind an entry whose audit copy cannot be read.
  // forgetters: guardian keys whose public forget statements belong to this owner.
  constructor({ auditPriv, trust, witnesses, agents = {}, forgetters = null }) {
    this.privs = Array.isArray(auditPriv) ? auditPriv : [auditPriv];
    this.auditPriv = this.privs[0]; this.trust = trust; this.witnesses = witnesses;
    this.agents = agents; this.forgetters = forgetters;
    this.size = 0; this.root = null; this.reads = [];
    this.forgotten = new Set(); this.warnings = []; this.foreign = 0;
  }
  // Pull the newest head from the witnesses (not from the log), then demand entries.
  sync(log) {
    const heads = this.witnesses.map((w) => w.latest(this.trust.origin || this.trust.logPub)).filter(Boolean);
    if (!heads.length) return { ok: true, added: 0 };
    const best = heads.reduce((a, b) => (b.body.size > a.body.size ? b : a));
    for (const h of heads) if (h.body.size === best.body.size && h.body.root !== best.body.root)
      return { ok: false, alarm: 'witnesses disagree: log equivocated' };
    const { size, root } = best.body;
    if (size === this.size) return { ok: true, added: 0 };
    if (this.size > 0) {
      let p;
      try { p = log.consistency(this.size, size).map(C.unb64); }
      catch { return { ok: false, alarm: `log cannot prove history up to witnessed size ${size}: it hides entries` }; }
      if (!verifyConsistency(this.size, size, C.unb64(this.root), C.unb64(root), p))
        return { ok: false, alarm: 'log history was rewritten' };
    }
    const added = [];
    for (let i = this.size; i < size; i++) {
      const entry = log.entry(i);
      let proof = null;
      try { if (entry) proof = log.inclusion(i, size).map(C.unb64); } catch { proof = null; }
      if (!entry || !proof || !verifyInclusion(i, size, leafHash(Buffer.from(entry)), proof, C.unb64(root)))
        return { ok: false, alarm: `log hides entry #${i} that witnesses already signed` };
      // A public log is shared: entries this owner cannot open belong to
      // someone else and are only counted, not shown.
      let e;
      try { e = JSON.parse(Buffer.from(entry).toString()); } catch { this.foreign++; continue; }
      if (e.v === 'rm0.2/forget' || e.v === 'rm0.3/forget') {
        let st = null;
        for (const k of this.privs) { st = forgetOf(e, k); if (st) break; }
        if (!st || (e.v === 'rm0.3/forget' && this.forgetters && !this.forgetters.includes(st.statement.gate))) { this.foreign++; continue; }
        const f = st.statement;
        this.forgotten.add(f.id);
        added.push({ i, kind: 'forget', who: f.name || 'gate', ids: [f.id], purpose: 'FORGET ' + (f.reason || ''), ts: f.ts });
        continue;
      }
      let r = null;
      for (const k of this.privs) { try { r = JSON.parse(C.openSealed(k, e.box, INFO_AUDIT).toString()); break; } catch { /* next key */ } }
      if (!r || e.rc !== C.b64(sha(Buffer.from(C.canon(r))))) {
        // Guardians release on the agent's signature over the copy, not on
        // its content. A copy this owner cannot read, signed by one of the
        // owner's agents, is evidence against that agent.
        const who = e.bs && e.box ? Object.keys(this.agents).find((pub) => C.verifySig(pub, boxBinding(e.rc, e.box), e.bs)) : null;
        if (who) {
          this.warnings.push(`#${i} ${this.agents[who]} logged an audit copy you cannot read: revoke this agent`);
          added.push({ i, kind: 'unreadable', who: this.agents[who], ids: [], purpose: 'UNREADABLE AUDIT COPY', ts: null });
        } else this.foreign++;
        continue;
      }
      const late = (r.request.ids || []).filter((x) => this.forgotten.has(x));
      if (late.length) this.warnings.push(`#${i} ${r.request.name} asked for forgotten ${late.join(',')}`);
      added.push({ i, kind: 'read', who: r.request.name, ids: r.request.ids, purpose: r.request.purpose, ts: r.request.ts });
    }
    this.reads.push(...added);
    this.size = size; this.root = root;
    return { ok: true, added: added.length };
  }
  // A forget is complete only when every witness has cosigned a head that
  // contains it (default forget quorum = all n). Warn when one hangs too long.
  checkForgets(now, maxPendingMs = 3_600_000) {
    const { qForget } = quorums(this.trust);
    const heads = this.witnesses.map((w) => w.latest(this.trust.origin || this.trust.logPub));
    const out = [];
    for (const x of this.reads) {
      if (x.kind !== 'forget') continue;
      const seen = heads.filter((h) => h && h.body.size > x.i).length;
      if (seen >= qForget) continue;
      out.push({ i: x.i, id: x.ids[0], seen, need: qForget });
      if (now - (x.ts || now) > maxPendingMs) {
        const msg = `forget #${x.i} (${x.ids[0]}) cosigned by ${seen} of ${qForget} witnesses after ${Math.round((now - x.ts) / 60000)} min`;
        if (!this.warnings.includes(msg)) this.warnings.push(msg);
      }
    }
    return out;
  }
  // Fast mode: every key released on a log-only checkpoint must later be
  // covered by a witnessed checkpoint that is consistent with it. Run after
  // sync(). Confirmed releases are removed from the guardians' lists.
  checkFast(gates, log, now, graceMs = 60_000) {
    const out = { confirmed: 0, pending: 0, warnings: [], alarms: [] };
    for (const g of gates) {
      const keep = [];
      for (const u of g.unwitnessed) {
        if (this.size >= u.size && this.root) {
          let ok;
          if (this.size === u.size) ok = this.root === u.root;
          else {
            try { ok = verifyConsistency(u.size, this.size, C.unb64(u.root), C.unb64(this.root), log.consistency(u.size, this.size).map(C.unb64)); }
            catch { ok = false; }
          }
          if (ok) { out.confirmed++; continue; }
          out.alarms.push(`${g.name} released on log #${u.index} using a checkpoint the witnesses never saw: split view`);
          continue;
        }
        keep.push(u);
        if (now - u.at > graceMs) out.warnings.push(`${g.name}: fast release on log #${u.index} still not witnessed after ${Math.round((now - u.at) / 1000)} s`);
        else out.pending++;
      }
      g.unwitnessed = keep;
    }
    return out;
  }
}

module.exports = { Log, Witness, Store, Gate, ThresholdGate, Agent, Auditor, verifyCheckpoint, verifyC2SPCheckpoint,
  verifyReceipt, verifyForgetReceipt, completeReceipt, publicReceipt, witnessReceipt, cosigners, quorums, quorumError, INFO_FORGET };
