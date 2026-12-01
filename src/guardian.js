// Guardian as a network service (v0.3.1).
//
// GuardianService holds one guardian's state on its own machine: its key tree,
// its encrypted shares, grants, nonces, forgets and its own signing key. It
// reads the public log by itself (RemoteLog, no write token) and checks every
// receipt on its own, exactly like an in-process Gate.
//
// RemoteGuardian is the owner-side handle with the same interface the
// ThresholdGate uses for a local Gate (putShare, grant, revoke, release,
// forget, forgotten, online). Owner commands are signed with the owner's key;
// a guardian accepts writes only with a fresh owner signature. Release needs no
// owner signature: it needs a logged, witnessed request, as always.
'use strict';
const crypto = require('crypto');
const C = require('./crypto');
const { Gate, Store, completeReceipt } = require('./parties');

const INFO_SHARE = 'mnemoward/v0.3/share';
const MAX_SKEW_MS = 120_000;

class GuardianService {
  constructor({ gate, store, enc, ownerPub, clock, nonces = [], stmts = [] }) {
    this.gate = gate; this.store = store; this.enc = enc; this.ownerPub = ownerPub; this.clock = clock;
    this.nonces = new Map(nonces);   // owner command nonce -> ts (pruned after MAX_SKEW_MS)
    this.stmts = new Map(stmts);     // record id -> signed forget statement (kept for the owner)
    gate.noLogWrites = true;         // the owner's device logs this guardian's statements
  }
  // A guardian never holds the owner's audit key (v0.3.1): it cannot read the
  // owner's access history in the log, only the requests it is asked to serve.
  static create({ index, ownerPub, trust, log, clock, readMode = 'strict' }) {
    const store = new Store();
    const gate = new Gate({ clock, store, log, trust, mode: 'share', index, name: 'guardian' + index, readMode });
    return new GuardianService({ gate, store, enc: C.encKeypair(), ownerPub, clock });
  }
  toJSON() {
    return { v: 'mnemoward/guardian-0.2', gate: this.gate, store: this.store, enc: this.enc, ownerPub: this.ownerPub,
      trust: this.gate.trust, nonces: [...this.nonces], stmts: [...this.stmts] };
  }
  static fromJSON(j, { log, clock }) {
    const store = Store.fromJSON(j.store);
    // State from v0.3.0 carried the owner's audit key: it is dropped here and
    // never written back (the next save omits it).
    const gate = Gate.fromJSON(j.gate, { clock, store, log, trust: j.trust });
    return new GuardianService({ gate, store, enc: C.encKeypair(j.enc), ownerPub: j.ownerPub, clock, nonces: j.nonces, stmts: j.stmts });
  }

  status() {
    const g = this.gate;
    return { name: g.name, index: g.index, pub: g.pub, encPub: this.enc.pub, readMode: g.readMode,
      records: g.leafOf.size, forgotten: [...g.forgotten], frontier: g.keys.size, synced: g.synced,
      view: g.view, peers: g.peers.length, unlogged: [...g.unlogged.keys()] };
  }

  // Owner command: { req: { op, args, guardian, ts, nonce }, sig }
  admin({ req, sig }) {
    const now = this.clock();
    if (!req || !sig) return { ok: false, why: 'malformed command' };
    if (!C.verifySig(this.ownerPub, req, sig)) return { ok: false, why: 'not signed by the owner' };
    if (req.guardian !== this.gate.pub) return { ok: false, why: 'command is for another guardian' };
    if (Math.abs(now - req.ts) > MAX_SKEW_MS) return { ok: false, why: 'stale command' };
    for (const [n, t] of this.nonces) if (now - t > 2 * MAX_SKEW_MS) this.nonces.delete(n);
    if (this.nonces.has(req.nonce)) return { ok: false, why: 'replayed command' };
    this.nonces.set(req.nonce, now);
    const a = req.args || {};
    const g = this.gate;
    switch (req.op) {
      case 'putShare': {
        if (g.leafOf.has(a.id)) return { ok: false, why: 'record id already used' };
        const y = C.openSealed(this.enc.priv, a.share, INFO_SHARE + ':' + a.id + ':' + g.index);
        const k = g.issue(a.id, a.tags);
        this.store.put(g.shareRef(a.id), C.aeadSeal(k, y, g.shareRef(a.id)));
        k.fill(0); y.fill(0);
        return { ok: true };
      }
      case 'grant': g.grant(a.agent, a.grant); return { ok: true };
      case 'revoke': g.revoke(a.agent); return { ok: true };
      case 'setPeers': g.peers = a.peers.filter((p) => p !== g.pub); return { ok: true, peers: g.peers.length };
      case 'forget': {
        if (!g.leafOf.has(a.id)) return { ok: false, why: 'unknown record' };
        if (!g.forgotten.has(a.id)) {
          const st = g.forgetStatement(a.id, a.reason || '');
          if (!st.ok) return st;
          this.stmts.set(a.id, { statement: st.statement, sig: st.sig, entry: st.entry });
        } else if (!this.stmts.has(a.id) && g.unlogged.has(a.id)) {
          const st = g.unlogged.get(a.id);
          this.stmts.set(a.id, { statement: st.statement, sig: st.sig, entry: st.entry });
        }
        g.unlogged.delete(a.id);
        const st = this.stmts.get(a.id);
        return st ? { ok: true, ...st } : { ok: false, why: 'forgotten, but no statement kept' };
      }
      default: return { ok: false, why: 'unknown op ' + req.op };
    }
  }

  release(receipt) {
    try { return this.gate.release(receipt); } catch (e) { return { ok: false, why: 'guardian error: ' + e.message }; }
  }

  // Transport-neutral dispatcher used by the HTTP server and by tests.
  handle(method, path, body) {
    if (method === 'GET' && path === '/status') return { status: 200, json: this.status() };
    if (method === 'POST' && path === '/admin') return { status: 200, json: this.admin(body || {}) };
    if (method === 'POST' && path === '/release') return { status: 200, json: this.release((body || {}).receipt) };
    return { status: 404, json: { ok: false, why: 'not found' } };
  }
}

// ---- owner side ----
function httpTransport(url) {
  const { httpSync } = require('./remote');
  return (method, path, body) => {
    const r = httpSync(method, url.replace(/\/+$/, '') + path, {
      headers: { 'content-type': 'application/json' }, body: body ? Buffer.from(JSON.stringify(body)) : null, timeout: 15_000 });
    let json; try { json = JSON.parse(r.body.toString()); } catch { json = { ok: false, why: 'bad answer HTTP ' + r.status }; }
    return { status: r.status, json };
  };
}

class RemoteGuardian {
  constructor({ url, index, name, pub = null, encPub = null, owner, log, clock = Date.now, transport = null }) {
    this.url = url; this.index = index; this.name = name || 'guardian' + index;
    this.pub = pub; this.encPub = encPub; this.owner = owner; this.log = log; this.clock = clock;
    this.transport = transport || httpTransport(url);
    this.http = !transport;            // plain HTTP: release can run in parallel with peers
    this.online = true; this.readMode = 'strict'; this.unwitnessed = [];
    this.lastError = null;
  }
  call(method, path, body) {
    try {
      const r = this.transport(method, path, body);
      this.online = true; this.lastError = null;
      return r.json;
    } catch (e) {
      this.online = false; this.lastError = e.message;
      return { ok: false, why: this.name + ' offline (' + e.message + ')' };
    }
  }
  connect() {
    const s = this.call('GET', '/status');
    if (!s || !s.pub) throw new Error(this.name + ': no status (' + (s && s.why) + ')');
    if (this.pub && this.pub !== s.pub) throw new Error(this.name + ': guardian key changed');
    if (s.index !== this.index) throw new Error(this.name + ': answers as guardian ' + s.index);
    this.pub = s.pub; this.encPub = s.encPub; this.readMode = s.readMode || 'strict';
    return s;
  }
  status() { return this.call('GET', '/status'); }
  admin(op, args) {
    const req = { op, args, guardian: this.pub, ts: this.clock(), nonce: C.b64(crypto.randomBytes(16)) };
    return this.call('POST', '/admin', { req, sig: this.owner.sign(req) });
  }
  shareRef(id) { return id + '#s' + this.index; }
  putShare(id, tags, y) {
    const r = this.admin('putShare', { id, tags, share: C.sealTo(this.encPub, Buffer.from(y), INFO_SHARE + ':' + id + ':' + this.index) });
    if (!r.ok) throw new Error(this.name + ': put share failed: ' + r.why);
  }
  grant(agentPub, g) { const r = this.admin('grant', { agent: agentPub, grant: g }); if (!r.ok) throw new Error(this.name + ': ' + r.why); }
  revoke(agentPub) { const r = this.admin('revoke', { agent: agentPub }); if (!r.ok) throw new Error(this.name + ': ' + r.why); }
  setPeers(peers) { return this.admin('setPeers', { peers }); }
  release(receipt) { return this.call('POST', '/release', { receipt }); }
  // The same release as a raw HTTP request, for ThresholdGate to send to all
  // guardians at once; `releaseAnswer` turns the reply into release()'s result.
  releaseRequest(receipt) {
    return { method: 'POST', url: this.url.replace(/\/+$/, '') + '/release',
      headers: { 'content-type': 'application/json' }, body: Buffer.from(JSON.stringify({ receipt })) };
  }
  releaseAnswer(r) {
    if (r.error) {
      if (r.error !== 'no answer yet') { this.online = false; this.lastError = r.error; }
      return { ok: false, why: this.name + (r.error === 'no answer yet' ? ' not needed (enough guardians answered first)' : ' offline (' + r.error + ')') };
    }
    this.online = true; this.lastError = null;
    try { return JSON.parse(r.body.toString()); } catch { return { ok: false, why: this.name + ': bad answer HTTP ' + r.status }; }
  }
  // The guardian punctures and signs; the owner's device logs the statement.
  // The owner's reason for a forget stays on the owner's device.
  forget(id, witnesses) {
    const r = this.admin('forget', { id });
    if (!r.ok) return r;
    const index = this.log.submit(Buffer.from(r.entry));
    return { ok: true, receipt: completeReceipt({ statement: r.statement, sig: r.sig, index, entry: r.entry }, this.log, witnesses) };
  }
  get forgotten() { const s = this.status(); return new Set((s && s.forgotten) || []); }
  toJSON() { return { kind: 'remote', url: this.url, index: this.index, name: this.name, pub: this.pub, encPub: this.encPub }; }
  static fromJSON(j, { log, owner, clock, transport = null }) {
    return new RemoteGuardian({ ...j, log, owner, clock, transport });
  }
}

module.exports = { GuardianService, RemoteGuardian, httpTransport, INFO_SHARE };
