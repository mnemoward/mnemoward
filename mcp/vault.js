// Mnemoward vault: persistent state for the Mnemoward core on one machine.
// Every operation runs as lock -> load -> act -> atomic save -> unlock, so the
// MCP server and the owner's CLI can work on the same vault at the same time.
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Log, Witness, Store, ThresholdGate, Gate, Agent, Auditor, verifyReceipt, verifyForgetReceipt, completeReceipt } = require('../src/parties');
const { RemoteLog } = require('../src/remote');
const { RemoteGuardian } = require('../src/guardian');
const C = require('../src/crypto');

const DIR = process.env.MNEMOWARD_VAULT || path.join(__dirname, 'vault');
const STATE = path.join(DIR, 'state.json');
const TRUST = path.join(DIR, 'trust.json');
const LOCK = path.join(DIR, '.lock');
const clock = () => Date.now();
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

function atomicWrite(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = file + '.tmp-' + process.pid + '-' + crypto.randomBytes(4).toString('hex');
  const fd = fs.openSync(tmp, 'w', 0o600);
  fs.writeSync(fd, text); fs.fsyncSync(fd); fs.closeSync(fd);
  fs.renameSync(tmp, file);
}

function lock() {
  const start = Date.now();
  for (;;) {
    try { fs.mkdirSync(LOCK); return; } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      try { if (Date.now() - fs.statSync(LOCK).mtimeMs > 30_000) fs.rmdirSync(LOCK); } catch { /* raced */ }
      if (Date.now() - start > 15_000) throw new Error('vault is locked by another process');
      sleep(25);
    }
  }
}
// Long operations (guardian replacement) refresh the lock so it is not taken as stale.
const keepLock = () => { try { const n = new Date(); fs.utimesSync(LOCK, n, n); } catch { /* not locked */ } };
const unlock = () => { try { fs.rmdirSync(LOCK); } catch { /* already gone */ } };

const exists = () => fs.existsSync(STATE);

// Remote mode: MNEMOWARD_LOG=https://mnemoward.org/log/dev at init time.
// The write token comes from MNEMOWARD_LOG_TOKEN or <vault>/log.token (0600).
const TOKEN_FILE = path.join(DIR, 'log.token');
function logToken() {
  if (process.env.MNEMOWARD_LOG_TOKEN) return process.env.MNEMOWARD_LOG_TOKEN;
  try { return fs.readFileSync(TOKEN_FILE, 'utf8').trim(); } catch { return null; }
}
function trustOf(log, witnesses) {
  if (log.remote) return { origin: log.origin, logPub: log.pub, logVkey: log.vkey,
    witnessVkeys: witnesses.map((w) => w.vkey), k: 2, maxAgeMs: 30_000 };
  return { logPub: log.pub, witnesses: witnesses.map((w) => w.pub), k: 2, maxAgeMs: 30_000 };
}

function init() {
  if (exists()) throw new Error('vault already exists at ' + DIR);
  fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
  const url = process.env.MNEMOWARD_LOG;
  let log, witnesses;
  if (url) {
    if (process.env.MNEMOWARD_LOG_TOKEN && !fs.existsSync(TOKEN_FILE)) atomicWrite(TOKEN_FILE, process.env.MNEMOWARD_LOG_TOKEN + '\n');
    log = new RemoteLog({ url, vkey: process.env.MNEMOWARD_LOG_VKEY, token: logToken(), clock });
    log.fetchCheckpoint(); // fail early if the log is unreachable or signed by another key
    // Local C2SP witnesses until independent ones (Witness Network) cosign the public log.
    witnesses = ['local-w1', 'local-w2', 'local-w3'].map((n) =>
      new Witness(n, clock).enableC2SP({ name: `mnemoward.local/${n}`, logs: [{ origin: log.origin, vkey: log.vkey }] }));
  } else {
    log = new Log('mnemoward-local-log', clock);
    // Local witnesses for now (step #0002 replaces them with independent ones).
    witnesses = ['local-w1', 'local-w2', 'local-w3'].map((n) => new Witness(n, clock));
  }
  const trust = trustOf(log, witnesses);
  const store = new Store();
  // MNEMOWARD_MODE=fast at init: release keys on a log-signed checkpoint and
  // check witness cosigning afterwards (see SPEC, read modes).
  const mode = process.env.MNEMOWARD_MODE === 'fast' ? 'fast' : 'strict';
  // MNEMOWARD_GUARDIANS=url1,url2,url3: guardians run as servers on other
  // machines (guardian/server.js). init writes one setup file per guardian;
  // after each server is initialised from it, run guardians-connect.
  const urls = (process.env.MNEMOWARD_GUARDIANS || '').split(',').map((u) => u.trim()).filter(Boolean);
  let tg;
  if (urls.length) {
    if (!url) throw new Error('remote guardians need the public log (MNEMOWARD_LOG)');
    const audit = C.encKeypair(), owner = C.signer();
    const guardians = urls.map((u, i) => new RemoteGuardian({ url: u, index: i + 1, owner, log, clock }));
    tg = new ThresholdGate({ clock, store, log, trust, t: 2, n: urls.length, mode, guardians, audit, owner });
    for (const g of guardians)
      atomicWrite(path.join(DIR, 'guardian-setup', `guardian${g.index}.json`), JSON.stringify({ v: 'mnemoward/guardian-setup-0.1',
        index: g.index, url: g.url, ownerPub: owner.pub, trust, readMode: mode, log: { url: log.url, vkey: log.vkey } }, null, 2));
  } else tg = new ThresholdGate({ clock, store, log, trust, t: 2, n: 3, mode });
  const ctx = { log, witnesses, trust, store, tg, index: new Map(), outcomes: new Map(), grants: new Map() };
  save(ctx);
  return ctx;
}

// After each guardian server ran `init` with its setup file: learn its keys,
// tell every guardian who its peers are, and delete the setup files.
// Guardians never get the owner's audit key (v0.3.1).
function connectGuardians(ctx) {
  const out = [];
  for (const g of ctx.tg.guardians) {
    if (!g.connect) throw new Error('this vault has local guardians');
    const s = g.connect();
    out.push({ name: g.name, url: g.url, pub: g.pub, records: s.records });
  }
  const pubs = ctx.tg.guardians.map((g) => g.pub);
  for (const g of ctx.tg.guardians) { const r = g.setPeers(pubs); if (!r.ok) throw new Error(g.name + ': ' + r.why); }
  fs.rmSync(path.join(DIR, 'guardian-setup'), { recursive: true, force: true });
  return out;
}
// Deliver owner commands that waited for an offline guardian.
function retryPending(ctx) {
  return ctx.tg.retryPending ? ctx.tg.retryPending() : { done: [], pending: [] };
}
function guardianStatus(ctx) {
  return ctx.tg.guardians.map((g) => (g.status ? { name: g.name, url: g.url, ...g.status() }
    : { name: g.name, local: true, records: g.leafOf.size, forgotten: [...g.forgotten] }));
}

function load() {
  if (!exists()) throw new Error('no vault at ' + DIR + ' (run: node mcp/cli.js init)');
  const j = JSON.parse(fs.readFileSync(STATE, 'utf8'));
  const log = j.log.remote ? RemoteLog.fromJSON(j.log, clock, logToken()) : Log.fromJSON(j.log, clock);
  const witnesses = j.witnesses.map((w) => Witness.fromJSON(w, clock));
  const trust = trustOf(log, witnesses);
  const store = Store.fromJSON(j.store);
  const tg = ThresholdGate.fromJSON(j.tg, { clock, store, log, trust });
  return { log, witnesses, trust, store, tg, index: new Map(j.index), outcomes: new Map(j.outcomes || []), grants: new Map(j.grants || []) };
}

function save(ctx) {
  const j = { v: 'mnemoward/0.1', log: ctx.log, witnesses: ctx.witnesses, store: ctx.store, tg: ctx.tg,
    index: [...ctx.index], outcomes: [...ctx.outcomes], grants: [...(ctx.grants || [])] };
  atomicWrite(STATE, JSON.stringify(j));
  // Public keys only: enough for any third party to verify receipts.
  const pub = ctx.log.remote
    ? { log: ctx.log.url, origin: ctx.trust.origin, logPub: ctx.trust.logPub, logVkey: ctx.trust.logVkey, witnessVkeys: ctx.trust.witnessVkeys }
    : { logPub: ctx.trust.logPub, witnesses: ctx.trust.witnesses };
  atomicWrite(TRUST, JSON.stringify({ v: 'mnemoward/trust-0.1', ...pub, k: ctx.trust.k,
    guardians: ctx.tg.guardians.map((g) => g.pub), note: 'witnesses are local in this version' }, null, 2));
}

function withVault(fn) {
  lock();
  try {
    const ctx = load();
    const out = fn(ctx);
    save(ctx);
    return out;
  } finally { unlock(); }
}

// ---- agents (in real use the agent keeps its own key; here it lives next to the vault) ----
function agent(name, create = true) {
  const f = path.join(DIR, 'agents', name.replace(/[^a-z0-9._-]/gi, '_') + '.json');
  if (fs.existsSync(f)) return Agent.fromJSON(JSON.parse(fs.readFileSync(f, 'utf8')), clock);
  if (!create) return null;
  const a = new Agent(name, clock);
  atomicWrite(f, JSON.stringify(a));
  return a;
}

const recId = (absPath) => 'r' + crypto.createHash('sha256').update(absPath).digest('base64url').slice(0, 11);

function importDir(ctx, dir, tag) {
  const abs = path.resolve(dir);
  tag = tag || path.basename(abs).toLowerCase();
  const added = [], skipped = [];
  for (const name of fs.readdirSync(abs).sort()) {
    if (!/\.(md|txt)$/i.test(name)) continue;
    const p = path.join(abs, name);
    if (!fs.statSync(p).isFile()) continue;
    const id = recId(p);
    if (ctx.index.has(id)) { skipped.push(id); continue; }
    const text = fs.readFileSync(p, 'utf8');
    ctx.tg.put(id, [tag], text);
    ctx.index.set(id, { title: name, tags: [tag], bytes: Buffer.byteLength(text), added: clock() });
    added.push(id);
  }
  return { tag, added, skipped };
}

function grant(ctx, name, scopes, maxReads, days) {
  const a = agent(name);
  const g = { encPub: a.enc.pub, scopes, maxReads, expires: clock() + days * 86_400_000 };
  const r = ctx.tg.grant(a.pub, g);
  // Kept by the owner so a replaced guardian can be given the same grants.
  if (ctx.grants) ctx.grants.set(name, { scopes, maxReads, expires: g.expires });
  return { agent: name, pub: a.pub, scopes, maxReads, days, pending: (r && r.pending) || [] };
}
function revoke(ctx, name) {
  const a = agent(name, false);
  if (!a) return { ok: false, why: 'unknown agent ' + name };
  const r = ctx.tg.revoke(a.pub);
  if (ctx.grants) ctx.grants.delete(name);
  return { ok: true, pending: (r && r.pending) || [] };
}

function saveReceipt(kind, name, obj) {
  const f = path.join(DIR, 'receipts', `${kind}-${name}.json`);
  const { ao, ...pub } = obj; // never store the audit-copy opening with a receipt
  atomicWrite(f, JSON.stringify(pub, null, 2));
  return f;
}

// A public log publishes a checkpoint every few seconds: wait for the one that
// covers this entry, then attach witness cosignatures and the inclusion proof.
function settle(ctx, rc, maxMs = 60_000) {
  const t0 = Date.now();
  while (rc.pending) {
    if (Date.now() - t0 > maxMs) throw new Error('log did not publish a checkpoint covering entry #' + rc.index);
    sleep(Math.min(5000, Math.max(250, rc.readyAt - Date.now())));
    rc = completeReceipt(rc, ctx.log, ctx.witnesses);
  }
  return rc;
}

// Agent side read: log the request with witnesses, then ask 2 of 3 guardians.
function read(ctx, agentName, ids, purpose) {
  const a = agent(agentName);
  const mode = ctx.tg.mode;
  const receipt = settle(ctx, a.request({ ids, purpose, log: ctx.log, witnesses: ctx.witnesses, auditPub: ctx.tg.auditPub, mode }));
  let res;
  try { res = a.finish({ receipt, ids, gate: ctx.tg, store: ctx.store }); }
  catch (e) { res = { ok: false, why: 'decrypt failed: ' + e.message, receipt }; }
  if (!res.ok) {
    // "only 0 of 2 guardians released (guardian1: X; guardian2: X; guardian3: X)" -> "X (3 of 3 guardians)"
    const m = /^only (\d+) of (\d+) guardians released \((.*)\)$/.exec(res.why || '');
    if (m) {
      const reasons = m[3].split('; ').map((x) => x.replace(/^guardian\d+: /, ''));
      if (reasons.every((x) => x === reasons[0])) res.why = `${reasons[0]} (refused by ${reasons.length} of ${ctx.tg.n} guardians)`;
    }
  }
  ctx.outcomes.set(receipt.index, res.ok ? { ok: true } : { ok: false, why: res.why });
  const file = saveReceipt('read', String(receipt.index).padStart(6, '0'), receipt);
  const cp = receipt.checkpoint;
  const summary = { mode, logIndex: receipt.index, logSize: cp.body.size, root: cp.body.root.slice(0, 16),
    witnessCosigs: cp.cosigs.length, requiredCosigs: ctx.trust.k, receiptFile: file };
  if (mode === 'fast') summary.note = 'released on a log-signed checkpoint; witnesses cosign within seconds, the owner feed checks it';
  return { ok: res.ok, why: res.why, data: res.data, summary };
}

function forget(ctx, id, reason = 'owner request') {
  if (!ctx.index.has(id)) return { ok: false, why: 'unknown record ' + id };
  const r = ctx.tg.forget(id, ctx.witnesses, reason);
  const settled = ctx.tg.forgetResult(id, r.receipts.map((rc) => settle(ctx, rc)));
  r.receipts = settled.receipts; r.status = settled.status; r.complete = settled.complete;
  const files = r.receipts.map((rc) => saveReceipt('forget', `${id}-${rc.statement.name}`, rc));
  const meta = ctx.index.get(id);
  meta.forgotten = clock();
  return { ok: r.ok, status: r.status, complete: r.complete, receipts: r.receipts.length, files,
    leaf: r.receipts[0] && r.receipts[0].statement.leaf, logIndexes: r.receipts.map((x) => x.index) };
}

// Finish a forget that is still pending (a guardian was offline) or not yet
// cosigned by every witness: collect missing guardian statements, re-witness.
function confirmForget(ctx, id) {
  const dir = path.join(DIR, 'receipts');
  const receipts = fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => f.startsWith(`forget-${id}-`))
    .map((f) => JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'))) : [];
  if (!receipts.length) return { ok: false, why: 'no forget receipts for ' + id };
  let r = ctx.tg.confirmForget({ id, receipts }, ctx.witnesses);
  r = ctx.tg.forgetResult(id, r.receipts.map((rc) => settle(ctx, rc)));
  if (r.status !== 'complete') { sleep(Math.max(0, ctx.log.witnessMinIntervalMs || 0)); r = ctx.tg.confirmForget(r, ctx.witnesses); r = ctx.tg.forgetResult(id, r.receipts.map((rc) => settle(ctx, rc))); }
  const files = r.receipts.map((rc) => saveReceipt('forget', `${id}-${rc.statement.name}`, rc));
  return { ok: r.ok, status: r.status, complete: r.complete, receipts: r.receipts.length, files };
}

function feed(ctx) {
  // Fast mode: make sure witnesses have cosigned everything released so far.
  const pend = ctx.tg.guardians.flatMap((g) => g.unwitnessed);
  if (pend.length) {
    const top = Math.max(...pend.map((u) => u.size)) - 1;
    try { settle(ctx, { index: top, pending: true, readyAt: clock() }, 20_000); } catch { /* reported by checkFast */ }
  }
  const agents = {};
  const adir = path.join(DIR, 'agents');
  if (fs.existsSync(adir)) for (const f of fs.readdirSync(adir)) { try { const a = Agent.fromJSON(JSON.parse(fs.readFileSync(path.join(adir, f), 'utf8')), clock); agents[a.pub] = a.name; } catch { /* skip */ } }
  const aud = new Auditor({ auditPriv: [ctx.tg.audit.priv, ...(ctx.tg.auditOld || []).map((k) => k.priv)], trust: ctx.trust,
    witnesses: ctx.witnesses, agents, forgetters: ctx.tg.guardians.map((g) => g.pub) });
  const s = aud.sync(ctx.log);
  const fast = aud.checkFast(ctx.tg.guardians, ctx.log, clock());
  aud.warnings.push(...fast.warnings);
  if (fast.alarms.length && s.ok) { s.ok = false; s.alarm = fast.alarms.join('; '); }
  const title = (id) => (ctx.index.get(id) || {}).title || id;
  // Forget is logged once per guardian; show it once per record.
  const rows = [], seenForget = new Set();
  for (const r of aud.reads) {
    if (r.kind === 'forget') {
      if (seenForget.has(r.ids[0])) continue;
      seenForget.add(r.ids[0]);
    }
    rows.push({ ...r, titles: r.ids.map(title), outcome: ctx.outcomes.get(r.i) || null });
  }
  return { ok: s.ok, alarm: s.alarm, rows, warnings: aud.warnings, size: aud.size };
}

function verifyFile(file, trustFile = TRUST) {
  const trust = JSON.parse(fs.readFileSync(trustFile, 'utf8'));
  const rc = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (rc.statement) {
    if (!trust.guardians.includes(rc.statement.gate)) return { ok: false, kind: 'forget', why: 'signer is not a known guardian' };
    const err = verifyForgetReceipt(rc, trust, rc.statement.gate, clock());
    return { ok: !err, kind: 'forget', why: err, id: rc.statement.id, guardian: rc.statement.name, index: rc.index };
  }
  const err = verifyReceipt(rc, trust, clock());
  return { ok: !err, kind: 'read', why: err, agent: rc.request.name, ids: rc.request.ids,
    purpose: rc.request.purpose, index: rc.index, ts: rc.request.ts };
}

// Replace guardian `index` with `fresh` (a RemoteGuardian whose server ran
// init with a setup file from guardianSetup, or a local Gate in tests).
// A share cannot be moved: the old guardian may keep it. So every record gets
// a new key: the owner reads each record through the log (purpose names the
// move), stores it again under a new id with shares for the new set, then
// forgets the old id on the old set. Two old guardians puncture their old
// leaves, so the old guardian's share opens nothing, even if it kept a copy.
// Live grants are given again to all three. Nothing changes until every read
// succeeded.
function replaceGuardian(ctx, index, fresh, { log: report = () => {} } = {}) {
  const say = (m) => { keepLock(); report(m); };
  const tg = ctx.tg;
  const pos = tg.guardians.findIndex((g) => g.index === index);
  if (pos < 0) throw new Error('no guardian ' + index);
  if (fresh.connect) fresh.connect();
  if (!fresh.pub || tg.guardians.some((g) => g.pub === fresh.pub)) throw new Error('new guardian has no key or is already in the set');
  const live = [...ctx.index].filter(([, m]) => !m.forgotten);
  const tags = [...new Set(live.flatMap(([, m]) => m.tags))];
  const mover = 'owner-move-guardian' + index;
  const texts = new Map();
  if (live.length) {
    grant(ctx, mover, tags, live.length, 1);
    try {
      for (let i = 0; i < live.length; i += 20) {
        const ids = live.slice(i, i + 20).map(([id]) => id);
        keepLock();
        const r = read(ctx, mover, ids, `move guardian ${index} to a new guardian`);
        if (!r.ok) throw new Error('read failed, nothing changed: ' + r.why);
        for (const id of ids) texts.set(id, r.data[id]);
        say(`read ${texts.size}/${live.length}`);
      }
    } finally { revoke(ctx, mover); }
  }
  const old = tg.guardians.slice();
  const next = old.slice(); next[pos] = fresh;
  // Peers: every guardian applies forgets logged by the others.
  const pubs = next.map((g) => g.pub);
  for (const g of next) {
    if (g.setPeers) { const r = g.setPeers(pubs); if (!r.ok) throw new Error(g.name + ': ' + r.why); } else g.peers = pubs.filter((p) => p !== g.pub);
  }
  tg.guardians = next;
  const moved = [];
  for (const [id, m] of live) {
    const nid = 'r' + crypto.randomBytes(9).toString('base64url');
    tg.put(nid, m.tags, texts.get(id));
    ctx.index.set(nid, { ...m, added: clock(), prev: id });
    moved.push([id, nid]);
  }
  say(`stored ${moved.length} records under new keys`);
  // Forget the old ids on the old set (the dropped guardian too, if it answers).
  tg.guardians = old;
  const forgets = [];
  try {
    for (const [id] of moved) {
      keepLock();
      const f = forget(ctx, id, `moved to a new key (guardian ${index} replaced)`);
      forgets.push({ id, ok: f.ok, status: f.status });
      ctx.index.delete(id);
    }
  } finally { tg.guardians = next; }
  say(`forgot ${forgets.filter((f) => f.ok).length}/${moved.length} old keys`);
  const regranted = [];
  for (const [name, g] of ctx.grants || []) {
    if (g.expires <= clock() || name === mover) continue;
    const a = agent(name, false);
    if (!a) continue;
    tg.grant(a.pub, { encPub: a.enc.pub, scopes: g.scopes, maxReads: g.maxReads, expires: g.expires });
    regranted.push(name);
  }
  return { ok: forgets.every((f) => f.ok), moved, forgets, regranted,
    note: regranted.length ? null : 'no stored grants: grant your agents again' };
}

// Setup file for a new guardian that will replace guardian `index`.
function guardianSetup(ctx, index, url) {
  const f = path.join(DIR, 'guardian-setup', `guardian${index}-new.json`);
  atomicWrite(f, JSON.stringify({ v: 'mnemoward/guardian-setup-0.1', index, url, ownerPub: ctx.tg.owner.pub,
    trust: ctx.trust, readMode: ctx.tg.mode, log: { url: ctx.log.url, vkey: ctx.log.vkey } }, null, 2));
  return f;
}

module.exports = { replaceGuardian, guardianSetup, DIR, TRUST, exists, init, withVault, importDir, grant, revoke, read, forget, feed, verifyFile, agent, connectGuardians, guardianStatus, confirmForget, retryPending };
