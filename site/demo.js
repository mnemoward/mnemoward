// Figure 2 (static key tree) and Figure 3 (interactive run), real WebCrypto.
// One guardian, tree depth 3, RFC 6962 Merkle log, witnesses cosign every head.
'use strict';
(() => {
const enc = new TextEncoder(), dec = new TextDecoder();
const S = crypto.subtle;
const NS = 'http://www.w3.org/2000/svg';
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
const short = (b) => hex(b).slice(0, 12) + '…';
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.byteLength, 0)); let i = 0; for (const x of a) { o.set(new Uint8Array(x), i); i += x.byteLength; } return o; };
const sha = async (...a) => new Uint8Array(await S.digest('SHA-256', cat(...a)));
const hmac = async (key, msg) => new Uint8Array(await S.sign('HMAC', await S.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']), enc.encode(msg)));
const el = (tag, attrs = {}, text) => { const e = document.createElementNS(NS, tag); for (const k in attrs) e.setAttribute(k, attrs[k]); if (text != null) e.textContent = text; return e; };

// ---------- key tree drawing (shared by both figures) ----------
// state: Map "d:p" -> 'frontier' | 'derived' | 'gone'
function treeState(depth, punctured) {
  const st = new Map(), held = new Set(['0:0']);
  for (const leaf of punctured) {
    for (let d = 0; d <= depth; d++) {
      const p = leaf >> (depth - d);
      if (held.has(d + ':' + p)) {
        held.delete(d + ':' + p);
        for (let e = d; e < depth; e++) { const q = leaf >> (depth - e - 1); held.add((e + 1) + ':' + (q ^ 1)); }
        break;
      }
    }
  }
  for (let d = 0; d <= depth; d++) for (let p = 0; p < 2 ** d; p++) {
    let s = 'gone';
    for (let e = d; e >= 0; e--) if (held.has(e + ':' + (p >> (d - e)))) { s = e === d ? 'frontier' : 'derived'; break; }
    st.set(d + ':' + p, s);
  }
  return st;
}
function drawTree(g, { width, depth, punctured, labels, top = 24, gap = 62, r = 15 }) {
  g.textContent = '';
  const st = treeState(depth, punctured);
  const pos = (d, p) => [width * (p + 0.5) / 2 ** d, top + d * gap];
  for (let d = 0; d < depth; d++) for (let p = 0; p < 2 ** d; p++) for (const c of [0, 1]) {
    const [x1, y1] = pos(d, p), [x2, y2] = pos(d + 1, 2 * p + c);
    const gone = st.get((d + 1) + ':' + (2 * p + c)) === 'gone';
    g.append(el('line', { x1, y1, x2, y2, class: 'edge' + (gone ? ' gone' : '') }));
  }
  for (let d = 0; d <= depth; d++) for (let p = 0; p < 2 ** d; p++) {
    const [x, y] = pos(d, p), s = st.get(d + ':' + p);
    g.append(el('rect', { x: x - r, y: y - r * 0.75, width: 2 * r, height: 1.5 * r, rx: 3, class: 'nd ' + s }));
    g.append(el('text', { x, y: y + 4, class: 'lab' + (s === 'gone' ? ' gone' : '') }, d === depth ? String(p) : d + ',' + p));
    if (d === depth && labels[p]) g.append(el('text', { x, y: y + r + 16, class: 'rec' + (punctured.includes(p) ? ' gone' : '') }, labels[p]));
    if (d === depth && punctured.includes(p)) {
      g.append(el('line', { x1: x - r + 4, y1: y - r * 0.75 + 4, x2: x + r - 4, y2: y + r * 0.75 - 4, class: 'x' }));
      g.append(el('line', { x1: x + r - 4, y1: y - r * 0.75 + 4, x2: x - r + 4, y2: y + r * 0.75 - 4, class: 'x' }));
    }
  }
}
const fig2 = document.getElementById('fig2-tree');
if (fig2) drawTree(fig2, { width: 1000, depth: 3, punctured: [2], labels: { 2: 'record forgotten' }, top: 34, gap: 66, r: 20 });

// ---------- interactive figure ----------
const $ = (id) => document.getElementById(id);
if (!$('ix-step')) return;
const D = 3, LEAF = { bp: 2, diary: 5 };
const TEXT = { bp: 'Blood pressure, 7-day mean 128/82 mmHg', diary: 'Slept badly, anxious before the visit' };
let sigAlg = null;
async function keypair() {
  if (!sigAlg) {
    try { await S.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']); sigAlg = { name: 'Ed25519' }; }
    catch { sigAlg = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' }; }
    $('ix-alg').textContent = 'signatures: ' + (sigAlg.name === 'Ed25519' ? 'Ed25519' : 'ECDSA P-256 (this browser has no Ed25519)');
  }
  return S.generateKey(sigAlg.name === 'Ed25519' ? sigAlg : { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
}
const sign = async (k, msg) => new Uint8Array(await S.sign(sigAlg.name === 'Ed25519' ? 'Ed25519' : { name: 'ECDSA', hash: 'SHA-256' }, k.privateKey, enc.encode(msg)));
const verify = async (k, sig, msg) => S.verify(sigAlg.name === 'Ed25519' ? 'Ed25519' : { name: 'ECDSA', hash: 'SHA-256' }, k.publicKey, sig, enc.encode(msg));

// RFC 6962 Merkle tree over all leaves, inclusion proofs.
async function mth(leaves) {
  if (leaves.length === 0) return sha(new Uint8Array(0));
  if (leaves.length === 1) return leaves[0]; // leaves are already leaf hashes
  let k = 1; while (k * 2 < leaves.length) k *= 2;
  return sha(new Uint8Array([1]), await mth(leaves.slice(0, k)), await mth(leaves.slice(k)));
}
async function path(m, leaves) {
  if (leaves.length <= 1) return [];
  let k = 1; while (k * 2 < leaves.length) k *= 2;
  return m < k ? [...await path(m, leaves.slice(0, k)), await mth(leaves.slice(k))] : [...await path(m - k, leaves.slice(k)), await mth(leaves.slice(0, k))];
}
async function rootFromPath(m, n, leafHash, p) {
  // RFC 9162 section 2.1.3.2
  let fn = m, sn = n - 1, r = leafHash;
  for (const h of p) {
    if (sn === 0) return null;
    if (fn & 1 || fn === sn) { r = await sha(new Uint8Array([1]), h, r); while (!(fn & 1) && fn !== 0) { fn >>= 1; sn >>= 1; } }
    else r = await sha(new Uint8Array([1]), r, h);
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 ? r : null;
}

let st;
async function setup() {
  const s = { step: 0, entries: [], leaves: [], cos: [], frontier: new Map([['0:0', crypto.getRandomValues(new Uint8Array(32))]]),
    punctured: [], msgs: [], receipt: null, store: {} };
  s.witnesses = await Promise.all([1, 2, 3].map(() => keypair()));
  s.guardian = await keypair();
  s.agents = { 'Health assistant': await keypair(), 'Coach app': await keypair() };
  s.grants = { 'Health assistant': ['health'] };
  s.tags = { bp: 'health', diary: 'diary' };
  for (const id of ['bp', 'diary']) {
    const key = await S.importKey('raw', await leafKey(s, LEAF[id], id), 'AES-GCM', false, ['encrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    s.store[id] = { iv, ct: new Uint8Array(await S.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(id) }, key, enc.encode(TEXT[id]))) };
  }
  return s;
}
async function leafKey(s, leaf, id) {
  for (let d = 0; d <= D; d++) {
    let seed = s.frontier.get(d + ':' + (leaf >> (D - d)));
    if (!seed) continue;
    for (let e = d; e < D; e++) seed = await hmac(seed, (leaf >> (D - e - 1)) & 1 ? 'R' : 'L');
    return hmac(seed, 'rec:' + id);
  }
  return null;
}
async function puncture(s, leaf) {
  for (let d = 0; d <= D; d++) {
    const k = d + ':' + (leaf >> (D - d)); let seed = s.frontier.get(k);
    if (!seed) continue;
    s.frontier.delete(k);
    for (let e = d; e < D; e++) {
      const bit = (leaf >> (D - e - 1)) & 1;
      s.frontier.set((e + 1) + ':' + ((leaf >> (D - e - 1)) ^ 1), await hmac(seed, bit ? 'L' : 'R'));
      const next = await hmac(seed, bit ? 'R' : 'L'); seed.fill(0); seed = next;
    }
    seed.fill(0); s.punctured.push(leaf); return true;
  }
  return false;
}
async function append(s, kind, body) {
  const bytes = enc.encode(JSON.stringify(body));
  s.entries.push({ kind, body, bytes });
  s.leaves.push(await sha(new Uint8Array([0]), bytes));
  s.root = await mth(s.leaves);
  const head = s.entries.length + '\n' + hex(s.root);
  s.cos = await Promise.all(s.witnesses.map((w) => sign(w, head)));
  return s.entries.length - 1;
}
async function witnessed(s) {
  const head = s.entries.length + '\n' + hex(s.root);
  let n = 0; for (let i = 0; i < 3; i++) if (await verify(s.witnesses[i], s.cos[i], head)) n++;
  return n;
}
async function request(s, agent, id, purpose) {
  const req = { agent, ids: [id], purpose, ts: Date.now() };
  const sig = await sign(s.agents[agent], JSON.stringify(req));
  const i = await append(s, 'read', { req, sig: short(sig) });
  return { req, i };
}
async function release(s, { req, i }) {
  // guardian: inclusion in a witnessed head, then policy, then key
  const p = await path(i, s.leaves);
  const r = await rootFromPath(i, s.leaves.length, s.leaves[i], p);
  if (!r || hex(r) !== hex(s.root) || (await witnessed(s)) < 2) return { ok: false, why: 'request not in a witnessed checkpoint' };
  const id = req.ids[0], scope = s.grants[req.agent] || [];
  if (!scope.includes(s.tags[id])) return { ok: false, why: `no grant: ${req.agent} may not read [${s.tags[id]}]` };
  const k = await leafKey(s, LEAF[id], id);
  if (!k) return { ok: false, why: 'key no longer exists: leaf ' + LEAF[id] + ' was punctured' };
  const key = await S.importKey('raw', k, 'AES-GCM', false, ['decrypt']);
  const pt = await S.decrypt({ name: 'AES-GCM', iv: s.store[id].iv, additionalData: enc.encode(id) }, key, s.store[id].ct);
  return { ok: true, text: dec.decode(pt), proof: p.length };
}

// ---------- rendering ----------
const LANES = ['Agent', 'Log', 'Witnesses', 'Guardian', 'Owner'], LX = [50, 150, 250, 350, 460];
function drawSeq() {
  const svg = $('ix-seq'), H = 64 + st.msgs.length * 30 + 10;
  svg.setAttribute('viewBox', `0 0 520 ${H}`);
  svg.textContent = '';
  svg.append(el('defs', {}, null));
  svg.firstChild.innerHTML = '<marker id="ixa" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" class="ahead"/></marker><marker id="ixb" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" class="ahead-a"/></marker>';
  const lanes = el('g', { class: 'lanes' });
  LANES.forEach((n, i) => { lanes.append(el('text', { x: LX[i], y: 22 }, n)); lanes.append(el('line', { x1: LX[i], y1: 32, x2: LX[i], y2: H - 6 })); });
  svg.append(lanes);
  const g = el('g', { class: 'msgs' });
  st.msgs.forEach((m, j) => {
    const y = 64 + j * 30, gg = el('g', { class: m.step === st.step ? 'new' : '' });
    if (m.self != null) {
      const x = LX[m.self];
      gg.append(el('rect', { x: x - 58, y: y - 16, width: 116, height: 22, rx: 3, class: 'self' }));
      gg.append(el('text', { x, y: y - 1, class: 'selft' + (m.bad ? ' bad' : '') }, m.t));
    } else {
      const a = LX[m.from], b = LX[m.to], dir = b > a ? 1 : -1;
      gg.append(el('line', { x1: a + 3 * dir, y1: y, x2: b - 3 * dir, y2: y, 'marker-end': m.bad ? 'url(#ixb)' : 'url(#ixa)', class: m.bad ? 'deny' : '' }));
      const t = el('text', { x: (a + b) / 2, y: y - 6 }); const n = el('tspan', { class: 'n' }, m.step + ' '); t.append(n, document.createTextNode(m.t)); gg.append(t);
    }
    g.append(gg);
  });
  svg.append(g);
}
async function render(out) {
  const ol = $('ix-log'); ol.textContent = '';
  st.entries.forEach((e, i) => {
    const li = document.createElement('li'); if (i === st.entries.length - 1 && st.lastNew) li.className = 'new';
    li.innerHTML = `<span class="i">#${i}</span><span class="k"></span><span class="h"></span>`;
    li.children[1].textContent = e.kind === 'read' ? 'read ' + e.body.req.ids[0] : 'forget ' + e.body.id;
    li.children[2].textContent = 'h ' + short(st.leaves[i]);
    ol.append(li);
  });
  $('ix-root').textContent = st.root ? short(st.root) : '(empty)';
  $('ix-size').textContent = st.entries.length;
  $('ix-cos').textContent = (st.entries.length ? await witnessed(st) : 0) + ' of 3';
  drawTree($('ix-tree'), { width: 440, depth: D, punctured: st.punctured, labels: { 2: 'bp', 5: 'diary' }, top: 18, gap: 34, r: 12 });
  if (out != null) $('ix-out').innerHTML = out;
  $('ix-status').textContent = st.step < 6 ? `Step ${st.step} of 6` + (st.step ? ': ' + TITLES[st.step - 1] : '') : 'Step 6 of 6: ' + TITLES[5] + '. Done.';
  $('ix-step').disabled = st.step >= 6;
  drawSeq();
}
const esc = (t) => t.replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
const TITLES = ['the health assistant asks for blood pressure', 'a guardian releases the key', 'the coach app asks for the diary',
  'the owner forgets blood pressure', 'the health assistant tries again', 'anyone verifies the forget receipt'];
let pending;
const STEPS = [
  async () => {
    pending = await request(st, 'Health assistant', 'bp', 'check the trend before the visit');
    st.msgs.push({ step: 1, from: 0, to: 1, t: 'signed request: bp, purpose' }, { step: 1, from: 2, to: 1, t: 'cosign head, 3 of 3' }, { step: 1, from: 1, to: 4, t: 'owner sees the request' });
    return `log #${pending.i}  Health assistant asks for bp\npurpose: "${pending.req.purpose}"\nroot ${short(st.root)}, cosigned by 3 witnesses`;
  },
  async () => {
    const r = await release(st, pending);
    st.msgs.push({ step: 2, from: 0, to: 3, t: 'receipt + inclusion proof' }, { step: 2, self: 3, t: 'checks pass, grant ok' }, { step: 2, from: 3, to: 0, t: 'key sealed to agent' });
    return `guardian: inclusion proof (${r.proof} hashes, log size ${st.entries.length}) matches root ${short(st.root)}\n<span class="good">released. Agent decrypts: "${esc(r.text)}"</span>`;
  },
  async () => {
    const q = await request(st, 'Coach app', 'diary', 'personalise tips');
    const r = await release(st, q);
    st.msgs.push({ step: 3, from: 0, to: 1, t: 'Coach app: diary' }, { step: 3, from: 0, to: 3, t: 'receipt' }, { step: 3, self: 3, t: 'no grant: refused', bad: true });
    return `log #${q.i}  Coach app asks for diary\n<span class="bad">refused: ${esc(r.why)}</span>\nThe attempt stays in the log; the owner sees it.`;
  },
  async () => {
    const before = [...st.frontier.keys()].sort().join(',');
    await puncture(st, LEAF.bp);
    const after = [...st.frontier.keys()].sort().join(',');
    const stmt = { id: 'bp', leaf: LEAF.bp, before: short(await sha(enc.encode(before))), after: short(await sha(enc.encode(after))) };
    const sig = await sign(st.guardian, JSON.stringify(stmt));
    const i = await append(st, 'forget', stmt);
    st.receipt = { stmt, sig, i, size: st.entries.length, root: st.root, path: await path(i, st.leaves), cos: st.cos.slice() };
    st.msgs.push({ step: 4, from: 4, to: 3, t: 'forget bp' }, { step: 4, self: 3, t: 'puncture leaf 2' }, { step: 4, from: 3, to: 1, t: 'signed forget statement' });
    return `log #${i}  forget bp, leaf ${LEAF.bp}\nfrontier ${stmt.before} -> ${stmt.after}\nstored nodes now: ${after.replace(/,/g, ' ')}`;
  },
  async () => {
    const q = await request(st, 'Health assistant', 'bp', 'one more look');
    const r = await release(st, q);
    st.msgs.push({ step: 5, from: 0, to: 1, t: 'request: bp again' }, { step: 5, from: 0, to: 3, t: 'receipt' }, { step: 5, self: 3, t: 'no key: refused', bad: true }, { step: 5, from: 1, to: 4, t: 'warning to owner' });
    return `log #${q.i}  Health assistant asks for bp again\n<span class="bad">refused: ${esc(r.why)}</span>\nOwner feed: warning, a forgotten record was requested.`;
  },
  async () => {
    const rc = st.receipt, stmtOk = await verify(st.guardian, rc.sig, JSON.stringify(rc.stmt));
    const r = await rootFromPath(rc.i, rc.size, st.leaves[rc.i], rc.path);
    const incl = r && hex(r) === hex(rc.root);
    const head = rc.size + '\n' + hex(rc.root);
    let n = 0; for (let k = 0; k < 3; k++) if (await verify(st.witnesses[k], rc.cos[k], head)) n++;
    st.msgs.push({ step: 6, self: 4, t: 'verify with public keys' });
    const ok = stmtOk && incl && n >= 2;
    return `guardian signature on statement: ${stmtOk ? 'valid' : 'INVALID'}\ninclusion of #${rc.i} in root ${short(rc.root)}: ${incl ? 'valid' : 'INVALID'}\nwitness cosignatures: ${n} of 3 (2 required)\n<span class="${ok ? 'good' : 'bad'}">forget receipt ${ok ? 'verified' : 'NOT verified'}</span>`;
  },
];
async function reset() {
  $('ix-step').disabled = true;
  st = await setup();
  await render('Two records are encrypted under keys from the guardian tree:\nbp (leaf 2, health) and diary (leaf 5, diary).\nGrant: Health assistant may read [health]. Press Step.');
}
$('ix-step').addEventListener('click', async () => {
  if (st.step >= 6) return;
  $('ix-step').disabled = true;
  try { const out = await STEPS[st.step](); st.step++; st.lastNew = true; await render(out); }
  catch (e) { $('ix-out').textContent = 'Error: ' + e.message; $('ix-step').disabled = false; }
});
$('ix-reset').addEventListener('click', reset);
reset().catch((e) => { $('ix-out').textContent = 'This browser lacks WebCrypto support needed for the demo: ' + e.message; });
})();
