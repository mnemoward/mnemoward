// Figure 3 (static key tree) and Figure 1 (interactive, owner decides), real WebCrypto.
// Three guardians, record key split 2 of 3 (Shamir over GF(256)), tree depth 3, RFC 6962 Merkle log.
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


// ---------- interactive figure: the owner decides ----------
const $ = (id) => document.getElementById(id);
if (!$('b-allow')) return;
const D = 3, LEAF = { bp: 2, diary: 5 };
const TEXT = { bp: 'Blood pressure, 7-day mean 128/82 mmHg', diary: 'Slept badly, anxious before the visit' };
const TAG = { bp: 'health', diary: 'diary' };
let sigAlg = null;
async function keypair() {
  if (!sigAlg) {
    try { await S.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']); sigAlg = 'Ed25519'; }
    catch { sigAlg = 'ECDSA'; }
    $('ix-alg').textContent = 'signatures in this browser: ' + (sigAlg === 'Ed25519' ? 'Ed25519' : 'ECDSA P-256 (no Ed25519 support)');
  }
  return S.generateKey(sigAlg === 'Ed25519' ? { name: 'Ed25519' } : { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
}
const salg = () => (sigAlg === 'Ed25519' ? 'Ed25519' : { name: 'ECDSA', hash: 'SHA-256' });
const sign = async (k, msg) => new Uint8Array(await S.sign(salg(), k.privateKey, enc.encode(msg)));
const verify = async (k, sig, msg) => S.verify(salg(), k.publicKey, sig, enc.encode(msg));

// RFC 6962 Merkle tree and inclusion proofs (RFC 9162 section 2.1.3).
async function mth(leaves) {
  if (leaves.length === 0) return sha(new Uint8Array(0));
  if (leaves.length === 1) return leaves[0];
  let k = 1; while (k * 2 < leaves.length) k *= 2;
  return sha(new Uint8Array([1]), await mth(leaves.slice(0, k)), await mth(leaves.slice(k)));
}
async function path(m, leaves) {
  if (leaves.length <= 1) return [];
  let k = 1; while (k * 2 < leaves.length) k *= 2;
  return m < k ? [...await path(m, leaves.slice(0, k)), await mth(leaves.slice(k))] : [...await path(m - k, leaves.slice(k)), await mth(leaves.slice(0, k))];
}
async function rootFromPath(m, n, leafHash, p) {
  let fn = m, sn = n - 1, r = leafHash;
  for (const h of p) {
    if (sn === 0) return null;
    if (fn & 1 || fn === sn) { r = await sha(new Uint8Array([1]), h, r); while (!(fn & 1) && fn !== 0) { fn >>= 1; sn >>= 1; } }
    else r = await sha(new Uint8Array([1]), r, h);
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 ? r : null;
}

// Shamir 2 of 3 over GF(256), polynomial 0x11b, generator 3.
const EXP = new Uint8Array(512), LOG = new Uint8Array(256);
for (let i = 0, x = 1; i < 255; i++) { EXP[i] = x; LOG[x] = i; x ^= (x << 1) ^ ((x & 0x80) ? 0x11b : 0); x &= 0xff; }
for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
const gmul = (a, b) => (a && b ? EXP[LOG[a] + LOG[b]] : 0);
const gdiv = (a, b) => (a ? EXP[LOG[a] + 255 - LOG[b]] : 0);
function split(secret) {
  const a1 = crypto.getRandomValues(new Uint8Array(secret.length));
  return [1, 2, 3].map((x) => ({ x, y: secret.map((s, i) => s ^ gmul(a1[i], x)) }));
}
function combine([p, q]) {
  // Lagrange at 0 for two points
  const lp = gdiv(q.x, p.x ^ q.x), lq = gdiv(p.x, p.x ^ q.x);
  return p.y.map((_, i) => gmul(p.y[i], lp) ^ gmul(q.y[i], lq));
}

async function leafKey(front, leaf, id) {
  for (let d = 0; d <= D; d++) {
    let seed = front.get(d + ':' + (leaf >> (D - d)));
    if (!seed) continue;
    for (let e = d; e < D; e++) seed = await hmac(seed, (leaf >> (D - e - 1)) & 1 ? 'R' : 'L');
    return hmac(seed, 'rec:' + id);
  }
  return null;
}
async function puncture(front, leaf) {
  for (let d = 0; d <= D; d++) {
    const k = d + ':' + (leaf >> (D - d)); let seed = front.get(k);
    if (!seed) continue;
    front.delete(k);
    for (let e = d; e < D; e++) {
      const bit = (leaf >> (D - e - 1)) & 1;
      front.set((e + 1) + ':' + ((leaf >> (D - e - 1)) ^ 1), await hmac(seed, bit ? 'L' : 'R'));
      const next = await hmac(seed, bit ? 'R' : 'L'); seed.fill(0); seed = next;
    }
    seed.fill(0); return true;
  }
  return false;
}
const aes = async (raw, use) => S.importKey('raw', raw, 'AES-GCM', false, [use]);
async function seal(raw, ad, pt) { const iv = crypto.getRandomValues(new Uint8Array(12)); return { iv, ct: new Uint8Array(await S.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(ad) }, await aes(raw, 'encrypt'), pt)) }; }
async function open(raw, ad, box) { return new Uint8Array(await S.decrypt({ name: 'AES-GCM', iv: box.iv, additionalData: enc.encode(ad) }, await aes(raw, 'decrypt'), box.ct)); }

let st;
async function setup() {
  const s = { act: 0, entries: [], leaves: [], cos: [], msgs: [], punctured: [], store: {}, grants: {}, flags: {}, receipt: null };
  s.witnesses = await Promise.all([1, 2, 3].map(() => keypair()));
  s.guardians = await Promise.all([1, 2, 3].map(async () => ({ key: await keypair(), front: new Map([['0:0', crypto.getRandomValues(new Uint8Array(32))]]) })));
  s.agents = { 'Health assistant': await keypair(), 'Coach app': await keypair() };
  for (const id of ['bp', 'diary']) {
    const dk = crypto.getRandomValues(new Uint8Array(32));
    const rec = await seal(dk, id, enc.encode(TEXT[id]));
    const shares = await Promise.all(split(dk).map(async (sh, g) => ({ x: sh.x, box: await seal(await leafKey(s.guardians[g].front, LEAF[id], id), id + '#' + sh.x, sh.y) })));
    dk.fill(0); // the owner's device keeps no copy of the record key
    s.store[id] = { rec, shares };
  }
  return s;
}
async function append(s, kind, body) {
  const bytes = enc.encode(JSON.stringify(body));
  s.entries.push({ kind, body });
  s.leaves.push(await sha(new Uint8Array([0]), bytes));
  s.root = await mth(s.leaves);
  const head = s.entries.length + '\n' + hex(s.root);
  s.cos = await Promise.all(s.witnesses.map((w) => sign(w, head)));
  return s.entries.length - 1;
}
async function witnessed(s, size = s.entries.length, root = s.root, cos = s.cos) {
  const head = size + '\n' + hex(root);
  let n = 0; for (let i = 0; i < 3; i++) if (await verify(s.witnesses[i], cos[i], head)) n++;
  return n;
}
async function request(s, agent, id, purpose) {
  const req = { agent, id, purpose, ts: Date.now() };
  const sig = await sign(s.agents[agent], JSON.stringify(req));
  const i = await append(s, 'read', { req, sig: short(sig) });
  return { req, i };
}
// Each guardian: inclusion in a witnessed checkpoint, then forgotten, then grant, then its share.
async function guardianRelease(s, g, { req, i }) {
  const r = await rootFromPath(i, s.leaves.length, s.leaves[i], await path(i, s.leaves));
  if (!r || hex(r) !== hex(s.root) || (await witnessed(s)) < 2) return { why: 'request not in a witnessed checkpoint' };
  const k = await leafKey(s.guardians[g].front, LEAF[req.id], req.id);
  if (!k) return { why: 'key no longer exists' };
  const grant = (s.grants[req.agent] || {})[TAG[req.id]];
  if (grant === false) return { why: 'owner denied this request' };
  if (!grant) return { why: `no grant for [${TAG[req.id]}]` };
  const sh = s.store[req.id].shares[g];
  return { share: { x: sh.x, y: await open(k, req.id + '#' + sh.x, sh.box) } };
}
async function release(s, q) {
  const res = await Promise.all([0, 1, 2].map((g) => guardianRelease(s, g, q)));
  const got = res.filter((r) => r.share).map((r) => r.share);
  if (got.length < 2) return { ok: false, why: res.find((r) => r.why).why, refused: res.filter((r) => r.why).length };
  const dk = combine(got.slice(0, 2));
  const text = dec.decode(await open(dk, q.req.id, s.store[q.req.id].rec)); dk.fill(0);
  return { ok: true, text, shares: got.length };
}

// ---------- rendering ----------
const LANES = ['Agent', 'Log', 'Witnesses', 'Guardians', 'Owner'], LX = [52, 150, 250, 352, 462], ROW = 27;
function drawSeq() {
  const svg = $('ix-seq'), H = 50 + Math.max(st.msgs.length, 1) * ROW + 6;
  svg.setAttribute('viewBox', `0 0 520 ${H}`);
  svg.textContent = '';
  const defs = el('defs');
  defs.innerHTML = '<marker id="ixa" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" class="ahead"/></marker><marker id="ixb" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" class="ahead-a"/></marker>';
  svg.append(defs);
  const lanes = el('g', { class: 'lanes' });
  LANES.forEach((n, i) => { lanes.append(el('text', { x: LX[i], y: 20 }, n)); lanes.append(el('line', { x1: LX[i], y1: 30, x2: LX[i], y2: H - 4 })); });
  svg.append(lanes);
  const g = el('g', { class: 'msgs' });
  st.msgs.forEach((m, j) => {
    const y = 52 + j * ROW, gg = el('g', { class: m.act === st.act ? 'new' : 'old' });
    if (m.self != null) {
      const x = Math.min(LX[m.self], 520 - 66);
      gg.append(el('rect', { x: x - 64, y: y - 15, width: 128, height: 21, rx: 3, class: 'self' }));
      const t = el('text', { x, y: y - 1, class: 'selft' + (m.bad ? ' bad' : '') }); t.append(el('tspan', { class: 'n' }, m.act + ' '), document.createTextNode(m.t)); gg.append(t);
    } else {
      const a = LX[m.from], b = LX[m.to], dir = b > a ? 1 : -1;
      gg.append(el('line', { x1: a + 3 * dir, y1: y, x2: b - 3 * dir, y2: y, 'marker-end': m.bad ? 'url(#ixb)' : 'url(#ixa)', class: m.bad ? 'deny' : '' }));
      const t = el('text', { x: (a + b) / 2, y: y - 6 }); t.append(el('tspan', { class: 'n' }, m.act + ' '), document.createTextNode(m.t)); gg.append(t);
    }
    g.append(gg);
  });
  svg.append(g);
}
const esc = (t) => String(t).replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
const KIND = (e) => (e.kind === 'read' ? (e.body.req.agent === 'Coach app' ? 'read diary' : 'read bp') : 'forget bp, g' + e.body.guardian);
function prompt() {
  const f = st.flags;
  if (!f.decided) return 'The <b>Health assistant</b> requests your <b>blood pressure</b>, purpose: "check the trend before the visit". You are the owner: allow or deny.';
  if (f.tampered) return 'The receipt was altered after it was issued. Verify it again.';
  if (f.deleted) return 'The record is deleted. Let the agent try again, or check the deletion receipt as a third party would.';
  return 'Your decision is in the log. Let another agent try its luck, or delete the record.';
}
async function render(out) {
  const ol = $('ix-log'); ol.textContent = '';
  st.entries.forEach((e, i) => {
    const li = document.createElement('li'); if (i >= st.newFrom) li.className = 'new';
    li.innerHTML = '<span class="i"></span><span class="k"></span><span class="h"></span>';
    li.children[0].textContent = '#' + i; li.children[1].textContent = KIND(e); li.children[2].textContent = 'h ' + short(st.leaves[i]);
    ol.append(li);
  });
  $('ix-root').textContent = st.root ? short(st.root) : '(empty)';
  $('ix-size').textContent = st.entries.length;
  $('ix-cos').textContent = (st.entries.length ? await witnessed(st) : 0) + ' of 3';
  drawTree($('ix-tree'), { width: 440, depth: D, punctured: st.punctured, labels: { 2: 'bp', 5: 'diary' }, top: 18, gap: 34, r: 12 });
  if (out != null) $('ix-out').innerHTML = out;
  $('ix-prompt').innerHTML = prompt();
  const f = st.flags, on = {
    'b-allow': !f.decided, 'b-deny': !f.decided, 'b-coach': f.decided && !f.coach, 'b-del': f.decided && !f.deleted,
    'b-retry': f.deleted && !f.retried, 'b-verify': f.deleted, 'b-tamper': f.deleted && f.verified && !f.tampered, 'b-reset': true,
  };
  for (const id in on) $(id).disabled = !on[id];
  drawSeq();
}
const PURPOSE = 'check the trend before the visit';
const ACTIONS = {
  async 'b-allow'() {
    st.grants['Health assistant'] = { health: true }; st.flags.decided = true;
    const q = await request(st, 'Health assistant', 'bp', PURPOSE); const r = await release(st, q); const a = st.act;
    st.msgs.push({ act: a, from: 0, to: 1, t: 'signed request: bp, purpose' }, { act: a, from: 2, to: 1, t: 'cosign checkpoint, 3 of 3' },
      { act: a, from: 1, to: 4, t: 'owner sees request' }, { act: a, from: 4, to: 3, t: 'allow [health]' },
      { act: a, self: 3, t: 'inclusion, quorum, grant ok' }, { act: a, from: 3, to: 0, t: 'shares sealed, 3 of 3' });
    return `log #${q.i}  Health assistant asks for bp, purpose "${PURPOSE}"\nroot ${short(st.root)}, cosigned by 3 witnesses\nyou allowed it; ${r.shares} guardians released a share, the agent combined 2\n<span class="good">agent decrypts: "${esc(r.text)}"</span>`;
  },
  async 'b-deny'() {
    st.grants['Health assistant'] = { health: false }; st.flags.decided = true;
    const q = await request(st, 'Health assistant', 'bp', PURPOSE); const r = await release(st, q); const a = st.act;
    st.msgs.push({ act: a, from: 0, to: 1, t: 'signed request: bp, purpose' }, { act: a, from: 2, to: 1, t: 'cosign checkpoint, 3 of 3' },
      { act: a, from: 1, to: 4, t: 'owner sees request' }, { act: a, from: 4, to: 3, t: 'deny', bad: true },
      { act: a, self: 3, t: 'refused by ' + r.refused + ' of 3', bad: true });
    return `log #${q.i}  Health assistant asks for bp, purpose "${PURPOSE}"\nroot ${short(st.root)}, cosigned by 3 witnesses\n<span class="bad">refused: ${esc(r.why)}</span>\nThe request stays in the log even though nothing was released.`;
  },
  async 'b-coach'() {
    st.flags.coach = true;
    const q = await request(st, 'Coach app', 'diary', 'personalise tips'); const r = await release(st, q); const a = st.act;
    st.msgs.push({ act: a, from: 0, to: 1, t: 'Coach app: diary' }, { act: a, from: 0, to: 3, t: 'receipt + proof' }, { act: a, self: 3, t: 'no grant, refused', bad: true });
    return `log #${q.i}  Coach app asks for diary, purpose "personalise tips"\n<span class="bad">refused by ${r.refused} of 3 guardians: ${esc(r.why)}</span>\nThe attempt is in the log; you see it in your feed.`;
  },
  async 'b-del'() {
    st.flags.deleted = true; st.punctured.push(LEAF.bp); const a = st.act;
    const shape = (g) => sha(enc.encode([...st.guardians[g].front.keys()].sort().join(',')));
    let first = null;
    for (let g = 0; g < 3; g++) {
      const before = short(await shape(g)); await puncture(st.guardians[g].front, LEAF.bp); const after = short(await shape(g));
      const stmt = { guardian: g + 1, id: 'bp', leaf: LEAF.bp, before, after };
      const sig = await sign(st.guardians[g].key, JSON.stringify(stmt));
      const i = await append(st, 'forget', stmt);
      if (!first) first = { stmt, sig, i };
    }
    st.receipt = { ...first, size: st.entries.length, root: st.root, path: await path(first.i, st.leaves), cos: st.cos.slice() };
    st.msgs.push({ act: a, from: 4, to: 3, t: 'forget bp' }, { act: a, self: 3, t: 'each punctures leaf 2' }, { act: a, from: 3, to: 1, t: '3 signed forget statements' }, { act: a, from: 2, to: 1, t: 'cosign checkpoint' });
    const s1 = st.receipt.stmt;
    return `log #${first.i}..#${first.i + 2}  forget bp, leaf ${LEAF.bp}, by 3 of 3 guardians\nreceipt (guardian 1): frontier ${s1.before} -> ${s1.after}\nstored nodes now: ${[...st.guardians[0].front.keys()].sort().join(' ')}\nNo stored seed derives leaf 2 any more.`;
  },
  async 'b-retry'() {
    st.flags.retried = true;
    const q = await request(st, 'Health assistant', 'bp', 'one more look'); const r = await release(st, q); const a = st.act;
    st.msgs.push({ act: a, from: 0, to: 1, t: 'request: bp again' }, { act: a, from: 0, to: 3, t: 'receipt + proof' }, { act: a, self: 3, t: 'no key, refused', bad: true }, { act: a, from: 1, to: 4, t: 'warning to owner', bad: true });
    return `log #${q.i}  Health assistant asks for bp again\n<span class="bad">refused by ${r.refused} of 3 guardians: ${esc(r.why)}</span>\nOwner feed: warning, a deleted record was requested.`;
  },
  async 'b-verify'() {
    st.flags.verified = true;
    const rc = st.receipt, a = st.act;
    const sigOk = await verify(st.guardians[0].key, rc.sig, JSON.stringify(rc.stmt));
    const leafHash = await sha(new Uint8Array([0]), enc.encode(JSON.stringify(rc.stmt)));
    const r = await rootFromPath(rc.i, rc.size, leafHash, rc.path);
    const incl = !!r && hex(r) === hex(rc.root);
    const n = await witnessed(st, rc.size, rc.root, rc.cos);
    const ok = sigOk && incl && n >= 2;
    st.msgs.push({ act: a, self: 4, t: ok ? 'receipt verified' : 'receipt rejected', bad: !ok });
    const mark = (b) => (b ? 'valid' : '<span class="bad">INVALID</span>');
    return `checking with public keys only, no access to the data:\nguardian 1 signature on the statement: ${mark(sigOk)}\ninclusion of #${rc.i} under root ${short(rc.root)}: ${mark(incl)}\nwitness cosignatures on that checkpoint: ${n} of 3 (2 required)\n<span class="${ok ? 'good' : 'bad'}">forget receipt ${ok ? 'verified' : 'NOT verified'}</span>`;
  },
  async 'b-tamper'() {
    st.flags.tampered = true; const a = st.act;
    st.receipt = { ...st.receipt, stmt: { ...st.receipt.stmt, id: 'diary', leaf: LEAF.diary } };
    st.msgs.push({ act: a, self: 4, t: 'receipt altered', bad: true });
    return 'Someone edits the receipt to claim the diary was deleted instead:\n{ id: "bp", leaf: 2 }  ->  { id: "diary", leaf: 5 }\nPress Verify receipt.';
  },
};
async function reset() {
  for (const b of document.querySelectorAll('.ix-ctl button, #b-reset')) b.disabled = true;
  st = await setup(); st.newFrom = 0;
  await render('Two records, blood pressure [health] and diary [diary], are encrypted.\nEach record key was split 2 of 3 across three guardians, then erased.\nThe log is empty.');
}
for (const id in ACTIONS) {
  $(id).addEventListener('click', async () => {
    for (const b of document.querySelectorAll('.ix-ctl button, #b-reset')) b.disabled = true;
    try { st.act++; st.newFrom = st.entries.length; const out = await ACTIONS[id](); await render(out); }
    catch (e) { $('ix-out').textContent = 'Error: ' + e.message; $('b-reset').disabled = false; }
  });
}
$('b-reset').addEventListener('click', reset);
reset().catch((e) => { $('ix-out').textContent = 'This browser lacks the WebCrypto support the figure needs: ' + e.message; });
})();
