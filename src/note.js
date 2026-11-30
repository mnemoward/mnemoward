// C2SP formats so that real witnesses (witness-network.org) can cosign our log.
//   signed note        https://c2sp.org/signed-note
//   checkpoint         https://c2sp.org/tlog-checkpoint
//   cosignature/v1     https://c2sp.org/tlog-cosignature (0x04 Ed25519, 0x06 ML-DSA-44)
//   add-checkpoint     https://c2sp.org/tlog-witness (request and response bodies)
// Base64 here is STANDARD base64 with padding (not base64url), as C2SP requires.
// The em dash (U+2014) in signature lines is part of the format.
'use strict';
const crypto = require('crypto');

const EM = '\u2014';
const T_ED25519 = 0x01, T_COSIG_ED25519 = 0x04, T_COSIG_MLDSA44 = 0x06;
const MLDSA44_SPKI_PREFIX = Buffer.from('30820532300b06096086480165030403110382052100', 'hex');
const MLDSA44_PUB_LEN = 1312;

const b64 = (buf) => Buffer.from(buf).toString('base64');
function unb64(s) {
  const b = Buffer.from(s, 'base64');
  if (b64(b) !== s) throw new Error('non-canonical base64');
  return b;
}
const sha256 = (...parts) => crypto.createHash('sha256').update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest();
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };

function checkName(name) {
  if (!name || /[\s+]/u.test(name) || /[\x00-\x1f]/.test(name) || Buffer.byteLength(name) > 255) throw new Error('bad key name');
}
// key ID = SHA-256(key name || 0x0A || signature type || public key)[:4]
const keyId = (name, type, pub) => sha256(Buffer.from(name), Buffer.from([0x0a, type]), pub).subarray(0, 4);
const vkeyOf = (name, type, pub) => `${name}+${keyId(name, type, pub).toString('hex')}+${b64(Buffer.concat([Buffer.from([type]), pub]))}`;

const edPubRaw = (pubKeyObj) => Buffer.from(pubKeyObj.export({ format: 'jwk' }).x, 'base64url');
const edPubFromRaw = (raw) => crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(raw).toString('base64url') }, format: 'jwk' });
const edPrivFromSeed = (seed) => crypto.createPrivateKey({
  key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
const mldsaPubRaw = (pubKeyObj) => pubKeyObj.export({ format: 'der', type: 'spki' }).subarray(MLDSA44_SPKI_PREFIX.length);
const mldsaPubFromRaw = (raw) => crypto.createPublicKey({ key: Buffer.concat([MLDSA44_SPKI_PREFIX, raw]), format: 'der', type: 'spki' });

// ---------- vkeys ----------
function parseVkey(vkey) {
  const parts = vkey.split('+');
  if (parts.length > 3) parts.splice(2, parts.length - 2, parts.slice(2).join('+')); // base64 may contain '+'
  if (parts.length !== 3) throw new Error('bad vkey');
  const [name, hex, data] = parts;
  checkName(name);
  if (!/^[0-9a-f]{8}$/.test(hex)) throw new Error('bad vkey id');
  const raw = unb64(data);
  const type = raw[0], pub = raw.subarray(1);
  if (type === T_ED25519 || type === T_COSIG_ED25519) { if (pub.length !== 32) throw new Error('bad Ed25519 key length'); }
  else if (type === T_COSIG_MLDSA44) { if (pub.length !== MLDSA44_PUB_LEN) throw new Error('bad ML-DSA-44 key length'); }
  else throw new Error('unsupported signature type ' + type);
  if (!keyId(name, type, pub).equals(Buffer.from(hex, 'hex'))) throw new Error('vkey id does not match key');
  return { name, id: Buffer.from(hex, 'hex'), type, pub };
}

// ---------- note signer (type 0x01, used by the log) ----------
class NoteSigner {
  constructor(name, privateKey) {
    checkName(name);
    this.name = name; this.priv = privateKey;
    this.pubRaw = edPubRaw(crypto.createPublicKey(privateKey));
    this.id = keyId(name, T_ED25519, this.pubRaw);
  }
  static generate(name) { return new NoteSigner(name, crypto.generateKeyPairSync('ed25519').privateKey); }
  // Go x/mod/sumdb/note private key: PRIVATE+KEY+name+hash+base64(0x01 || 32-byte seed)
  static fromSkey(skey) {
    const p = skey.split('+');
    if (p.length > 5) p.splice(4, p.length - 4, p.slice(4).join('+')); // base64 may contain '+'
    if (p.length !== 5 || p[0] !== 'PRIVATE' || p[1] !== 'KEY') throw new Error('bad skey');
    const raw = unb64(p[4]);
    if (raw[0] !== T_ED25519 || raw.length !== 33) throw new Error('bad skey key');
    const s = new NoteSigner(p[2], edPrivFromSeed(raw.subarray(1)));
    if (s.id.toString('hex') !== p[3]) throw new Error('skey id mismatch');
    return s;
  }
  get vkey() { return vkeyOf(this.name, T_ED25519, this.pubRaw); }
  signLine(text) { return `${EM} ${this.name} ${b64(Buffer.concat([this.id, crypto.sign(null, Buffer.from(text), this.priv)]))}\n`; }
  toJSON() { return { name: this.name, priv: this.priv.export({ format: 'der', type: 'pkcs8' }).toString('base64') }; }
  static fromJSON(j) { return new NoteSigner(j.name, crypto.createPrivateKey({ key: Buffer.from(j.priv, 'base64'), format: 'der', type: 'pkcs8' })); }
}

// ---------- signed note parse / sign / verify ----------
function openNote(note) {
  if (/[\x00-\x09\x0b-\x1f]/.test(note)) throw new Error('control character in note');
  const cut = note.lastIndexOf('\n\n');
  if (cut < 0 || !note.endsWith('\n')) throw new Error('malformed note');
  const text = note.slice(0, cut + 1);
  const sigs = note.slice(cut + 2, -1).split('\n').map((line) => {
    const m = line.match(/^\u2014 (\S+) (\S+)$/u);
    if (!m) throw new Error('malformed signature line');
    const raw = unb64(m[2]);
    if (raw.length < 5) throw new Error('short signature');
    return { name: m[1], id: raw.subarray(0, 4), sig: raw.subarray(4), line: line + '\n' };
  });
  if (!sigs.length) throw new Error('note has no signatures');
  return { text, sigs };
}
function signNote(text, signers) {
  if (!text.endsWith('\n') || text.length < 2) throw new Error('malformed note');
  return text + '\n' + signers.map((s) => s.signLine(text)).join('');
}
// Verify Ed25519 (0x01) signatures from known vkeys. Per spec: a known key whose
// signature fails rejects the whole note; no verified known key rejects it too.
function verifyNote(note, vkeys) {
  const { text, sigs } = openNote(note);
  const known = vkeys.map(parseVkey).filter((k) => k.type === T_ED25519);
  const ok = [];
  for (const s of sigs) {
    const k = known.find((x) => x.name === s.name && x.id.equals(s.id));
    if (!k) continue;
    if (!crypto.verify(null, Buffer.from(text), edPubFromRaw(k.pub), s.sig)) throw new Error('invalid signature from ' + s.name);
    ok.push(s.name);
  }
  if (!ok.length) throw new Error('no signature from a known key');
  return { text, sigs, verifiedBy: ok };
}

// ---------- checkpoint text ----------
function formatCheckpoint({ origin, size, root, extensions = [] }) {
  checkName(origin);
  if (root.length !== 32) throw new Error('root must be 32 bytes');
  return [origin, String(size), b64(root), ...extensions].join('\n') + '\n';
}
function parseCheckpoint(text) {
  const lines = text.split('\n');
  if (lines.pop() !== '' || lines.length < 3) throw new Error('malformed checkpoint');
  const [origin, sizeStr, rootStr, ...extensions] = lines;
  checkName(origin);
  if (!/^(0|[1-9][0-9]*)$/.test(sizeStr)) throw new Error('bad tree size');
  const size = Number(sizeStr);
  if (!Number.isSafeInteger(size)) throw new Error('tree size too large');
  const root = unb64(rootStr);
  if (root.length !== 32) throw new Error('bad root hash');
  if (extensions.some((e) => e === '')) throw new Error('empty extension line');
  return { origin, size, root, extensions };
}

// ---------- cosigners ----------
// Ed25519 checkpoint cosignature (type 0x04): signs
//   cosignature/v1\ntime <t>\n<checkpoint text>
// ML-DSA-44 (type 0x06): signs the CosignedSubtree struct with start 0, end size.
function cosignedSubtree(cosigner, time, origin, start, end, hash) {
  return Buffer.concat([Buffer.from('subtree/v1\n\0'), Buffer.from([Buffer.byteLength(cosigner)]), Buffer.from(cosigner),
    u64(time), Buffer.from([Buffer.byteLength(origin)]), Buffer.from(origin), u64(start), u64(end), hash]);
}
const ed25519CosigMessage = (time, cpText) => Buffer.from(`cosignature/v1\ntime ${time}\n` + cpText);

class Cosigner {
  constructor(name, alg, privateKey) {
    checkName(name);
    this.name = name; this.alg = alg; this.priv = privateKey;
    const pub = crypto.createPublicKey(privateKey);
    this.type = alg === 'ml-dsa-44' ? T_COSIG_MLDSA44 : T_COSIG_ED25519;
    this.pubRaw = this.type === T_COSIG_MLDSA44 ? mldsaPubRaw(pub) : edPubRaw(pub);
    this.id = keyId(name, this.type, this.pubRaw);
  }
  static generate(name, alg = 'ed25519') { return new Cosigner(name, alg, crypto.generateKeyPairSync(alg).privateKey); }
  get vkey() { return vkeyOf(this.name, this.type, this.pubRaw); }
  // timeSec: POSIX seconds. cpText: the checkpoint note text (not the signatures).
  cosign(cpText, timeSec) {
    let sig;
    if (this.type === T_COSIG_ED25519) sig = crypto.sign(null, ed25519CosigMessage(timeSec, cpText), this.priv);
    else {
      const cp = parseCheckpoint(cpText);
      sig = crypto.sign(null, cosignedSubtree(this.name, timeSec, cp.origin, 0, cp.size, cp.root), this.priv);
    }
    return `${EM} ${this.name} ${b64(Buffer.concat([this.id, u64(timeSec), sig]))}\n`;
  }
  toJSON() { return { name: this.name, alg: this.alg, priv: this.priv.export({ format: 'der', type: 'pkcs8' }).toString('base64') }; }
  static fromJSON(j) { return new Cosigner(j.name, j.alg, crypto.createPrivateKey({ key: Buffer.from(j.priv, 'base64'), format: 'der', type: 'pkcs8' })); }
}

// Check one parsed signature line against a cosigner vkey. Returns
// { known:false } if the line is from another key, else { known:true, ok, time }.
function verifyCosignature(sigLine, vkey, cpText) {
  const k = typeof vkey === 'string' ? parseVkey(vkey) : vkey;
  if (k.name !== sigLine.name || !k.id.equals(sigLine.id)) return { known: false };
  if (sigLine.sig.length < 8) return { known: true, ok: false };
  const time = Number(sigLine.sig.readBigUInt64BE(0));
  const sig = sigLine.sig.subarray(8);
  let ok = false;
  try {
    if (k.type === T_COSIG_ED25519) ok = crypto.verify(null, ed25519CosigMessage(time, cpText), edPubFromRaw(k.pub), sig);
    else if (k.type === T_COSIG_MLDSA44) {
      const cp = parseCheckpoint(cpText);
      ok = crypto.verify(null, cosignedSubtree(k.name, time, cp.origin, 0, cp.size, cp.root), mldsaPubFromRaw(k.pub), sig);
    }
  } catch { ok = false; }
  return { known: true, ok, time };
}

// ---------- add-checkpoint bodies (tlog-witness) ----------
function formatAddCheckpoint(oldSize, proof, note) {
  if (proof.length > 63) throw new Error('consistency proof longer than 63 lines');
  return `old ${oldSize}\n` + proof.map((h) => b64(h) + '\n').join('') + '\n' + note;
}
function parseAddCheckpoint(body) {
  const cut = body.indexOf('\n\n');
  if (cut < 0) throw new Error('malformed request');
  const head = body.slice(0, cut).split('\n');
  const m = head[0].match(/^old (0|[1-9][0-9]*)$/);
  if (!m) throw new Error('bad old line');
  const proof = head.slice(1).map(unb64);
  if (proof.length > 63 || proof.some((h) => h.length !== 32)) throw new Error('bad proof');
  return { oldSize: Number(m[1]), proof, note: body.slice(cut + 2) };
}

module.exports = {
  EM, T_ED25519, T_COSIG_ED25519, T_COSIG_MLDSA44, b64, unb64, keyId, vkeyOf, parseVkey,
  NoteSigner, Cosigner, openNote, signNote, verifyNote, formatCheckpoint, parseCheckpoint,
  verifyCosignature, cosignedSubtree, formatAddCheckpoint, parseAddCheckpoint, edPubFromRaw,
};
