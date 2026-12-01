// Small crypto helpers on Node built-ins only.
// Signatures: Ed25519 or ML-DSA-44 (RM_SIG=ml-dsa-44, needs Bun or Node 24+).
// Key wrap: X25519 + HKDF-SHA256 + AES-256-GCM (ECIES style).
'use strict';
const crypto = require('crypto');

const b64 = (buf) => Buffer.from(buf).toString('base64url');
const unb64 = (s) => Buffer.from(s, 'base64url');

// Canonical JSON: keys sorted recursively (close to RFC 8785 for our simple values).
function canon(v) {
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  if (v && typeof v === 'object') {
    return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
  }
  return JSON.stringify(v);
}

// Signature scheme: Ed25519 by default, ML-DSA-44 (FIPS 204, post-quantum)
// when RM_SIG=ml-dsa-44 and the runtime supports it (Bun today, Node 24+).
const SIG = process.env.RM_SIG || 'ed25519';

// signer(alg) makes a new key; signer(alg, pkcs8b64) restores a saved one.
function signer(alg = SIG, saved = null) {
  let publicKey, privateKey;
  if (saved) {
    privateKey = crypto.createPrivateKey({ key: unb64(saved), format: 'der', type: 'pkcs8' });
    publicKey = crypto.createPublicKey(privateKey);
  } else ({ publicKey, privateKey } = crypto.generateKeyPairSync(alg));
  const pub = alg === 'ed25519'
    ? publicKey.export({ format: 'jwk' }).x
    : 'mldsa44:' + b64(publicKey.export({ format: 'der', type: 'spki' }));
  return {
    pub, alg,
    sign: (obj) => b64(crypto.sign(null, Buffer.from(canon(obj)), privateKey)),
    toJSON: () => ({ alg, priv: b64(privateKey.export({ format: 'der', type: 'pkcs8' })) }),
  };
}

function verifySig(pub, obj, sig) {
  try {
    const key = pub.startsWith('mldsa44:')
      ? crypto.createPublicKey({ key: unb64(pub.slice(8)), format: 'der', type: 'spki' })
      : crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: pub }, format: 'jwk' });
    return crypto.verify(null, Buffer.from(canon(obj)), key, unb64(sig));
  } catch { return false; }
}

function encKeypair(saved = null) {
  let publicKey, privateKey;
  if (saved) {
    privateKey = crypto.createPrivateKey({ key: unb64(saved), format: 'der', type: 'pkcs8' });
    publicKey = crypto.createPublicKey(privateKey);
  } else ({ publicKey, privateKey } = crypto.generateKeyPairSync('x25519'));
  return { pub: publicKey.export({ format: 'jwk' }).x, priv: privateKey,
    toJSON: () => b64(privateKey.export({ format: 'der', type: 'pkcs8' })) };
}
const signerFromJSON = (j) => signer(j.alg, j.priv);

function aeadSeal(key, plaintext, aad = '') {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  return { iv: b64(iv), ct: b64(ct), tag: b64(c.getAuthTag()) };
}

function aeadOpen(key, box, aad = '') {
  const d = crypto.createDecipheriv('aes-256-gcm', key, unb64(box.iv));
  d.setAAD(Buffer.from(aad));
  d.setAuthTag(unb64(box.tag));
  return Buffer.concat([d.update(unb64(box.ct)), d.final()]);
}

// Encrypt bytes to an X25519 public key.
function sealTo(recipientPub, plaintext, info) { return sealToOpenable(recipientPub, plaintext, info).box; }

// Same, and also return the ephemeral secret `esk`. Whoever gets esk can open
// this one box (and only it), so a party that already knows the plaintext can
// check that the box really holds it for recipientPub (see openWithEphemeral).
function sealToOpenable(recipientPub, plaintext, info) {
  const eph = crypto.generateKeyPairSync('x25519');
  const peer = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: recipientPub }, format: 'jwk' });
  const shared = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: peer });
  const ephPub = eph.publicKey.export({ format: 'jwk' }).x;
  const key = Buffer.from(crypto.hkdfSync('sha256', shared, Buffer.from(ephPub), Buffer.from(info), 32));
  return { box: { epk: ephPub, ...aeadSeal(key, plaintext, info) }, esk: eph.privateKey.export({ format: 'jwk' }).d };
}

// Open a box sealed to recipientPub using the sender's ephemeral secret.
// Throws unless esk matches box.epk and the box decrypts under recipientPub.
function openWithEphemeral(esk, recipientPub, box, info) {
  const priv = crypto.createPrivateKey({ key: { kty: 'OKP', crv: 'X25519', d: esk, x: box.epk }, format: 'jwk' });
  if (crypto.createPublicKey(priv).export({ format: 'jwk' }).x !== box.epk) throw new Error('ephemeral key does not match the box');
  const peer = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: recipientPub }, format: 'jwk' });
  const shared = crypto.diffieHellman({ privateKey: priv, publicKey: peer });
  const key = Buffer.from(crypto.hkdfSync('sha256', shared, Buffer.from(box.epk), Buffer.from(info), 32));
  return aeadOpen(key, box, info);
}

function openSealed(priv, box, info) {
  const peer = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: box.epk }, format: 'jwk' });
  const shared = crypto.diffieHellman({ privateKey: priv, publicKey: peer });
  const key = Buffer.from(crypto.hkdfSync('sha256', shared, Buffer.from(box.epk), Buffer.from(info), 32));
  return aeadOpen(key, box, info);
}

const hkdf = (secret, info) => Buffer.from(crypto.hkdfSync('sha256', secret, Buffer.alloc(0), Buffer.from(info), 32));

module.exports = { SIG, b64, unb64, canon, signer, signerFromJSON, verifySig, encKeypair, aeadSeal, aeadOpen, sealTo, sealToOpenable, openWithEphemeral, openSealed, hkdf };
