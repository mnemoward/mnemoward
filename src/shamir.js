// Shamir secret sharing over GF(2^8) (byte by byte, AES polynomial 0x11b).
// Only symmetric math, so it is post-quantum as is.
'use strict';
const crypto = require('crypto');

const EXP = new Uint8Array(512), LOG = new Uint8Array(256);
(() => { let x = 1; for (let i = 0; i < 255; i++) { EXP[i] = x; LOG[x] = i; x ^= (x << 1) ^ ((x & 0x80) ? 0x11b : 0); x &= 0xff; }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255]; })();
// generator 3: x*3 = x ^ (x*2)
const mul = (a, b) => (a && b ? EXP[LOG[a] + LOG[b]] : 0);
const div = (a, b) => { if (!b) throw new Error('div by 0'); return a ? EXP[LOG[a] + 255 - LOG[b]] : 0; };

// Split secret into n shares, any t of them recover it. Share x = 1..n.
function split(secret, t, n) {
  if (t < 1 || t > n || n > 255) throw new Error('bad t/n');
  const coef = crypto.randomBytes((t - 1) * secret.length);
  const shares = [];
  for (let x = 1; x <= n; x++) {
    const y = Buffer.alloc(secret.length);
    for (let b = 0; b < secret.length; b++) {
      let acc = 0; // Horner: a_{t-1} x^{t-1} + ... + a_1 x + s
      for (let j = t - 2; j >= 0; j--) acc = mul(acc ^ coef[j * secret.length + b], x);
      y[b] = acc ^ secret[b];
    }
    shares.push({ x, y });
  }
  coef.fill(0);
  return shares;
}

// Lagrange interpolation at 0 from exactly the given shares (distinct x).
function combine(shares) {
  const xs = shares.map((s) => s.x);
  if (new Set(xs).size !== xs.length) throw new Error('duplicate share');
  const len = shares[0].y.length, out = Buffer.alloc(len);
  for (let i = 0; i < shares.length; i++) {
    let li = 1;
    for (let j = 0; j < shares.length; j++) if (j !== i) li = mul(li, div(xs[j], xs[j] ^ xs[i]));
    for (let b = 0; b < len; b++) out[b] ^= mul(shares[i].y[b], li);
  }
  return out;
}

module.exports = { split, combine };
