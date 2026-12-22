// P-256 and the hashes the 6529 wallet's keys need, in plain JavaScript
// (DESIGN.md B3, B6): SHA-256, SHA-512, HMAC-SHA-256, the curve (a = -3),
// compressed points, RFC 6979 signing with low s, and verification. The
// page fetches nothing, and the browser's WebCrypto can't take a raw P-256
// scalar without its public point, so the recovery code's key lives here.
//
// Timing: BigInt arithmetic is not constant-time. The one secret this file
// handles is the recovery code's key, which the page derives from the code
// the person types, uses for at most a few signatures in that page, and then
// forgets. Reading it through timing needs code running on the same device
// and measuring many signatures with one key; such code could read the typed
// code directly. So this adds no exposure the typed code doesn't already
// have. Passkeys sign inside the authenticator; this file only checks them.
//
// Deterministic nonces (RFC 6979) make every signature reproducible, so the
// spec's vectors check this code byte for byte.

import { keccak256 } from "./chain.js";

// ---------------------------------------------------------------- bytes
export const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export const hex0x = (b) => "0x" + toHex(b);
export function fromHex(s) {
  const t = String(s).replace(/^0x/i, "");
  if (t.length % 2 || /[^0-9a-fA-F]/.test(t)) throw new Error("not hex");
  const out = new Uint8Array(t.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(t.slice(2 * i, 2 * i + 2), 16);
  return out;
}
export function concat(...parts) {
  const n = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
export const ascii = (s) => Uint8Array.from(String(s), (c) => c.charCodeAt(0) & 0xff);
export const sameBytes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
export function bigOf(b) {
  let n = 0n;
  for (const x of b) n = (n << 8n) | BigInt(x);
  return n;
}
export function bytesOf(n, len = 32) {
  const out = new Uint8Array(len);
  for (let i = len - 1; i >= 0; i--) { out[i] = Number(n & 0xffn); n >>= 8n; }
  if (n) throw new Error("number too large");
  return out;
}
export const keccak = (b) => fromHex(keccak256(b));

// ---------------------------------------------------------------- SHA-256
const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
export function sha256(msg) {
  const m = msg instanceof Uint8Array ? msg : Uint8Array.from(msg);
  const bits = m.length * 8;
  const padded = new Uint8Array(((m.length + 9 + 63) >> 6) << 6);
  padded.set(m);
  padded[m.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 8, Math.floor(bits / 0x100000000));
  dv.setUint32(padded.length - 4, bits >>> 0);
  const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const W = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + 4 * i);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
      const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const t1 = (h + S1 + ((e & f) ^ (~e & g)) + K256[i] + W[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(4 * i, H[i]);
  return out;
}

export function hmacSha256(key, msg) {
  let k = key.length > 64 ? sha256(key) : key;
  const pad = new Uint8Array(64);
  pad.set(k);
  const ipad = pad.map((x) => x ^ 0x36), opad = pad.map((x) => x ^ 0x5c);
  return sha256(concat(opad, sha256(concat(ipad, msg))));
}

// ---------------------------------------------------------------- SHA-512
// 64-bit words as BigInt: slow, and used once per typed recovery code.
const K512 = [
  "428a2f98d728ae22", "7137449123ef65cd", "b5c0fbcfec4d3b2f", "e9b5dba58189dbbc", "3956c25bf348b538", "59f111f1b605d019", "923f82a4af194f9b", "ab1c5ed5da6d8118",
  "d807aa98a3030242", "12835b0145706fbe", "243185be4ee4b28c", "550c7dc3d5ffb4e2", "72be5d74f27b896f", "80deb1fe3b1696b1", "9bdc06a725c71235", "c19bf174cf692694",
  "e49b69c19ef14ad2", "efbe4786384f25e3", "0fc19dc68b8cd5b5", "240ca1cc77ac9c65", "2de92c6f592b0275", "4a7484aa6ea6e483", "5cb0a9dcbd41fbd4", "76f988da831153b5",
  "983e5152ee66dfab", "a831c66d2db43210", "b00327c898fb213f", "bf597fc7beef0ee4", "c6e00bf33da88fc2", "d5a79147930aa725", "06ca6351e003826f", "142929670a0e6e70",
  "27b70a8546d22ffc", "2e1b21385c26c926", "4d2c6dfc5ac42aed", "53380d139d95b3df", "650a73548baf63de", "766a0abb3c77b2a8", "81c2c92e47edaee6", "92722c851482353b",
  "a2bfe8a14cf10364", "a81a664bbc423001", "c24b8b70d0f89791", "c76c51a30654be30", "d192e819d6ef5218", "d69906245565a910", "f40e35855771202a", "106aa07032bbd1b8",
  "19a4c116b8d2d0c8", "1e376c085141ab53", "2748774cdf8eeb99", "34b0bcb5e19b48a8", "391c0cb3c5c95a63", "4ed8aa4ae3418acb", "5b9cca4f7763e373", "682e6ff3d6b2b8a3",
  "748f82ee5defb2fc", "78a5636f43172f60", "84c87814a1f0ab72", "8cc702081a6439ec", "90befffa23631e28", "a4506cebde82bde9", "bef9a3f7b2c67915", "c67178f2e372532b",
  "ca273eceea26619c", "d186b8c721c0c207", "eada7dd6cde0eb1e", "f57d4f7fee6ed178", "06f067aa72176fba", "0a637dc5a2c898a6", "113f9804bef90dae", "1b710b35131c471b",
  "28db77f523047d84", "32caab7b40c72493", "3c9ebe0a15c9bebc", "431d67c49c100d4c", "4cc5d4becb3e42b6", "597f299cfc657e2a", "5fcb6fab3ad6faec", "6c44198c4a475817",
].map((x) => BigInt("0x" + x));
const M64 = (1n << 64n) - 1n;
export function sha512(msg) {
  const m = msg instanceof Uint8Array ? msg : Uint8Array.from(msg);
  const padded = new Uint8Array(((m.length + 17 + 127) >> 7) << 7);
  padded.set(m);
  padded[m.length] = 0x80;
  padded.set(bytesOf(BigInt(m.length) * 8n, 16), padded.length - 16);
  const H = ["6a09e667f3bcc908", "bb67ae8584caa73b", "3c6ef372fe94f82b", "a54ff53a5f1d36f1", "510e527fade682d1", "9b05688c2b3e6c1f", "1f83d9abfb41bd6b", "5be0cd19137e2179"].map((x) => BigInt("0x" + x));
  const rotr = (x, n) => ((x >> n) | (x << (64n - n))) & M64;
  const W = new Array(80);
  for (let off = 0; off < padded.length; off += 128) {
    for (let i = 0; i < 16; i++) W[i] = bigOf(padded.subarray(off + 8 * i, off + 8 * i + 8));
    for (let i = 16; i < 80; i++) {
      const s0 = rotr(W[i - 15], 1n) ^ rotr(W[i - 15], 8n) ^ (W[i - 15] >> 7n);
      const s1 = rotr(W[i - 2], 19n) ^ rotr(W[i - 2], 61n) ^ (W[i - 2] >> 6n);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) & M64;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 80; i++) {
      const S1 = rotr(e, 14n) ^ rotr(e, 18n) ^ rotr(e, 41n);
      const t1 = (h + S1 + ((e & f) ^ (~e & M64 & g)) + K512[i] + W[i]) & M64;
      const S0 = rotr(a, 28n) ^ rotr(a, 34n) ^ rotr(a, 39n);
      const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) & M64;
      h = g; g = f; f = e; e = (d + t1) & M64; d = c; c = b; b = a; a = (t1 + t2) & M64;
    }
    const add = [a, b, c, d, e, f, g, h];
    for (let i = 0; i < 8; i++) H[i] = (H[i] + add[i]) & M64;
  }
  return concat(...H.map((x) => bytesOf(x, 8)));
}

// ---------------------------------------------------------------- P-256
export const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
export const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
export const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
export const G = [0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n, 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n];
export const HALF_N = N / 2n;
const mod = (a, m = P) => { const r = a % m; return r < 0n ? r + m : r; };
export function powMod(b, e, m) {
  let r = 1n;
  b = mod(b, m);
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
}
const inv = (a, m = P) => powMod(a, m - 2n, m);

// Jacobian points (X, Y, Z); null is the point at infinity.
function jDouble(p) {
  if (!p) return null;
  const [X, Y, Z] = p;
  if (Y === 0n) return null;
  const Z2 = (Z * Z) % P;
  const M = (3n * mod(X - Z2) * mod(X + Z2)) % P;      // a = -3
  const Y2 = (Y * Y) % P;
  const S = (4n * X * Y2) % P;
  const X3 = mod(M * M - 2n * S);
  const Y3 = mod(M * (S - X3) - 8n * Y2 * Y2);
  const Z3 = (2n * Y * Z) % P;
  return [X3, Y3, Z3];
}
function jAdd(p, q) {
  if (!p) return q;
  if (!q) return p;
  const [X1, Y1, Z1] = p, [X2, Y2, Z2] = q;
  const Z1s = (Z1 * Z1) % P, Z2s = (Z2 * Z2) % P;
  const U1 = (X1 * Z2s) % P, U2 = (X2 * Z1s) % P;
  const S1 = (Y1 * Z2s * Z2) % P, S2 = (Y2 * Z1s * Z1) % P;
  if (U1 === U2) return S1 === S2 ? jDouble(p) : null;
  const H = mod(U2 - U1), R = mod(S2 - S1);
  const H2 = (H * H) % P, H3 = (H2 * H) % P;
  const X3 = mod(R * R - H3 - 2n * U1 * H2);
  const Y3 = mod(R * (U1 * H2 - X3) - S1 * H3);
  const Z3 = (H * Z1 * Z2) % P;
  return [X3, Y3, Z3];
}
function affine(p) {
  if (!p) return null;
  const zi = inv(p[2]);
  const zi2 = (zi * zi) % P;
  return [(p[0] * zi2) % P, (p[1] * zi2 * zi) % P];
}
export function mul(k, pt) {
  let r = null, a = [pt[0], pt[1], 1n];
  k = mod(k, N);
  while (k > 0n) {
    if (k & 1n) r = jAdd(r, a);
    a = jDouble(a);
    k >>= 1n;
  }
  return affine(r);
}
// u1 G + u2 Q, for verification
function mulAdd(u1, u2, q) {
  return affine(jAdd(mul1(u1, G), mul1(u2, q)));
}
function mul1(k, pt) {
  let r = null, a = [pt[0], pt[1], 1n];
  while (k > 0n) {
    if (k & 1n) r = jAdd(r, a);
    a = jDouble(a);
    k >>= 1n;
  }
  return r;
}
export const onCurve = ([x, y]) => mod(y * y - (x * x * x - 3n * x + B)) === 0n;
export const publicOf = (d) => mul(d, G);

export const compress = ([x, y]) => concat([y & 1n ? 3 : 2], bytesOf(x));
export function uncompressed([x, y]) { return concat([4], bytesOf(x), bytesOf(y)); }
// A SEC1 compressed point, or an Error naming what is wrong (B3 keyType 5
// steps 1 and 2).
export function decompress(b) {
  if (!(b instanceof Uint8Array) || b.length !== 33 || (b[0] !== 2 && b[0] !== 3)) throw new Error("length or prefix");
  const x = bigOf(b.subarray(1));
  if (x >= P) throw new Error("x not below p");
  const y2 = mod(x * x * x - 3n * x + B);
  let y = powMod(y2, (P + 1n) / 4n, P);
  if ((y * y) % P !== y2) throw new Error("x is not on the curve");
  if ((y & 1n) !== BigInt(b[0] & 1)) y = P - y;
  return [x, y];
}

// RFC 6979 3.2 with HMAC-SHA-256, q = n; h1 = SHA-256(message).
function rfc6979K(d, h1) {
  const x = bytesOf(d), h = bytesOf(mod(bigOf(h1), N));
  let v = new Uint8Array(32).fill(1), k = new Uint8Array(32);
  k = hmacSha256(k, concat(v, [0], x, h));
  v = hmacSha256(k, v);
  k = hmacSha256(k, concat(v, [1], x, h));
  v = hmacSha256(k, v);
  for (;;) {
    v = hmacSha256(k, v);
    const t = bigOf(v);
    if (t >= 1n && t < N) return t;
    k = hmacSha256(k, concat(v, [0]));
    v = hmacSha256(k, v);
  }
}
// ECDSA over P-256 with SHA-256 of `message`, RFC 6979's k: {r, s} with s as
// computed (signRaw) or replaced by n - s when above n/2 (sign, as the
// chain takes it: B3 keyType 5 step 3).
export function signRaw(d, message) {
  const h1 = sha256(message);
  const e = bigOf(h1);
  const k = rfc6979K(d, h1);
  const r = mod(mul(k, G)[0], N);
  const s = mod(inv(k, N) * (e + r * d), N);
  if (!r || !s) throw new Error("signature failed");
  return { r, s };
}
export function sign(d, message) {
  let { r, s } = signRaw(d, message);
  if (s > HALF_N) s = N - s;
  return concat(bytesOf(r), bytesOf(s));
}
// ECDSA verification with e already the integer of the hash.
export function verifyE(q, e, r, s) {
  if (r < 1n || r >= N || s < 1n || s >= N) return false;
  const w = inv(s, N);
  const x = mulAdd(mod(e * w, N), mod(r * w, N), q);
  return !!x && mod(x[0], N) === r;
}

// The public keys that (r, s) over e could have come from: what a passkey's
// assertion reveals when the page has lost its record of the key. Up to two
// (x = r; x = r + n is below p only with negligible chance, and checked).
export function recoverCandidates(e, r, s) {
  const out = [];
  for (const x of [r, r + N]) {
    if (x >= P) continue;
    for (const prefix of [2, 3]) {
      let R;
      try { R = decompress(concat([prefix], bytesOf(x))); } catch (_) { continue; }
      const ri = inv(r, N);
      const sR = mul1(s, R), eG = mul1(mod(-e, N), G);
      const q = affine(jAdd(sR, eG));
      if (!q) continue;
      out.push(mul(ri, q));
    }
  }
  return out;
}

// DER-encoded ECDSA (what WebAuthn returns) to r and s.
export function derToRS(der) {
  const b = der instanceof Uint8Array ? der : new Uint8Array(der);
  let i = 0;
  const fail = () => { throw new Error("not a DER signature"); };
  if (b[i++] !== 0x30) fail();
  let len = b[i++];
  if (len & 0x80) { const n = len & 0x7f; if (n !== 1) fail(); len = b[i++]; }
  if (i + len !== b.length) fail();
  const int = () => {
    if (b[i++] !== 0x02) fail();
    const n = b[i++];
    if (!n || i + n > b.length) fail();
    const v = bigOf(b.subarray(i, i + n));
    i += n;
    return v;
  };
  const r = int(), s = int();
  if (i !== b.length) fail();
  return { r, s };
}
// 64 bytes r || s with s low.
export function lowS64(r, s) {
  if (s > HALF_N) s = N - s;
  return concat(bytesOf(r), bytesOf(s));
}

// ---------------------------------------------------------------- tagged hashes (B3)
const word = (n) => bytesOf(BigInt(n));
export const tag = (name) => keccak(ascii(name));
// H(name, uint8 keyType, bytes data): abi.encode of the tag, the type, and
// one dynamic bytes field (offset word 0x60, its length, the data padded).
export function hBytes(name, keyType, data) {
  const pad = new Uint8Array((32 - (data.length % 32)) % 32);
  return keccak(concat(tag(name), word(keyType), word(0x60), word(data.length), data, pad));
}
// last20(keccak256(H("6529.KeyAddress.v1", keyType, keyDesc))), as 0x and 40 hex digits.
export const keyAddress = (keyType, keyDesc) => hex0x(keccak(hBytes("6529.KeyAddress.v1", keyType, keyDesc)).subarray(12));
// ObjectId = H("6529.ObjectId.v1", bytes32 txId, uint32 subIndex, uint16 kind):
// what a transaction creates; a new identity is ObjectId(txId, 0, 0x0101).
export const objectId = (txId, sub, kind) => hex0x(keccak(concat(tag("6529.ObjectId.v1"), txId instanceof Uint8Array ? txId : fromHex(txId), word(sub), word(kind))));
// H("6529.TxBatch.v1", list<bytes32> batch): the tag and a bytes32[] (offset
// word 0x40, the count, the ids).
export function batchChallenge(batch) {
  const ids = batch.map((x) => (x instanceof Uint8Array ? x : fromHex(x)));
  return keccak(concat(tag("6529.TxBatch.v1"), word(0x40), word(ids.length), ...ids));
}
