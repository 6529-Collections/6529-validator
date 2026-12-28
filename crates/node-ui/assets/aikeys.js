import { tr } from "./language.js";
// 6529 AI's serving keys and key lists as the chain checks them (P61 1.17;
// 6529 AI's chain transactions), for the provider screens
// (providers.js): an Ed25519 key's enrollment rule and a proof of
// possession checked under ZIP-215, a signed key list's wallet signature
// recovered (secp256k1), the ChainServingGrant typed data the wallet signs,
// and the contact addresses and document ID a listing carries. The page
// loads no crypto library: this is plain BigInt arithmetic, slower than
// native code, and a key list has at most 60 keys and 24 proofs.
//
// Every rule here is the chain's own (chain-tx ai_ops.rs, sig.rs, ids.rs);
// tools/providers30.test.mjs holds each against 6529 AI's vectors.

import { keccak256, eip712Digest, isAddress } from "./chain.js";

// ---------------------------------------------------------------- bytes
// "0x…" (or bare) hex to bytes; null for anything else.
export function hexBytes(x) {
  const s = String(x == null ? "" : x).replace(/^0x/i, "");
  if (s.length % 2 || /[^0-9a-fA-F]/.test(s)) return null;
  const out = new Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}
export const toHex = (b) => "0x" + b.map((x) => x.toString(16).padStart(2, "0")).join("");
const keccak = (b) => hexBytes(keccak256(b));
const utf8 = (s) => [...new TextEncoder().encode(String(s))];
const leInt = (b) => { let v = 0n; for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]); return v; };
const beInt = (b) => { let v = 0n; for (const x of b) v = (v << 8n) | BigInt(x); return v; };
const leBytes = (v, n) => { const o = []; for (let i = 0; i < n; i++) { o.push(Number(v & 0xffn)); v >>= 8n; } return o; };
const beBytes = (v, n) => leBytes(v, n).reverse();
const word32 = (b) => [...new Array(32 - b.length).fill(0), ...b];

// ---------------------------------------------------------------- tagged hashes
// H(name, words…): keccak256 of TAG(name), keccak256 of the name, then
// each 32-byte word (chain-tx hash.rs Abi).
export const tagged = (name, ...words) => keccak([...keccak(utf8(name)), ...words.flat()]);
// registryDomain("6529-ai"): the salt of 6529 AI's EIP-712 domain and the
// first word of a key's proof, the same on every network.
export const REGISTRY_DOMAIN_AI = toHex(tagged("6529.RegistryDomain.v1", keccak(utf8("6529-ai"))));
// What a serving key signs to prove it serves `account` on this network:
// H("6529.AI.ServingKeyPoP.v1", registryDomain, NETWORK_ID, publicKey,
// account). Bytes, or null for a malformed input.
export function popDigest(networkId, publicKey, account) {
  const n = hexBytes(networkId), k = hexBytes(publicKey), a = hexBytes(account);
  if (!n || n.length !== 32 || !k || k.length !== 32 || !a || a.length !== 20) return null;
  return tagged("6529.AI.ServingKeyPoP.v1", hexBytes(REGISTRY_DOMAIN_AI), n, k, word32(a));
}

// ---------------------------------------------------------------- SHA-512 (Ed25519's hash)
const M64 = (1n << 64n) - 1n;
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
const rotr = (x, n) => ((x >> BigInt(n)) | (x << BigInt(64 - n))) & M64;
export function sha512(bytes) {
  const H = [0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n, 0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n];
  const msg = [...bytes, 0x80];
  while (msg.length % 128 !== 112) msg.push(0);
  msg.push(...beBytes(BigInt(bytes.length) * 8n, 16));
  const W = new Array(80);
  for (let off = 0; off < msg.length; off += 128) {
    for (let t = 0; t < 16; t++) W[t] = beInt(msg.slice(off + 8 * t, off + 8 * t + 8));
    for (let t = 16; t < 80; t++) {
      const s0 = rotr(W[t - 15], 1) ^ rotr(W[t - 15], 8) ^ (W[t - 15] >> 7n);
      const s1 = rotr(W[t - 2], 19) ^ rotr(W[t - 2], 61) ^ (W[t - 2] >> 6n);
      W[t] = (W[t - 16] + s0 + W[t - 7] + s1) & M64;
    }
    let [a, b, c, d, e, f, g, hh] = H;
    for (let t = 0; t < 80; t++) {
      const t1 = (hh + (rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41)) + ((e & f) ^ (~e & M64 & g)) + K512[t] + W[t]) & M64;
      const t2 = ((rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39)) + ((a & b) ^ (a & c) ^ (b & c))) & M64;
      hh = g; g = f; f = e; e = (d + t1) & M64; d = c; c = b; b = a; a = (t1 + t2) & M64;
    }
    [a, b, c, d, e, f, g, hh].forEach((v, i) => { H[i] = (H[i] + v) & M64; });
  }
  return H.flatMap((v) => beBytes(v, 8));
}

// ---------------------------------------------------------------- Ed25519
// The curve -x² + y² = 1 + d·x²·y² over p = 2^255 - 19, points in extended
// coordinates [X, Y, Z, T] (x = X/Z, y = Y/Z, x·y = T/Z).
const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const md = (a, m = P) => { const r = a % m; return r < 0n ? r + m : r; };
const pow = (b, e, m = P) => { let r = 1n; b = md(b, m); while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; } return r; };
const D = md(-121665n * pow(121666n, P - 2n));
const D2 = md(2n * D);
const SQRT_M1 = pow(2n, (P - 1n) / 4n);
const ID_POINT = [0n, 1n, 1n, 0n];
// The unified addition for a = -1 (add-2008-hwcd-3): complete on this
// curve, doubling included.
function eAdd(p, q) {
  const [X1, Y1, Z1, T1] = p, [X2, Y2, Z2, T2] = q;
  const a = md((Y1 - X1) * (Y2 - X2)), b = md((Y1 + X1) * (Y2 + X2));
  const c = md(T1 * D2 * T2), d = md(2n * Z1 * Z2);
  const e = b - a, f = d - c, g = d + c, h = b + a;
  return [md(e * f), md(g * h), md(f * g), md(e * h)];
}
const eNeg = ([X, Y, Z, T]) => [md(-X), Y, Z, md(-T)];
function eMul(k, p) {
  let r = ID_POINT, q = p;
  for (let n = k; n > 0n; n >>= 1n) { if (n & 1n) r = eAdd(r, q); q = eAdd(q, q); }
  return r;
}
const eIsIdentity = ([X, Y, Z]) => md(X) === 0n && md(Y - Z) === 0n;
const eDouble = (p) => eAdd(p, p);
const eTimes8 = (p) => eDouble(eDouble(eDouble(p)));
// A 32-byte encoding decoded as the chain's library does (ZIP-215): y may
// be p or above, and x = 0 may carry the sign bit. Null when no point has
// that y.
function eDecode(b) {
  if (!b || b.length !== 32) return null;
  const sign = BigInt(b[31] >> 7);
  const y = md(leInt([...b.slice(0, 31), b[31] & 0x7f]));
  const yy = md(y * y), u = md(yy - 1n), v = md(D * yy + 1n);
  let x = md(u * pow(v, 3n) * pow(u * pow(v, 7n), (P - 5n) / 8n));
  const vxx = md(v * x * x);
  if (vxx !== u) { if (vxx === md(-u)) x = md(x * SQRT_M1); else return null; }
  if ((x & 1n) !== sign) x = md(-x);
  return [x, y, 1n, md(x * y)];
}
function eEncode([X, Y, Z]) {
  const zi = pow(Z, P - 2n), x = md(X * zi), y = md(Y * zi);
  const b = leBytes(y, 32);
  b[31] |= Number(x & 1n) << 7;
  return b;
}
const BASE = eDecode(hexBytes("0x58" + "66".repeat(31)));

// Whether a 32-byte key passes the chain's rule for enrolling an Ed25519
// key (chain-tx sig.rs is_enrollable_ed25519_key): it decodes, its
// encoding is the canonical one, and [8]A is not the identity.
export function enrollable(publicKey) {
  const b = Array.isArray(publicKey) ? publicKey : hexBytes(publicKey);
  const A = eDecode(b);
  if (!A) return false;
  if (toHex(eEncode(A)) !== toHex(b)) return false;
  return !eIsIdentity(eTimes8(A));
}

// Ed25519 under ZIP-215, as the chain checks a proof (chain-tx sig.rs
// verify_ed25519): S below the group order, A and R decoded as above, and
// [8](S·B - k·A - R) the identity, k = SHA-512(R || A || message) mod L.
export function verifyEd25519(publicKey, message, signature) {
  const a = Array.isArray(publicKey) ? publicKey : hexBytes(publicKey);
  const sig = Array.isArray(signature) ? signature : hexBytes(signature);
  if (!a || a.length !== 32 || !sig || sig.length !== 64) return false;
  const s = leInt(sig.slice(32));
  if (s >= L) return false;
  const A = eDecode(a), R = eDecode(sig.slice(0, 32));
  if (!A || !R) return false;
  const k = md(leInt(sha512([...sig.slice(0, 32), ...a, ...message])), L);
  const sum = eAdd(eAdd(eMul(s, BASE), eMul(k, eNeg(A))), eNeg(R));
  return eIsIdentity(eTimes8(sum));
}

// ---------------------------------------------------------------- secp256k1 (a wallet's signature)
const SP = (1n << 256n) - (1n << 32n) - 977n;
export const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n, 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n, 1n];
const sm = (a) => md(a, SP);
// Jacobian coordinates [X, Y, Z]; Z = 0 is the point at infinity.
function jDouble([X, Y, Z]) {
  if (Y === 0n || Z === 0n) return [0n, 1n, 0n];
  const YY = sm(Y * Y), S = sm(4n * X * YY), M = sm(3n * X * X);
  const X3 = sm(M * M - 2n * S);
  return [X3, sm(M * (S - X3) - 8n * YY * YY), sm(2n * Y * Z)];
}
function jAdd(p, q) {
  if (p[2] === 0n) return q;
  if (q[2] === 0n) return p;
  const [X1, Y1, Z1] = p, [X2, Y2, Z2] = q;
  const Z1Z1 = sm(Z1 * Z1), Z2Z2 = sm(Z2 * Z2);
  const U1 = sm(X1 * Z2Z2), U2 = sm(X2 * Z1Z1), S1 = sm(Y1 * Z2 * Z2Z2), S2 = sm(Y2 * Z1 * Z1Z1);
  if (U1 === U2) return S1 === S2 ? jDouble(p) : [0n, 1n, 0n];
  const H = sm(U2 - U1), R = sm(S2 - S1), HH = sm(H * H), HHH = sm(H * HH), V = sm(U1 * HH);
  const X3 = sm(R * R - HHH - 2n * V);
  return [X3, sm(R * (V - X3) - S1 * HHH), sm(H * Z1 * Z2)];
}
function jMul(k, p) {
  let r = [0n, 1n, 0n], q = p;
  for (let n = k; n > 0n; n >>= 1n) { if (n & 1n) r = jAdd(r, q); q = jDouble(q); }
  return r;
}
// A wallet's 65-byte signature, r || s || v, in the form the chain takes
// (sig.rs is_canonical_secp256k1): v 27 or 28, r from 1 to n - 1 and s
// from 1 to n / 2. Words for the first rule it breaks, after "Its
// signature …", or null.
export function signatureProblem(sig) {
  const b = Array.isArray(sig) ? sig : hexBytes(sig);
  if (!b || b.length !== 65) return "isn't 65 bytes";
  const r = beInt(b.slice(0, 32)), s = beInt(b.slice(32, 64)), v = b[64];
  if (v !== 27 && v !== 28) return "doesn't end in 27 or 28";
  if (r === 0n || r >= SECP_N || s === 0n || s > SECP_N >> 1n) return "isn't in the form the chain takes";
  return null;
}
// The address whose wallet made `sig` over the 32-byte `digest`, as the
// chain recovers it; null for a signature the chain wouldn't take.
export function recoverAddress(digest, sig) {
  const d = Array.isArray(digest) ? digest : hexBytes(digest);
  const b = Array.isArray(sig) ? sig : hexBytes(sig);
  if (!d || d.length !== 32 || signatureProblem(b)) return null;
  const r = beInt(b.slice(0, 32)), s = beInt(b.slice(32, 64)), odd = b[64] === 28;
  const y2 = sm(r * r * r + 7n);
  let y = pow(y2, (SP + 1n) / 4n, SP);
  if (sm(y * y) !== y2) return null;
  if ((y & 1n) !== (odd ? 1n : 0n)) y = SP - y;
  const ri = pow(r, SECP_N - 2n, SECP_N), e = md(beInt(d), SECP_N);
  const Q = jAdd(jMul(md(-e * ri, SECP_N), G), jMul(md(s * ri, SECP_N), [r, y, 1n]));
  if (Q[2] === 0n) return null;
  const zi = pow(Q[2], SP - 2n, SP), zi2 = sm(zi * zi);
  const x = sm(Q[0] * zi2), yy = sm(Q[1] * zi2 * zi);
  return toHex(keccak([...beBytes(x, 32), ...beBytes(yy, 32)]).slice(12));
}

// ---------------------------------------------------------------- a key list (SERVING_GRANT)
// What a key list may hold (1.17): 60 keys, 24 new ones a time.
export const MAX_KEYS = 60;
export const MAX_NEW = 24;
// A list can be posted in a block before its end and at most 7 days before
// it (maxGrantPostMs).
export const MAX_POST_MS = 7 * 86_400_000;
export const HOUR_MS = 3_600_000;
// The most key indexes a provider takes in its life: a new key takes the
// next, and indexes are never reused.
export const MAX_KEY_INDEXES = 65_535;
// ChainServingGrant's fixed purpose: the chain rebuilds the message with it.
export const GRANT_PURPOSE = "These keys may serve 6529 AI offers for this account and nothing else. They cannot move NFTs or funds.";
const GRANT_TYPES = {
  EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }],
  ChainServingGrant: [
    { name: "purpose", type: "string" }, { name: "account", type: "address" }, { name: "networkId", type: "bytes32" },
    { name: "authVersion", type: "uint64" }, { name: "postBefore", type: "uint64" }, { name: "postBeforeSeconds", type: "uint64" },
    { name: "keyCount", type: "uint8" }, { name: "anchorEpoch", type: "uint64" }, { name: "anchorMix", type: "bytes32" },
    { name: "keys", type: "ServingKey[]" }, { name: "keyProofs", type: "bytes[]" },
  ],
  ServingKey: [{ name: "pubkey", type: "bytes" }],
};
export const secs = (ms) => (BigInt(String(ms)) / 1000n).toString();
// The typed data the provider's wallet signs for the signed form: the
// ChainServingGrant the chain rebuilds from the posted body, under 6529
// AI's own domain. `g`: { account, authVersion, keys, keyProofs, postBefore,
// anchorEpoch, anchorMix }, the anchor an ended epoch of the chain and its
// RANDAO mix (6529 AI's chain transactions).
export function grantTypedData(networkId, g) {
  return {
    domain: { name: "6529 AI", version: "1", salt: REGISTRY_DOMAIN_AI },
    primaryType: "ChainServingGrant",
    types: GRANT_TYPES,
    message: {
      purpose: GRANT_PURPOSE, account: String(g.account).toLowerCase(), networkId: String(networkId).toLowerCase(),
      authVersion: String(g.authVersion), postBefore: String(g.postBefore), postBeforeSeconds: secs(g.postBefore),
      keyCount: g.keys.length, anchorEpoch: String(g.anchorEpoch), anchorMix: String(g.anchorMix).toLowerCase(),
      keys: g.keys.map((k) => ({ pubkey: String(k).toLowerCase() })), keyProofs: g.keyProofs.map((p) => String(p).toLowerCase()),
    },
  };
}
export const grantDigest = (networkId, g) => eip712Digest(grantTypedData(networkId, g));

// ---------------------------------------------------------------- contact addresses
// The five forms a contact takes (1.17), as text and as the chain's bytes:
// an onion address and its port, or an IPv4 or IPv6 address with a TCP
// port or a UDP port and QUIC. Nothing after the last part.
export const CONTACT_HELP = "One address a line: an onion address and port, such as /onion3/…:443, or /ip4/ or /ip6/ with /tcp/ and a port, or /udp/ and a port then /quic-v1.";
const B32A = "abcdefghijklmnopqrstuvwxyz234567";
function base32Decode(text) {
  let bits = 0, acc = 0n;
  for (const ch of text) {
    const i = B32A.indexOf(ch);
    if (i < 0) return null;
    acc = (acc << 5n) | BigInt(i);
    bits += 5;
  }
  const n = Math.floor(bits / 8), spare = bits - n * 8;
  if (spare && (acc & ((1n << BigInt(spare)) - 1n))) return null;
  return beBytes(acc >> BigInt(spare), n);
}
function base32Encode(b) {
  let acc = beInt(b), bits = b.length * 8;
  const pad = (5 - (bits % 5)) % 5;
  acc <<= BigInt(pad);
  bits += pad;
  let out = "";
  for (let i = bits - 5; i >= 0; i -= 5) out += B32A[Number((acc >> BigInt(i)) & 31n)];
  return out;
}
const portOf = (t) => (/^\d{1,5}$/.test(t) && Number(t) >= 1 && Number(t) <= 65535 ? Number(t) : null);
function ip4Of(t) {
  const p = t.split(".");
  if (p.length !== 4 || p.some((x) => !/^(0|[1-9]\d{0,2})$/.test(x) || Number(x) > 255)) return null;
  return p.map(Number);
}
function ip6Of(t) {
  if (!/^[0-9a-fA-F:]+$/.test(t) || (t.match(/::/g) || []).length > 1) return null;
  const [head, tail] = t.includes("::") ? t.split("::") : [t, null];
  const part = (s) => (s === "" ? [] : s.split(":"));
  const hs = part(head), ts = tail === null ? [] : part(tail);
  if ([...hs, ...ts].some((g) => !/^[0-9a-fA-F]{1,4}$/.test(g))) return null;
  const fill = 8 - hs.length - ts.length;
  if (tail === null ? fill !== 0 : fill < 1) return null;
  return [...hs, ...new Array(tail === null ? 0 : fill).fill("0"), ...ts].flatMap((g) => beBytes(BigInt("0x" + g), 2));
}
function ip6Text(b) {
  const g = [];
  for (let i = 0; i < 16; i += 2) g.push(((b[i] << 8) | b[i + 1]).toString(16));
  // the longest run of two or more zero groups becomes "::"
  let best = -1, len = 0;
  for (let i = 0; i < 8;) { let j = i; while (j < 8 && g[j] === "0") j++; if (j - i > len && j - i > 1) { best = i; len = j - i; } i = j > i ? j : i + 1; }
  if (best < 0) return g.join(":");
  return `${g.slice(0, best).join(":")}::${g.slice(best + len).join(":")}`;
}
// A contact typed as text: { bytes } in the chain's form, or { problem }.
// "xxxx.onion:443" is taken for /onion3/xxxx:443.
export function contactBytes(raw) {
  const t = String(raw == null ? "" : raw).trim();
  const onion = /^\/onion3\/([a-z2-7]{56}):(\d+)$/i.exec(t) || /^([a-z2-7]{56})\.onion:(\d+)$/i.exec(t);
  if (onion) {
    const k = base32Decode(onion[1].toLowerCase()), port = portOf(onion[2]);
    if (!k || k.length !== 35) return { problem: tr("That onion address isn't 56 letters and digits 2 to 7.") };
    if (k[34] !== 3) return { problem: tr("Only version 3 onion addresses work. This one is another version.") };
    if (!port) return { problem: tr("A port is a number from 1 to 65535.") };
    return { bytes: [0xbd, 0x03, ...k, ...beBytes(BigInt(port), 2)] };
  }
  const m = /^\/(ip4|ip6)\/([^/]+)\/(tcp|udp)\/(\d+)(\/quic-v1)?$/.exec(t);
  if (!m) return { problem: /\/p2p\//.test(t) ? "Leave out /p2p/ and anything after the port." : /\/quic$/.test(t) ? "Use /quic-v1. The older /quic isn't taken." : CONTACT_HELP };
  const addr = m[1] === "ip4" ? ip4Of(m[2]) : ip6Of(m[2]);
  if (!addr) return { problem: m[1] === "ip4" ? "An IPv4 address is four numbers from 0 to 255, such as 192.0.2.10." : tr("That IPv6 address isn't written right.") };
  const port = portOf(m[4]);
  if (!port) return { problem: tr("A port is a number from 1 to 65535.") };
  if (m[3] === "tcp" && m[5]) return { problem: "QUIC runs over UDP: use /udp/ with /quic-v1." };
  if (m[3] === "udp" && !m[5]) return { problem: "A UDP address needs /quic-v1 after its port." };
  const head = [m[1] === "ip4" ? 0x04 : 0x29, ...addr];
  return { bytes: m[3] === "tcp" ? [...head, 0x06, ...beBytes(BigInt(port), 2)] : [...head, 0x91, 0x02, ...beBytes(BigInt(port), 2), 0xcd, 0x03] };
}
// A contact's bytes as text, or null for bytes of none of the five forms.
export function contactText(bytes) {
  const b = Array.isArray(bytes) ? bytes : hexBytes(bytes);
  if (!b) return null;
  const port = (i) => (b[i] << 8) | b[i + 1];
  if (b.length === 39 && b[0] === 0xbd && b[1] === 0x03 && b[36] === 3 && port(37) > 0) return `/onion3/${base32Encode(b.slice(2, 37))}:${port(37)}`;
  const ip = b[0] === 0x04 ? { n: 4, text: () => b.slice(1, 5).join("."), name: "ip4" } : b[0] === 0x29 ? { n: 16, text: () => ip6Text(b.slice(1, 17)), name: "ip6" } : null;
  if (!ip) return null;
  const at = 1 + ip.n;
  if (b.length === at + 3 && b[at] === 0x06 && port(at + 1) > 0) return `/${ip.name}/${ip.text()}/tcp/${port(at + 1)}`;
  if (b.length === at + 6 && b[at] === 0x91 && b[at + 1] === 0x02 && port(at + 2) > 0 && b[at + 4] === 0xcd && b[at + 5] === 0x03) return `/${ip.name}/${ip.text()}/udp/${port(at + 2)}/quic-v1`;
  return null;
}
// The listing's contacts, one a line, checked as the chain's step 6 does:
// 1 to 3, each one of the five forms, none twice. { list (hex), problem }.
export function contactList(text) {
  const lines = String(text == null ? "" : text).split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
  if (!lines.length) return { list: [], problem: tr("Add at least one address.") };
  if (lines.length > 3) return { list: [], problem: tr("A listing holds at most 3 addresses.") };
  const list = [];
  for (const [i, l] of lines.entries()) {
    const c = contactBytes(l);
    if (c.problem) return { list: [], problem: lines.length > 1 ? tr`Address ${i + 1}: ${c.problem}` : c.problem };
    const hx = toHex(c.bytes);
    if (list.includes(hx)) return { list: [], problem: tr`Address ${i + 1} is listed twice.` };
    list.push(hx);
  }
  return { list, problem: null };
}

// ---------------------------------------------------------------- the provider document's ID
// A content ID as the chain takes it (chain-tx ids.rs is_cid): CIDv1, a one-
// or two-byte codec, then a SHA-256 multihash, 36 or 37 bytes.
export function isCid(b) {
  if (!b || !(b.length === 36 || b.length === 37) || b[0] !== 0x01 || b[b.length - 34] !== 0x12 || b[b.length - 33] !== 0x20) return false;
  return b.length === 36 ? (b[1] & 0x80) === 0 : (b[1] & 0x80) !== 0 && (b[2] & 0x80) === 0 && b[2] !== 0;
}
// A CID typed as text ("bafk…", base32): { bytes } or { problem }; empty
// for none.
export function cidBytes(raw) {
  const t = String(raw == null ? "" : raw).trim();
  if (!t) return { bytes: [] };
  const b = /^b[a-z2-7]+$/.test(t) ? base32Decode(t.slice(1)) : /^B[A-Z2-7]+$/.test(t) ? base32Decode(t.slice(1).toLowerCase()) : null;
  if (!b || !isCid(b)) return { problem: tr("That isn't a document ID this chain takes. Copy it again from your 6529 AI app.") };
  return { bytes: b };
}
export const cidText = (bytes) => { const b = Array.isArray(bytes) ? bytes : hexBytes(bytes); return b && b.length ? `b${base32Encode(b)}` : ""; };
// A raw-codec CID's hash is the document's own SHA-256: the fingerprint
// needs no typing then.
export const rawCidHash = (b) => (isCid(b) && b.length === 36 && b[1] === 0x55 ? toHex(b.slice(4)) : null);

// ---------------------------------------------------------------- what a listing offers
// `offers` (bits 0 to 4) and `classes` (bits 0 to 3, only with AI models),
// in the order the chain numbers them, with plain names.
// Each: [bit, its name on a chip, its name inside a sentence].
export const OFFERS = [[1, "AI models", "AI models"], [2, "Virtual machines", "virtual machines"], [4, "App hosting", "app hosting"], [8, "File storage (IPFS)", "file storage (IPFS)"], [16, "Internet access", "internet access"]];
export const CLASSES = [[1, "Standard", "standard"], [2, "Proved", "proved"], [4, "Secure hardware", "secure hardware"], [8, "Another company's AI", "another company's AI"]];
export const AI_MODELS = 1;
const listWords = (names) => (names.length < 2 ? names.join("") : tr`${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`);
// "AI models and virtual machines": the bits' names inside a sentence.
export const offerWords = (bits) => listWords(OFFERS.filter(([b]) => bits & b).map(([, , n]) => n));
export const classWords = (bits) => listWords(CLASSES.filter(([b]) => bits & b).map(([, , n]) => n));
// The listing's offers and kinds, as the chain's step 6 checks them: words
// for the first rule broken, or null.
export function offersProblem(offers, classes) {
  if (!offers) return tr("Choose at least one thing to offer.");
  if (offers & ~0x1f || classes & ~0x0f) return tr("That isn't an offer the chain knows.");
  if (offers & AI_MODELS && !classes) return tr("Choose at least one kind of AI.");
  if (!(offers & AI_MODELS) && classes) return tr("Kinds of AI go with AI models only.");
  return null;
}

// Whether `a` is an address the chain takes as a provider's wallet.
export const isProviderAccount = (a) => isAddress(String(a)) && !/^0x0{40}$/i.test(String(a));
