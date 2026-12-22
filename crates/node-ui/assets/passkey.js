// Passkeys and the recovery code as signers of a 6529 wallet (DESIGN.md B3,
// B6; P61 "Passkeys and native wallets: rule version 9"). This file builds
// and checks the bytes; wallet.js holds the screens.
//
// A passkey (keyType 6) signs `authenticatorData || SHA-256(clientDataJSON)`
// with the transaction's id, or a batch of ids, as the challenge. The chain
// rebuilds both strings from a few carried fields (WebAuthnProof) and never
// parses JSON. The page does the same before anything leaves this computer:
// an assertion the chain would refuse is refused here, with words that say
// which browser to use (B3, "the app checks it first").
//
// The recovery code (keyType 5) is 16 random bytes R, shown as 28 Crockford
// base32 characters; its key is d = (SHA-512("6529.RecoveryCode.v1" || R)
// mod (n - 1)) + 1, the same in every client, so any app can use it.

import {
  ascii, bigOf, bytesOf, compress, concat, decompress, derToRS, fromHex, hex0x, keyAddress, lowS64, N, HALF_N,
  publicOf, sameBytes, sha256, sha512, sign, toHex, verifyE, batchChallenge, recoverCandidates,
} from "./p256.js";

export { keyAddress, batchChallenge };

// ---------------------------------------------------------------- refusals
// The chain's refusal codes (proposed numbers), with the reason
// in the spec's words. `Refused.code` is the code as "0x0215".
export const CODES = {
  BAD_SIGNATURE: "0x0201",
  NONCANONICAL_SIGNATURE: "0x0202",
  WEBAUTHN_CLIENT_DATA: "0x0210",
  WEBAUTHN_FLAGS: "0x0211",
  KEY_DESC: "0x0215",
  SIGNATURE_LIST: "0x010F",
};
export class Refused extends Error {
  constructor(name, why) {
    super(`${name}: ${why}`);
    this.name = name;
    this.code = CODES[name];
    this.why = why;
  }
}

// ---------------------------------------------------------------- flags
export const UP = 0x01, UV = 0x04, BE = 0x08, BS = 0x10, AT = 0x40, ED = 0x80;
export const MAX_TAIL = 160, MAX_BATCH = 8;
const FORBIDDEN = ['"type"', '"challenge"', '"origin"', '"crossOrigin"', '"topOrigin"'].map(ascii);

// ---------------------------------------------------------------- base64url
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
export function b64url(b) {
  let out = "";
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i] << 16) | ((b[i + 1] || 0) << 8) | (b[i + 2] || 0);
    const k = Math.min(3, b.length - i);
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + (k > 1 ? B64[(n >> 6) & 63] : "") + (k > 2 ? B64[n & 63] : "");
  }
  return out;
}

// ---------------------------------------------------------------- key descriptions
const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
// The rpId grammar (B3 keyType 6 check 1): lowercase DNS labels, or exactly "localhost".
export function rpIdOk(rp) {
  const s = typeof rp === "string" ? rp : String.fromCharCode(...rp);
  if (s === "localhost") return true;
  if (!s.length || s.length > 64) return false;
  return s.split(".").every((l) => LABEL.test(l));
}
export const keyDesc5 = (q) => compress(q);
export function keyDesc6(q, req, rpId) {
  const rp = ascii(rpId);
  return concat(compress(q), [req & 1, rp.length], rp);
}
export function decodeKeyDesc6(kd) {
  if (kd.length < 36) throw new Refused("KEY_DESC", "short key description");
  let q;
  try { q = decompress(kd.subarray(0, 33)); } catch (e) { throw new Refused("KEY_DESC", e.message); }
  const req = kd[33], n = kd[34], rp = kd.subarray(35);
  if (req !== 0 && req !== 1) throw new Refused("KEY_DESC", "req bits 1-7 not zero");
  if (n < 1 || n > 64 || rp.length !== n || !rpIdOk(rp)) throw new Refused("KEY_DESC", "rpId grammar");
  return { q, req, rpId: String.fromCharCode(...rp) };
}

// ---------------------------------------------------------------- the proof (CE)
const u32 = (n) => bytesOf(BigInt(n), 4);
const u16 = (n) => bytesOf(BigInt(n), 2);
export function encodeProof({ keyDesc, flags, signCount, form, port, batch = [], tail }) {
  const ids = batch.map((x) => (x instanceof Uint8Array ? x : fromHex(x)));
  return concat(u32(keyDesc.length), keyDesc, [flags], u32(signCount), [form], u16(port), u32(ids.length), ...ids, u32(tail.length), tail);
}
export function decodeProof(proof) {
  if (proof.length < 4) throw new Refused("KEY_DESC", "no key description");
  const n = Number(bigOf(proof.subarray(0, 4)));
  if (n < 36 || n > 99 || proof.length < 4 + n) throw new Refused("KEY_DESC", "key description length");
  const keyDesc = proof.subarray(4, 4 + n);
  let pos = 4 + n;
  const take = (k) => {
    if (pos + k > proof.length) throw new Refused("WEBAUTHN_CLIENT_DATA", "proof cut short");
    const out = proof.subarray(pos, pos + k);
    pos += k;
    return out;
  };
  const flags = take(1)[0];
  const signCount = Number(bigOf(take(4)));
  const form = take(1)[0];
  const port = Number(bigOf(take(2)));
  const nb = Number(bigOf(take(4)));
  if (nb > MAX_BATCH) throw new Refused("WEBAUTHN_CLIENT_DATA", "more than 8 batch ids");
  const batch = [];
  for (let i = 0; i < nb; i++) batch.push(take(32));
  const nt = Number(bigOf(take(4)));
  if (nt < 1 || nt > MAX_TAIL) throw new Refused("WEBAUTHN_CLIENT_DATA", "tail outside 1-160 bytes");
  const tail = take(nt);
  if (pos !== proof.length) throw new Refused("WEBAUTHN_CLIENT_DATA", "trailing bytes");
  return { keyDesc, flags, signCount, form, port, batch, tail };
}

// ---------------------------------------------------------------- the rebuild (B3 checks 3 to 6)
// The two forms of a WebAuthn origin the chain rebuilds (B3 check 3): names
// compared byte for byte, never fetched (assets.rs allows this line once).
export const ORIGIN_FORMS = ["http://localhost", "https://"];
export function originOf(rpId, port) {
  if (rpId === "localhost") {
    if (port === 80) throw new Refused("WEBAUTHN_CLIENT_DATA", "localhost port 80");
    return port === 0 ? ORIGIN_FORMS[0] : `${ORIGIN_FORMS[0]}:${port}`;
  }
  if (port !== 0) throw new Refused("WEBAUTHN_CLIENT_DATA", "a port on an https rpId");
  return ORIGIN_FORMS[1] + rpId;
}
const lessBytes = (a, b) => { for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] < b[i]; return false; };
export function challengeOf(txId, batch) {
  if (!batch.length) return txId;
  const ascending = batch.every((x, i) => i === 0 || lessBytes(batch[i - 1], x));
  if (batch.length < 2 || batch.length > MAX_BATCH || !ascending || !batch.some((x) => sameBytes(x, txId))) {
    throw new Refused("WEBAUTHN_CLIENT_DATA", "batch");
  }
  return batchChallenge(batch);
}
const contains = (hay, needle) => {
  outer: for (let i = 0; i + needle.length <= hay.length; i++) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
    return true;
  }
  return false;
};
export function tailOk(tail) {
  if (tail.length === 1 && tail[0] === 0x7d) return true;
  return tail[0] === 0x2c && tail[tail.length - 1] === 0x7d && tail.length <= MAX_TAIL
    && tail.every((c) => c >= 0x20 && c <= 0x7e && c !== 0x5c) && !FORBIDDEN.some((f) => contains(tail, f));
}
export function clientData(challenge, origin, form, tail) {
  return concat(ascii('{"type":"webauthn.get","challenge":"'), ascii(b64url(challenge)), ascii('","origin":"'), ascii(origin), ascii('"'),
    form === 1 ? ascii(',"crossOrigin":false') : new Uint8Array(0), tail);
}
export const authData = (rpId, flags, signCount) => concat(sha256(ascii(rpId)), [flags], u32(signCount));

function checkRS(sig) {
  if (sig.length !== 64) throw new Refused("SIGNATURE_LIST", "a 64-byte sig");
  const r = bigOf(sig.subarray(0, 32)), s = bigOf(sig.subarray(32));
  if (r < 1n || r >= N || s < 1n) throw new Refused("BAD_SIGNATURE", "r or s out of range");
  if (s > HALF_N) throw new Refused("NONCANONICAL_SIGNATURE", "high s");
  return { r, s };
}

// B3 keyType 5, in order. Returns the key address, or throws Refused.
export function verify5(txId, sig, proof) {
  if (proof.length !== 33) throw new Refused("KEY_DESC", "proof of 33 bytes");
  let q;
  try { q = decompress(proof); } catch (e) { throw new Refused("KEY_DESC", e.message); }
  const { r, s } = checkRS(sig);
  if (!verifyE(q, bigOf(sha256(txId)), r, s)) throw new Refused("BAD_SIGNATURE", "ECDSA");
  return keyAddress(5, proof);
}

// B3 keyType 6, checks 1 to 8 in order. Returns {keyAddress, clientData,
// authData}, or throws Refused.
export function verify6(txId, sig, proof) {
  const p = decodeProof(proof);
  const { q, req, rpId } = decodeKeyDesc6(p.keyDesc);                                       // 1
  if (!(p.flags & UP) || ((req & 1) && !(p.flags & UV)) || (p.flags & (AT | ED))) {          // 2
    throw new Refused("WEBAUTHN_FLAGS", "flags");
  }
  const origin = originOf(rpId, p.port);                                                    // 3
  const challenge = challengeOf(txId, p.batch);                                             // 4
  if ((p.form !== 0 && p.form !== 1) || !tailOk(p.tail)) throw new Refused("WEBAUTHN_CLIENT_DATA", "form or tail"); // 5
  const cd = clientData(challenge, origin, p.form, p.tail);
  const ad = authData(rpId, p.flags, p.signCount);                                          // 6
  const { r, s } = checkRS(sig);                                                            // 7
  if (!verifyE(q, bigOf(sha256(concat(ad, sha256(cd)))), r, s)) throw new Refused("BAD_SIGNATURE", "ECDSA");
  return { keyAddress: keyAddress(6, p.keyDesc), clientData: cd, authData: ad };            // 8
}

// ---------------------------------------------------------------- from a browser's assertion
// What the browser gave (authenticatorData, clientDataJSON, a DER signature)
// to the chain's {sig, proof}, for the transaction `txId` (bytes) signed
// alone or in `batch` (ids as bytes, any order: sorted here), by the
// passkey whose public point is `q`, made with rpId `rpId`, on a page at
// port `port`. Throws a Refused whose `.words` say what to do.
export function proofFromAssertion({ authenticatorData, clientDataJSON, signature }, { txId, batch = [], q, rpId, port, req = 1 }) {
  const ad = new Uint8Array(authenticatorData), cd = new Uint8Array(clientDataJSON);
  const ids = sortIds(batch);
  const challenge = ids.length ? batchChallenge(ids) : txId;
  const words = BROWSER_WORDS;
  const fail = (name, why) => { const e = new Refused(name, why); e.words = words; throw e; };
  if (ad.length !== 37) fail("WEBAUTHN_FLAGS", ad.length > 37 ? "extensions or attested data in the authenticator data" : "short authenticator data");
  if (!sameBytes(ad.subarray(0, 32), sha256(ascii(rpId)))) fail("WEBAUTHN_CLIENT_DATA", "another site's passkey");
  const flags = ad[32], signCount = Number(bigOf(ad.subarray(33, 37)));
  const origin = originOf(rpId, port);
  const head = concat(ascii('{"type":"webauthn.get","challenge":"'), ascii(b64url(challenge)), ascii('","origin":"'), ascii(origin), ascii('"'));
  if (cd.length <= head.length || !sameBytes(cd.subarray(0, head.length), head)) fail("WEBAUTHN_CLIENT_DATA", "the client data doesn't start as the chain rebuilds it");
  let rest = cd.subarray(head.length), form = 0;
  const cross = ascii(',"crossOrigin":false');
  if (rest.length > cross.length && sameBytes(rest.subarray(0, cross.length), cross)) { form = 1; rest = rest.subarray(cross.length); }
  const tail = rest;
  if (!tailOk(tail)) fail("WEBAUTHN_CLIENT_DATA", "the client data's end");
  let r, s;
  try { ({ r, s } = derToRS(signature)); } catch (_) { fail("BAD_SIGNATURE", "not a DER signature"); }
  const sig = lowS64(r, s);
  const proof = encodeProof({ keyDesc: keyDesc6(q, req, rpId), flags, signCount, form, port, batch: ids.length ? ids : [], tail });
  try { verify6(txId, sig, proof); } catch (e) { e.words = words; throw e; }
  return { sig, proof, flags, signCount };
}
export const BROWSER_WORDS = "This browser's approval can't be used, so nothing was sent. Open this page in Chrome, Edge or Safari and try again.";
export const sortIds = (ids) => ids.map((x) => (x instanceof Uint8Array ? x : fromHex(x))).sort((a, b) => (lessBytes(a, b) ? -1 : lessBytes(b, a) ? 1 : 0));

// ---------------------------------------------------------------- the browser's WebAuthn
// The rpId of this page: the validator app's passkeys are made on
// "localhost" (127.0.0.1 is refused as an rpId by every browser).
export const pageRpId = (loc = globalThis.location) => (loc && loc.hostname === "localhost" ? "localhost" : null);
export const pagePort = (loc = globalThis.location) => (loc && loc.port ? Number(loc.port) : 0);
export const hasWebAuthn = () => typeof globalThis.PublicKeyCredential === "function" && !!(globalThis.navigator && navigator.credentials && navigator.credentials.create);
export async function platformPasskeys() {
  try { return hasWebAuthn() && (await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()); } catch (_) { return false; }
}
export const randomBytes = (n) => { const b = new Uint8Array(n); globalThis.crypto.getRandomValues(b); return b; };

// The creation options (B3, "Synced and device-bound passkeys"): ES256
// only, a discoverable credential, user verification required, a random
// 16-byte user handle per passkey (so a provider never merges two passkeys
// of one wallet), the name "at-name - 6529 wallet", no attestation.
// `exclude`: credential ids this authenticator must not already hold (the
// copy check: a device on the same account already has the phone's).
export function createOptions({ handle, userName = null, rpId = "localhost", exclude = [], crossPlatform = false, userId = randomBytes(16), challenge = randomBytes(32) }) {
  const name = userName || `@${handle} - 6529 wallet`;
  return {
    publicKey: {
      rp: { id: rpId, name: "6529 wallet" },
      user: { id: userId, name, displayName: name },
      challenge,
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required", ...(crossPlatform ? { authenticatorAttachment: "cross-platform" } : {}) },
      excludeCredentials: exclude.map((id) => ({ type: "public-key", id: id instanceof Uint8Array ? id : fromHex(id) })),
      attestation: "none",
      timeout: 120000,
    },
  };
}

// A new passkey, read: {credentialId, q, keyDesc, keyAddress, synced,
// backedUp, aaguid, rpId}. Throws an Error whose `.kind` is "cancelled",
// "exists" (an excluded credential is already on this authenticator) or
// "unsupported".
export async function createPasskey(o) {
  const rpId = o.rpId || "localhost";
  let cred;
  try {
    cred = await navigator.credentials.create(createOptions({ ...o, rpId }));
  } catch (e) {
    throw kindOf(e);
  }
  if (!cred) throw Object.assign(new Error("no passkey"), { kind: "cancelled" });
  // the name its prompt will show, kept with it (wallet-words.js promptLine)
  return { ...readCreated(cred, rpId), userName: o.userName || `@${o.handle} - 6529 wallet` };
}
export function kindOf(e) {
  const n = e && e.name;
  const kind = n === "InvalidStateError" ? "exists" : n === "NotAllowedError" || n === "AbortError" ? "cancelled" : n === "NotSupportedError" || n === "SecurityError" ? "unsupported" : "failed";
  return Object.assign(new Error(e && e.message ? e.message : "passkey failed"), { kind, cause: e });
}
export function readCreated(cred, rpId = "localhost") {
  const resp = cred.response;
  const authData = typeof resp.getAuthenticatorData === "function" ? new Uint8Array(resp.getAuthenticatorData()) : attestedAuthData(new Uint8Array(resp.attestationObject));
  const parsed = parseAttestedData(authData);
  let q = parsed.q;
  if (!q && typeof resp.getPublicKey === "function") q = pointFromSpki(new Uint8Array(resp.getPublicKey()));
  if (!q) throw Object.assign(new Error("no public key"), { kind: "unsupported" });
  const flags = authData[32];
  const keyDesc = keyDesc6(q, 1, rpId);
  return {
    credentialId: toHex(new Uint8Array(cred.rawId)),
    q, keyDesc, keyAddress: keyAddress(6, keyDesc), rpId,
    synced: !!(flags & BE), backedUp: !!(flags & BS), aaguid: parsed.aaguid,
  };
}
// The public key from an SPKI DER (P-256: a 26-byte prefix, then 04 x y).
export function pointFromSpki(spki) {
  const i = spki.length - 65;
  if (i < 0 || spki[i] !== 4) return null;
  return [bigOf(spki.subarray(i + 1, i + 33)), bigOf(spki.subarray(i + 33, i + 65))];
}

// ---------------------------------------------------------------- just enough CBOR
// For the attestation object (a map with "authData") and the COSE key in
// the attested credential data (a map with -2 x and -3 y).
function cbor(b, pos = 0) {
  const ib = b[pos++], major = ib >> 5, ai = ib & 31;
  let len = ai;
  if (ai === 24) len = b[pos++];
  else if (ai === 25) { len = (b[pos] << 8) | b[pos + 1]; pos += 2; }
  else if (ai === 26) { len = ((b[pos] << 24) >>> 0) + (b[pos + 1] << 16) + (b[pos + 2] << 8) + b[pos + 3]; pos += 4; }
  else if (ai > 26) throw new Error("CBOR form not handled");
  switch (major) {
    case 0: return [len, pos];
    case 1: return [-1 - len, pos];
    case 2: return [b.subarray(pos, pos + len), pos + len];
    case 3: return [String.fromCharCode(...b.subarray(pos, pos + len)), pos + len];
    case 4: { const a = []; for (let i = 0; i < len; i++) { const [v, p] = cbor(b, pos); a.push(v); pos = p; } return [a, pos]; }
    case 5: { const m = new Map(); for (let i = 0; i < len; i++) { const [k, p1] = cbor(b, pos); const [v, p2] = cbor(b, p1); m.set(k, v); pos = p2; } return [m, pos]; }
    case 7: return [ai === 20 ? false : ai === 21 ? true : null, pos];
    default: throw new Error("CBOR type not handled");
  }
}
function attestedAuthData(att) {
  const [m] = cbor(att);
  const ad = m instanceof Map ? m.get("authData") : null;
  if (!(ad instanceof Uint8Array)) throw Object.assign(new Error("no authenticator data"), { kind: "unsupported" });
  return ad;
}
export function parseAttestedData(ad) {
  if (ad.length < 37 || !(ad[32] & AT)) return { q: null, aaguid: null };
  const aaguid = toHex(ad.subarray(37, 53));
  const idLen = (ad[53] << 8) | ad[54];
  const [key] = cbor(ad, 55 + idLen);
  if (!(key instanceof Map) || key.get(3) !== -7 || key.get(-1) !== 1) return { q: null, aaguid };
  return { q: [bigOf(key.get(-2)), bigOf(key.get(-3))], aaguid };
}

// One approval with the passkey `pk` ({credentialId, q, rpId}) for the
// transaction ids `txIds` (hex): one id signs itself; two to eight sign
// their batch challenge (B3 check 4). Returns, per id in the order given,
// {txId, sig, proof} as hex, each already checked as the chain checks it.
export async function approve(pk, txIds, { port = pagePort(), get = (o) => navigator.credentials.get(o) } = {}) {
  if (!txIds.length || txIds.length > MAX_BATCH) throw new Error("one to eight transactions");
  const ids = txIds.map((x) => fromHex(x));
  const batch = ids.length > 1 ? sortIds(ids) : [];
  const challenge = batch.length ? batchChallenge(batch) : ids[0];
  let a;
  try {
    a = await get({ publicKey: { rpId: pk.rpId, challenge, allowCredentials: [{ type: "public-key", id: fromHex(pk.credentialId) }], userVerification: "required", timeout: 120000 } });
  } catch (e) {
    throw kindOf(e);
  }
  if (!a) throw Object.assign(new Error("no approval"), { kind: "cancelled" });
  const resp = { authenticatorData: a.response.authenticatorData, clientDataJSON: a.response.clientDataJSON, signature: a.response.signature };
  return ids.map((txId, i) => {
    const { sig, proof } = proofFromAssertion(resp, { txId, batch, q: pk.q, rpId: pk.rpId, port });
    return { txId: txIds[i], sig: hex0x(sig), proof: hex0x(proof) };
  });
}

// When the page has lost its record of a passkey: one approval of a random
// challenge, and the public keys its signature could have come from (two
// at most). The caller keeps the one whose key address the chain knows.
export async function findPasskey({ rpId = "localhost", port = pagePort(), get = (o) => navigator.credentials.get(o) } = {}) {
  const challenge = randomBytes(32);
  let a;
  try { a = await get({ publicKey: { rpId, challenge, userVerification: "required", timeout: 120000 } }); } catch (e) { throw kindOf(e); }
  if (!a) throw Object.assign(new Error("no approval"), { kind: "cancelled" });
  const ad = new Uint8Array(a.response.authenticatorData), cd = new Uint8Array(a.response.clientDataJSON);
  const { r, s } = derToRS(new Uint8Array(a.response.signature));
  const e = bigOf(sha256(concat(ad, sha256(cd))));
  void port;
  return recoverCandidates(e, r, s).map((q) => {
    const kd = keyDesc6(q, 1, rpId);
    return { credentialId: toHex(new Uint8Array(a.rawId)), q, keyDesc: kd, keyAddress: keyAddress(6, kd), rpId };
  });
}

// ---------------------------------------------------------------- the recovery code (B6)
export const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
// 26 characters for R (its 128 bits and two zero bits), then 2 check
// characters: the first 10 bits of SHA-256("6529.RecoveryCode.check.v1" || R).
export function recoveryCode(raw) {
  if (raw.length !== 16) throw new Error("16 bytes");
  const n = bigOf(raw) << 2n;
  let body = "";
  for (let i = 0; i < 26; i++) body += CROCKFORD[Number((n >> BigInt(5 * (25 - i))) & 31n)];
  const h = sha256(concat(ascii("6529.RecoveryCode.check.v1"), raw));
  const c = ((h[0] << 8) | h[1]) >> 6;
  return body + CROCKFORD[c >> 5] + CROCKFORD[c & 31];
}
export const recoveryShown = (code) => code.match(/.{1,4}/g).join(" ");
// What a person types back: any case, O reads 0, I and L read 1, spaces and
// hyphens ignored. Returns R, or throws an Error whose .why is one of "28
// Crockford characters", "the 26th character's last two bits are zero",
// "the check characters".
export function parseRecoveryCode(text) {
  let t = "";
  for (const ch of String(text).toUpperCase()) if (ch !== " " && ch !== "-") t += ch;
  t = t.replace(/O/g, "0").replace(/[IL]/g, "1");
  const bad = (why) => Object.assign(new Error(why), { why });
  if (t.length !== 28 || [...t].some((ch) => !CROCKFORD.includes(ch))) throw bad("28 Crockford characters");
  let n = 0n;
  for (const ch of t.slice(0, 26)) n = (n << 5n) | BigInt(CROCKFORD.indexOf(ch));
  if (n & 3n) throw bad("the 26th character's last two bits are zero");
  const raw = bytesOf(n >> 2n, 16);
  if (recoveryCode(raw) !== t) throw bad("the check characters");
  return raw;
}
export const newRecoveryRaw = () => randomBytes(16);
export function recoveryKey(raw) {
  const h = sha512(concat(ascii("6529.RecoveryCode.v1"), raw));
  return (bigOf(h) % (N - 1n)) + 1n;
}
// The code's signer: {keyDesc, keyAddress, sign(txIdHex) -> {sig, proof}}.
// The key stays inside the closure; `forget()` drops it.
export function recoverySigner(raw) {
  let d = recoveryKey(raw);
  const kd = compress(publicOf(d));
  return {
    keyType: 5,
    keyDesc: kd,
    keyAddress: keyAddress(5, kd),
    sign(txIdHex) {
      if (d === null) throw new Error("the recovery code's key was forgotten");
      const txId = fromHex(txIdHex);
      const sig = sign(d, txId);
      verify5(txId, sig, kd);
      return { txId: txIdHex, sig: hex0x(sig), proof: hex0x(kd) };
    },
    forget() { d = null; },
  };
}
