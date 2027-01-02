import { tr } from "./language.js";
// Signing requests (rule version 9): one transaction several wallets sign.
// Under signing rules, a change needs more than one wallet: the members of
// a shared account, or the wallets an identity's rules name. They are often
// different people on different computers, so the signatures travel as a
// signing request: a text code that holds the unsigned transaction and the
// signatures so far, versioned and checksummed, and nothing else. Each
// member pastes it into Sign a request in their own app.
//
// The code carries no description. The page asks its own node what the
// bytes are (POST /api/v1/chain/id/describe, chain-api policy.rs): the
// transaction's ID and typed data, what it does, the fee and who pays it,
// the rule its signatures must meet, who has signed and who still can, and
// when it runs out. Before a wallet signs, the page checks the typed data
// against the chain's own types and the ID (checkRequestTyped). A changed
// code is either refused (its checksum) or read for what it really is.
//
// Signing adds the wallet's signature and gives a longer code to pass on.
// Whoever completes the rule sends it. A signature that would make the set
// more than the rule needs is refused before the wallet sees anything: the
// chain would refuse the whole transaction (0x0212). Wallets in the same
// browser sign one after another, with no code. The requests this browser
// holds are kept in its storage until they run out.

import { h, icon, btn, copyText, getJson, postJson, appTalks, lostAnswer, whenHere, timeMs } from "./lib.js";
import { discover, foundWallets, sessionLink, linkButton } from "./grant.js";
import { displayHandle, isAddress, eip712Digest, keccak256, amount, feeAmount, MAINNET_NETWORK_ID, TX_HEADER, TX_TYPES, CHAMPION_FORMS, championReview, MAX_WINDOW_MS, SIGN_FIRST_ONLY, txTypeOf } from "./chain.js";
import { myWallet } from "./chainauth.js";
import { layout, nodeNow, refusalOf, whyFold, signChecked } from "./send.js";
import { draftCtx, checkDescribed, readWallet } from "./wallet-api.js";
import { normalizeSig, categoryId, OVER_WINDOW_WORDS } from "./identity.js";
import { KEEP_KEY, setKeptReader, requestDead, DEAD_WORDS } from "./pending.js";
import { PTDH_REQUEST_OPS, ptdhNeeds, ptdhRequestTitle, ptdhRequestLines, ptdhRequestCheck, ptdhRequestStop } from "./ptdh.js";
import { loadMemory, walletOf, passkeySigner, codeSigner, approveDrafts, feeCeiling, LANES, CLOCK_ROOM_MS, SIG_ENTRY_MOST } from "./wallet-api.js";
import { verify5, verify6, parseRecoveryCode, BROWSER_WORDS } from "./passkey.js";
import { fromHex } from "./p256.js";
import { SIGNUP, platformOf, passkeyName, NEVER_ASKS } from "./wallet-words.js";
import { approveLine, passkeyPlace } from "./wallet.js";
import { DONE, WAITING, FINAL_SOON, afterBlock, afterWords, memo } from "./txstate.js";
import { RULES_ENDED, RULES_DROPPED } from "./rules.js";

// ---------------------------------------------------------------- the routes
export const ID_API = "/api/v1/chain/id";
export const DESCRIBE = `${ID_API}/describe`;
export const SUBMIT = `${ID_API}/submit`;
export const SIGN_PATH = "/transactions/sign";
export const isSignPath = (p) => p === SIGN_PATH || /^\/transactions\/sign\/0x[0-9a-fA-F]{64}$/.test(p);

// ---------------------------------------------------------------- small helpers
export const lc = (x) => String(x == null ? "" : x).toLowerCase();
export const same = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
export const short = (a) => (typeof a === "string" && a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : String(a || ""));
export const mono = (a) => h("span.mono", short(a));
const sec = (ms) => Math.floor(Number(ms) / 1000);
const big = (x) => { try { return BigInt(String(x)); } catch (_) { return null; } };
const ZERO32 = "0x" + "0".repeat(64);
const curOf = (S) => (S && S.chain && S.chain.currency && S.chain.currency.symbol) || "$fake6529";

// A wallet's signature as the chain takes it: identity.js's normalizeSig,
// one copy for every page that signs (65 bytes, v 27 or 28, a high s
// folded to its low-s twin on secp256k1's group order).
export { normalizeSig };

// ---------------------------------------------------------------- the signatures a request gathers
// A wallet's signature (keyType 1) is its 65 bytes as hex, as before. A
// 6529 wallet's is { keyType: 5 (its recovery code) or 6 (a passkey), sig
// (64 bytes), proof } as hex: the chain reads the signer's key from the
// proof. `sigItem` gives either form from what storage or a code holds,
// or null for anything else.
export function sigItem(x) {
  if (typeof x === "string") return lc(x);
  if (!x || typeof x !== "object") return null;
  const k = x.keyType == null ? 1 : Number(x.keyType);
  if (k === 1) return typeof x.sig === "string" ? lc(x.sig) : null;
  if ((k !== 5 && k !== 6) || typeof x.sig !== "string" || typeof x.proof !== "string") return null;
  return { keyType: k, sig: lc(x.sig), proof: lc(x.proof) };
}
// One string per signature, for sets and keys.
export const itemKey = (x) => (typeof x === "string" ? lc(x) : `${x.keyType}:${lc(x.sig)}:${lc(x.proof)}`);
// As the node's describe takes it: a wallet's alone, a 6529 wallet's with
// its key type and proof.
export const wireItem = (x) => (typeof x === "string" ? { sig: x } : { sig: x.sig, keyType: x.keyType, proof: x.proof });

// ---------------------------------------------------------------- the code
// "6529sign<v>." + base64url(payload) + "." + 8 hex digits of keccak256(payload).
// Version 1, for wallet signatures only: version (1), the unsigned bytes'
// length (4 bytes, big-endian), the unsigned bytes, the signatures' count
// (1 byte), each signature's 65 bytes.
// Version 2, once a 6529 wallet has signed: the same up to the count, then
// each signature as its key type (1 byte), its length (1 byte), its bytes,
// its proof's length (2 bytes, big-endian) and the proof.
// The number in the prefix and the version byte say the same. A request
// with wallet signatures only is still written as version 1, so an app
// from before reads it; an app that reads only version 1 says a version 2
// code comes from a newer release, before it reads any of it.
export const CODE_PREFIX = "6529sign";
export const CODE_VERSION = 2;
export const MAX_SIGS = 17;
const hexToBytes = (x) => {
  const s = String(x || "").replace(/^0x/i, "");
  if (s.length % 2 || /[^0-9a-fA-F]/.test(s)) return null;
  const out = new Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
};
const bytesToHex = (b) => "0x" + b.map((x) => x.toString(16).padStart(2, "0")).join("");
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
function b64url(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | ((bytes[i + 1] || 0) << 8) | (bytes[i + 2] || 0);
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63];
    if (i + 1 < bytes.length) out += B64[(n >> 6) & 63];
    if (i + 2 < bytes.length) out += B64[n & 63];
  }
  return out;
}
function unb64url(text) {
  const out = [];
  let acc = 0, bits = 0;
  for (const c of text) {
    const v = B64.indexOf(c);
    if (v < 0) return null;
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) { bits -= 8; out.push((acc >> bits) & 255); }
  }
  // what is left over must be the padding's zero bits
  if (bits >= 6 || (acc & ((1 << bits) - 1)) !== 0) return null;
  return out;
}
const check8 = (bytes) => keccak256(bytes).slice(0, 8);

// A signature's bytes as the code holds them: { keyType, sig, proof } as
// byte arrays, or null when the chain wouldn't take its shape (a wallet's
// 65 bytes and no proof; a 6529 wallet's 64 bytes and a proof).
const SIG_LEN = { 1: 65, 5: 64, 6: 64 };
const MAX_PROOF = 0xffff;
// a recovery code's proof is its key, compressed: 33 bytes
const proofOk = (keyType, n) => (keyType === 1 ? n === 0 : keyType === 5 ? n === 33 : n > 0 && n <= MAX_PROOF);
function itemBytes(x) {
  const it = sigItem(x);
  if (it === null) return null;
  const keyType = typeof it === "string" ? 1 : it.keyType;
  const sig = hexToBytes(typeof it === "string" ? it : it.sig);
  const proof = typeof it === "string" ? [] : hexToBytes(it.proof);
  if (!sig || sig.length !== SIG_LEN[keyType] || !proof) return null;
  if (!proofOk(keyType, proof.length)) return null;
  return { keyType, sig, proof };
}

// The code of a request: its unsigned bytes ("0x…") and its signatures
// (sigItem's forms).
export function encodeRequest(unsigned, sigs = []) {
  const u = hexToBytes(unsigned);
  if (!u || !u.length) throw new Error("no unsigned bytes");
  if (sigs.length > MAX_SIGS) throw new Error("more signatures than a request holds");
  const ss = sigs.map(itemBytes);
  if (ss.some((s) => !s)) throw new Error(sigs.every((s) => typeof s === "string") ? "a signature isn't 65 bytes" : "a signature isn't one the chain takes");
  const v = ss.every((s) => s.keyType === 1) ? 1 : 2;
  const len = u.length;
  const each = v === 1 ? ss.flatMap((s) => s.sig)
    : ss.flatMap((s) => [s.keyType, s.sig.length, ...s.sig, (s.proof.length >>> 8) & 255, s.proof.length & 255, ...s.proof]);
  const payload = [v, (len >>> 24) & 255, (len >>> 16) & 255, (len >>> 8) & 255, len & 255, ...u, ss.length, ...each];
  return `${CODE_PREFIX}${v}.${b64url(payload)}.${check8(payload)}`;
}

// A pasted code read back: { unsigned, sigs } or { problem } in words that
// finish "That code can't be read: …". Spaces and line breaks a chat app
// adds are dropped. A wallet's signature reads back as hex, a 6529
// wallet's as { keyType, sig, proof }.
export function decodeRequest(text) {
  const t = String(text || "").replace(/\s+/g, "");
  if (!t) return { problem: tr("Paste the code first.") };
  const m = /^6529sign(\d+)\.([A-Za-z0-9_-]+)\.([0-9a-f]{8})$/.exec(t);
  if (!m) {
    if (!/^6529sign/.test(t)) return { problem: tr("That isn't a signing request. A request starts with 6529sign.") };
    return { problem: tr("Part of the code is missing. Copy all of it again.") };
  }
  const changed = { problem: tr("Part of the code is missing or changed. Copy all of it again.") };
  const v = m[1] === "1" ? 1 : m[1] === "2" ? 2 : 0;
  if (!v) return /^0/.test(m[1]) ? changed : { problem: tr("This request comes from a newer release of the app. Update this validator to sign it.") };
  const p = unb64url(m[2]);
  if (!p || check8(p) !== m[3]) return changed;
  if (p[0] !== v || p.length < 6) return changed;
  const len = ((p[1] << 24) >>> 0) + (p[2] << 16) + (p[3] << 8) + p[4];
  if (!len || 5 + len + 1 > p.length) return changed;
  const unsigned = bytesToHex(p.slice(5, 5 + len));
  const n = p[5 + len];
  if (n > MAX_SIGS) return changed;
  const sigs = [];
  let at = 6 + len;
  if (v === 1) {
    if (at + n * 65 !== p.length) return changed;
    for (let i = 0; i < n; i++, at += 65) sigs.push(bytesToHex(p.slice(at, at + 65)));
    return { unsigned, sigs };
  }
  for (let i = 0; i < n; i++) {
    if (at + 2 > p.length) return changed;
    const keyType = p[at], sl = p[at + 1];
    if (SIG_LEN[keyType] !== sl || at + 2 + sl + 2 > p.length) return changed;
    const sig = bytesToHex(p.slice(at + 2, at + 2 + sl));
    at += 2 + sl;
    const pl = (p[at] << 8) + p[at + 1];
    at += 2;
    if (at + pl > p.length || !proofOk(keyType, pl)) return changed;
    sigs.push(keyType === 1 ? sig : { keyType, sig, proof: bytesToHex(p.slice(at, at + pl)) });
    at += pl;
  }
  if (at !== p.length) return changed;
  return { unsigned, sigs };
}

// ---------------------------------------------------------------- kept requests
// The requests this browser holds, by transaction ID: { unsigned, sigs
// (sigItem's forms), until (ms, its expiresAt), at (ms, last change) }. A
// request that ran out is dropped when the list is read. Kept under
// pending.js's KEEP_KEY: a request signed and inside its window holds its
// number there.
// Read from storage each time, so another tab's signatures show here; this
// tab's memory holds them only where storage is off.
const mem = { all: {}, stored: true };
function readAll() {
  try {
    const v = JSON.parse(window.localStorage.getItem(KEEP_KEY) || "{}");
    mem.stored = true;
    return v && typeof v === "object" ? v : {};
  } catch (_) { mem.stored = false; return mem.all; }
}
function writeAll(all) {
  mem.all = all;
  try { window.localStorage.setItem(KEEP_KEY, JSON.stringify(all)); } catch (_) { /* storage off: this tab's memory only */ }
}
// Each signature once, in the order first seen; anything sigItem can't
// read is dropped.
function uniqueItems(list) {
  const seen = new Set(), out = [];
  for (const x of list || []) {
    const it = sigItem(x);
    if (it === null || seen.has(itemKey(it))) continue;
    seen.add(itemKey(it));
    out.push(it);
  }
  return out;
}
export function keepRequest(txId, rec) {
  const all = readAll();
  all[lc(txId)] = { unsigned: lc(rec.unsigned), sigs: uniqueItems(rec.sigs), until: Number(rec.until) || 0, at: Number(rec.at) || Date.now(), what: rec.what || null, principal: rec.principal ? lc(rec.principal) : null };
  writeAll(all);
  return all[lc(txId)];
}
export function keptRequest(txId) { return readAll()[lc(txId)] || null; }
export function dropRequest(txId) { const all = readAll(); delete all[lc(txId)]; writeAll(all); }
// The ones still open at `now` (ms), newest first; the rest are dropped.
// `principal`: only those for that account.
export function keptRequests(now, principal) {
  const all = readAll();
  let gone = false;
  for (const [k, r] of Object.entries(all)) if (!r || !(Number(r.until) > now - 600_000)) { delete all[k]; gone = true; }
  if (gone) writeAll(all);
  return Object.entries(all).map(([txId, r]) => ({ txId, ...r })).filter((r) => !principal || same(r.principal, principal)).sort((a, b) => b.at - a.at);
}
// The numbers the kept requests hold are read through this module (its
// memory where storage is off).
setKeptReader((now) => keptRequests(now));
// Signatures added to a kept request (each once): the request as kept.
export function addSignatures(txId, unsigned, sigs, until, now) {
  const r = keptRequest(txId);
  const old = r && same(r.unsigned, unsigned) ? r.sigs : [];
  return keepRequest(txId, { unsigned, sigs: [...old, ...sigs], until: until || (r && r.until), at: now, what: r && r.what, principal: r && r.principal });
}

// ---------------------------------------------------------------- the chain's types
// The operations a request may hold, as chain-tx's schema table defines
// their EIP-712 types (P61 1.9, 1.14, P40): chain.js's TX_TYPES, the one
// table every page checks drafts by. The page signs no other kind.
// A proposal's steps: Sign a request signs none of them (chain.js).
export { SIGN_FIRST_ONLY };
// Giving proxy TDH and a proxy's new end date (rule version 12, an identity's
// money rule) are said from their body, with the names the node gives for
// its ids (ptdh.js, signReads).
export const REQUEST_OPS = Object.fromEntries(["BALANCE_TRANSFER", "POLICY_SET", "RECOVERY_START", "SHARED_CREATE", "POLICY_CANCEL", "IDENTITY_JOIN", "IDENTITY_REMOVE", "DELEGATION_SET", "DELEGATION_REVOKE", ...PTDH_REQUEST_OPS, ...SIGN_FIRST_ONLY].map((k) => [k, TX_TYPES[k]]));
const DOMAIN_TYPE = [["name", "string"], ["version", "string"], ["salt", "bytes32"]];
const sameFields = (list, want) => Array.isArray(list) && list.length === want.length && want.every(([n, t], i) => list[i] && list[i].name === n && list[i].type === t);
const strayFields = (obj, want) => !!obj && typeof obj === "object" && Object.keys(obj).some((k) => !want.some(([n]) => n === k));

// The node's reading of a request, checked before any wallet sees it.
// `o`: { opName, opVersion and body (below), txId, networkId (this node's),
// mainnet, firstSigners (the key types the first signer may have here:
// [1], an Ethereum wallet, unless the caller signs for a 6529 wallet or as
// a member) }. Returns the
// problems, in words that finish "…, so it never reached your wallet:
// <problem>."; empty means the wallet signs exactly the transaction the
// node described, on this network, with no tip, sponsor or Ethereum read.
const championSpec = (d) => CHAMPION_FORMS.find((x) => d && x.name === d.opName && x.version === d.opVersion && x.op === d.opType);
const reviewChampion = (d) => championReview(d?.typedData, championSpec(d), d?.championFunding, d?.committee, d?.txId);

export function checkRequestTyped(typed, o) {
  // `o.opVersion`: another form than 1 of a proposal's step is checked
  // against its own template, the one the body asked for (`o.body`) names
  // by its pair (chain.js txTypeOf: rule version 15's PROPOSAL_CREATE at
  // opVersion 2, PROPOSAL_APPROVE and PROPOSAL_EXECUTE at opVersion 3)
  const spec = championSpec(o) || (o.opVersion != null && Number(o.opVersion) !== 1 ? (SIGN_FIRST_ONLY.includes(o.opName) ? txTypeOf(o.opName, o.opVersion, undefined, o.body) : null) : REQUEST_OPS[o.opName]);
  if (!spec) return ["this app doesn't sign that kind of transaction"];
  if (!typed || typeof typed !== "object") return ["it isn't EIP-712 typed data"];
  const p = [];
  if (championSpec(o) && !championReview(typed, spec, o.championFunding, o.committee, o.txId)) p.push("its Champion action or funding terms are incomplete");
  const d = typed.domain || {};
  if (Object.keys(d).sort().join(",") !== "name,salt,version" || d.name !== "6529 Network" || d.version !== "1") p.push("its domain isn't the 6529 Network's");
  if (!o.networkId || !same(d.salt, o.networkId)) p.push("it is for another network");
  if (o.mainnet && !same(o.networkId, MAINNET_NETWORK_ID)) p.push("this validator names another network than the main one");
  if (typed.primaryType !== spec.primary) p.push(tr`it is a ${JSON.stringify(typed.primaryType)}, not a ${spec.primary}`);
  const t = typed.types || {};
  const bodyName = `${spec.primary}Body`;
  const want = { EIP712Domain: DOMAIN_TYPE, [spec.primary]: [["header", "TxHeader"], ["body", bodyName]], TxHeader: TX_HEADER, [bodyName]: spec.body, ...(spec.structs || {}) };
  for (const [k, fields] of Object.entries(want)) if (!sameFields(t[k], fields)) { p.push(tr`its ${k} type isn't the chain's`); break; }
  const extra = Object.keys(t).filter((k) => !(k in want));
  if (extra.length) p.push(tr`it defines other types: ${extra.join(", ")}`);
  const m = typed.message || {}, hd = m.header || {}, b = m.body || {};
  if (strayFields(m, [["header"], ["body"]]) || strayFields(hd, TX_HEADER) || strayFields(b, spec.body)) p.push("it carries fields its types don't name");
  // the first signer is a wallet: an Ethereum one (1), or a 6529 wallet
  // by its recovery code (5) or a passkey (6); never a session key
  const firstSigners = (o.firstSigners || [1]).filter((k) => k === 1 || k === 5 || k === 6);
  if (!firstSigners.includes(Number(hd.keyType)) || !same(hd.authRef, ZERO32)) p.push("its first signer isn't a wallet");
  if (Number(hd.feeMode) !== 3 || !same(hd.sponsorRef, ZERO32)) p.push("its fee isn't paid by its own account");
  if (big(hd.ethRefNumber) !== 0n || !same(hd.ethRefHash, ZERO32)) p.push("it reads Ethereum");
  if (big(hd.tipPerRU) !== 0n) p.push("it adds a tip");
  if (big(hd.maxFee) === null || big(hd.nonce) === null) p.push("its fee limit or number isn't a whole number");
  const dg = eip712Digest(typed);
  if (!dg || typeof o.txId !== "string" || !same(dg, o.txId)) p.push("its ID isn't the digest your wallet signs");
  return p;
}

// ---------------------------------------------------------------- the request's limits
// Checked with checkRequestTyped before any wallet (MetaMask, a passkey or
// a recovery code) is asked: the line (lane) the request waits in is one
// its kind of change uses; its fee limit is within the network's ceiling
// (GET /chain fees.base, as the Wallet page's drafts are held to; refused
// when the node doesn't say its fees); its time window is open by the
// node's time, starts within a minute, is at most a day long, and the
// node's time is this computer's to ten minutes; its rule version is the
// chain's. `o`: { opName, chain (GET /chain), now (the node's time, ms) }.
// Returns the problems in checkRequestTyped's words.
//
// The lines: a wallet's own change (no principal) uses the Wallet page's
// lines for its kind (wallet-api LANES), else 0, 1 and 4 to 7. An
// identity's or a shared wallet's request also keeps 0, 1 and 4 to 7,
// because rules.js drafts them with no nonceLane on this line (the node's
// draft puts them on line 0); the Transactions port moves those onto the
// Wallet page's lines and this table follows it. A removal from an
// identity may also take 8 to 15; a nonce skip any line.
const EVERYDAY_LANES = [0, 1, 4, 5, 6, 7];
const SAFETY_LANES = [8, 9, 10, 11, 12, 13, 14, 15];
const OP_IDENTITY_REMOVE = 0x0110, OP_NONCE_SKIP = 0x0201;
export function lanesFor(op, principal) {
  const code = Number(op);
  if (code === OP_NONCE_SKIP) return [...EVERYDAY_LANES, 2, 3, ...SAFETY_LANES].sort((a, b) => a - b);
  const own = LANES[code] || null;
  const removal = code === OP_IDENTITY_REMOVE ? SAFETY_LANES : [];
  const ownChange = !principal || same(principal, ZERO32);
  const list = ownChange ? [...(own || EVERYDAY_LANES), ...removal] : [...EVERYDAY_LANES, ...(own || []), ...removal];
  return [...new Set(list)].sort((a, b) => a - b);
}
export function requestLimits(typed, unsigned, o = {}) {
  const p = [];
  const hd = (typed && typed.message && typed.message.header) || {};
  const spec = championSpec(o) || (typeof o.opName === "string" && Object.prototype.hasOwnProperty.call(TX_TYPES, o.opName) ? TX_TYPES[o.opName] : null);
  const lane = big(hd.nonceLane);
  if (!spec || lane === null || !lanesFor(spec.op, hd.principal).includes(Number(lane))) p.push("it would wait in another line than this kind of change uses");
  const c = o.chain || {};
  const rv = Number(c.rule_version);
  if (c.rule_version == null || c.rule_version === "" || !Number.isInteger(rv) || big(hd.ruleVersion) === null || Number(hd.ruleVersion) !== rv) p.push("it is for other rules than the chain's");
  const fee = big(hd.maxFee), work = big(hd.maxWork);
  const size = typeof unsigned === "string" && /^0x([0-9a-fA-F]{2})+$/.test(unsigned) ? (unsigned.length - 2) / 2 : null;
  if (!(c.fees && Array.isArray(c.fees.base) && c.fees.base.length)) p.push("this validator doesn't say the network's fees, so its fee limit can't be checked");
  else if (fee === null || work === null || size === null || fee > feeCeiling(work, size + MAX_SIGS * SIG_ENTRY_MOST, c.fees)) p.push("its fee limit is far above the network's fees");
  // the node's time places the window; it must be this computer's to ten
  // minutes, whatever the network
  const now = Number(o.now), clock = Date.now();
  if (!Number.isFinite(now) || Math.abs(now - clock) > CLOCK_ROOM_MS) p.push("your validator's clock is more than ten minutes from this computer's");
  const nb = big(hd.notBefore), ex = big(hd.expiresAt), at = Number.isFinite(now) ? BigInt(Math.floor(now)) : null;
  if (nb === null || ex === null || ex <= nb || at === null) p.push("its time window isn't one the chain takes");
  else if (ex <= at) p.push("its time window has ended");
  else if (ex - nb > MAX_WINDOW_MS) p.push("its time window is longer than the chain allows");
  else if (nb > at + 60_000n) p.push("it starts more than a minute from now");
  return p;
}
// An amount as the wallet shows it, a whole number in the smallest unit,
// and what it is in the currency: "25000000000000000000 in the smallest
// unit is 25 $fake6529".
const inCurrency = (v) => amount(String(v), { dp: 18 }).replace(/\.?0+$/, "");
export const smallestWords = (v, cur) => tr`${String(v)} in the smallest unit is ${inCurrency(v)} ${cur}`;
// The fee limit's line: "the most the fee can be, in the smallest unit:
// 2400000000000000 is 0.0024 $fake6529".
export const feeLimitWords = (v, cur) => tr`the most the fee can be, in the smallest unit: ${String(v)} is ${inCurrency(v)} ${cur}`;

// ---------------------------------------------------------------- rules in words
// A member's name in a rule: what the page knows of it (`names(address)`:
// "you", "this validator's wallet"), else its short address.
export function memberName(members, i, names) {
  const m = (members || []).find((x) => Number(x.index) === Number(i));
  if (!m) return `member ${Number(i) + 1}`;
  const n = names ? names(m.address) : null;
  return n || short(m.address);
}
// "A", "A and B", "A, B and C"; "A or B", "A, B or C".
export function listWords(xs, join = "and") {
  if (xs.length <= 1) return xs.join("");
  return `${xs.slice(0, -1).join(", ")} ${join} ${xs[xs.length - 1]}`;
}
const flat = (t) => Array.isArray(t.of) && t.of.length > 0 && t.of.every((x) => x && x.op === "member");
// A DELAY node's hours (1.12) as words: "2 days", "a day", "36 hours".
export function waitWords(hours) {
  const x = Number(hours);
  if (x > 0 && x % 24 === 0) return x === 24 ? "a day" : tr`${x / 24} days`;
  return x === 1 ? "an hour" : tr`${x} hours`;
}
// Whether a tree's words take a singular verb: one member, or any one.
const one = (t) => !!t && (t.op === "member" || t.op === "any" || (t.op === "atLeast" && Number(t.k) === 1) || ((t.op === "all" || t.op === "any") && (t.of || []).length === 1));
// A rule's tree in words, as what it needs: "any 2 of A, B and C", "all
// of A, B and C", "both A and B", "any one of A or B", "A". A nested rule joins its parts.
export function ruleWords(t, members, names) {
  if (!t) return "no rule";
  const nm = (i) => memberName(members, i, names);
  const parts = (x) => (x.of || []).map((y) => ruleWords(y, members, names));
  switch (t.op) {
    case "member": return nm(t.member);
    case "all": {
      if ((t.of || []).length === 1) return parts(t)[0];
      // a proposal's spending rule (1.12): approvals, then one wait
      const wait = (t.of || []).filter((x) => x && x.op === "delay");
      const rest = (t.of || []).filter((x) => !x || x.op !== "delay");
      if (wait.length === 1 && rest.length === 1) {
        return tr`${ruleWords(rest[0], members, names)} ${one(rest[0]) ? "approves" : "approve"} a payment; after a wait of ${waitWords(wait[0].hours)}, anyone can send it before the proposal closes`;
      }
      // two members: "both A and B"
      return flat(t) ? `${t.of.length === 2 ? "both" : "all of"} ${listWords(t.of.map((x) => nm(x.member)))}` : listWords(parts(t).map((x) => `(${x})`), "and");
    }
    case "any":
      if ((t.of || []).length === 1) return parts(t)[0];
      return flat(t) ? tr`any one of ${listWords(t.of.map((x) => nm(x.member)), "or")}` : listWords(parts(t).map((x) => `(${x})`), "or");
    case "atLeast": {
      const k = Number(t.k), n = (t.of || []).length;
      if (k >= n) return ruleWords({ op: "all", of: t.of }, members, names);
      if (k === 1) return ruleWords({ op: "any", of: t.of }, members, names);
      return flat(t) ? `any ${k} of ${listWords(t.of.map((x) => nm(x.member)))}` : `any ${k} of ${listWords(parts(t).map((x) => `(${x})`))}`;
    }
    case "after": return `a time condition`;
    case "delay": return tr`a wait of ${waitWords(t.hours)}`;
    default: return "a TDH or REP condition";
  }
}
// A class as the page names it, for an identity or a shared account.
export function classWords(c, kind) {
  if (c === "money") return kind === "identity" ? tr("Spending, delegations and primary address") : tr("Spending");
  if (c === "policy") return kind === "identity" ? tr("Changing wallets and rules") : tr("Changing members and rules");
  if (c === "recovery") return tr("Recovery");
  return tr("Other changes");
}

// ---------------------------------------------------------------- a request in words
// What a request does, in one sentence, from the node's reading `d`.
// `o`: { cur, names(address), full (every address another wallet could
// be made to look like written out whole: a request's own page) }.
export function requestTitle(d, o = {}) {
  const b = (d && d.typedData && d.typedData.message && d.typedData.message.body) || {};
  const e = (d && d.effect) || {};
  const who = accountWords(d, o);
  const cur = o.cur || "$fake6529";
  const addr = (a) => (o.full ? lc(a) : short(a));
  const review = reviewChampion(d);
  if (review) return review.title + ".";
  switch (d && d.opName) {
    case "BALANCE_TRANSFER": {
      const to = Number(b.recipientKind) === 2 && /^0x0{24}[0-9a-f]{40}$/i.test(String(b.recipient)) ? addr("0x" + String(b.recipient).slice(26)) : `shared wallet ${addr(b.recipient)}`;
      const unit = e.currency === false ? "of another asset" : cur;
      return tr`Send ${amount(String(b.amount), { dp: 18 }).replace(/(\.\d\d\d*?)0+$/, "$1")} ${unit} from ${who} to ${to}.`;
    }
    case "POLICY_SET": return e.first ? tr`Set the first signing rules of ${who}.` : tr`Change the signing rules of ${who}.`;
    case "RECOVERY_START": return tr`Start a recovery of ${who}.`;
    case "POLICY_CANCEL": return Number(b.kind) === 2 ? tr`Cancel the waiting recovery of ${who}.` : tr`Cancel the waiting change to the signing rules of ${who}.`;
    case "SHARED_CREATE": {
      const n = (b.members || []).length, p = hasRecoveryPerson(b);
      const k = p ? n - 1 : n;
      return tr`Create a shared wallet of ${k} ${k === 1 ? "member" : "members"}${p ? " and a recovery person" : ""}.`;
    }
    case "IDENTITY_JOIN": return tr`Add wallet ${addr(b.wallet)} to ${who}.`;
    case "IDENTITY_REMOVE": return same(b.wallet, d.entry0) ? tr`Wallet ${addr(b.wallet)} leaves ${who}.` : tr`Remove wallet ${addr(b.wallet)} from ${who}.`;
    case "DELEGATION_SET": {
      const a = addr(b.delegate), u = Number(b.useCase);
      if (u === 997) return tr`Make ${a} the primary address of ${who}.`;
      if (u === 3) return tr`Send the airdrops of ${who} to ${a}.`;
      if (u === 17) return tr`Send the mints of ${who} to ${a}.`;
      if (u === 2) return tr`Let ${a} mint for ${who}.`;
      if (u === 4) return tr`Let ${a} vote for ${who}.`;
      if (u === 1) return tr`Let ${a} act for ${who} in every use.`;
      return tr`Let ${a} act for ${who}.`;
    }
    case "DELEGATION_REVOKE": {
      const a = addr(b.delegate), u = Number(b.useCase);
      if (u === 997) return tr`Stop ${a} being the primary address of ${who}.`;
      if (u === 3) return tr`Stop sending the airdrops of ${who} to ${a}.`;
      if (u === 17) return tr`Stop sending the mints of ${who} to ${a}.`;
      if (u === 2) return tr`Stop ${a} minting for ${who}.`;
      if (u === 4) return tr`Stop ${a} voting for ${who}.`;
      return tr`Stop ${a} acting for ${who}.`;
    }
    case "PTDH_GRANT":
    case "PTDH_END_SET": return ptdhRequestTitle(d, who, o.ptdh || {});
    default: return tr("A transaction this app doesn't sign.");
  }
}
// Whether a policy body names a recovery person: one member its recovery
// rule (class 3) names alone, named by no other rule.
export function hasRecoveryPerson(b) {
  const ns = (b && b.nodes) || [];
  const rec = ns.filter((n) => Number(n.class) === 3);
  if (rec.length !== 1 || Number(rec[0].op) !== 1) return false;
  const i = String(rec[0].arg).toLowerCase();
  return !ns.some((n) => Number(n.class) !== 3 && Number(n.op) === 1 && String(n.arg).toLowerCase() === i);
}
// The member indexes a rule's tree names.
export function treeMembers(t, out = new Set()) {
  if (!t) return out;
  if (t.op === "member") out.add(Number(t.member));
  for (const x of t.of || []) treeMembers(x, out);
  return out;
}
// A shared wallet's recovery person, from the node's JSON of its policy:
// the one member its recovery rule names alone, named by no other rule.
// Null for none.
export function recoveryPersonOf(policy) {
  if (!policy) return null;
  const rec = (policy.rules || []).find((r) => r.class === "recovery");
  if (!rec || !rec.tree || rec.tree.op !== "member") return null;
  const i = Number(rec.tree.member);
  if ((policy.rules || []).some((r) => r.class !== "recovery" && treeMembers(r.tree).has(i))) return null;
  const m = (policy.members || []).find((x) => Number(x.index) === i);
  return m ? lc(m.address) : null;
}
// The rules a request's SIGNED body sets (POLICY_SET, RECOVERY_START,
// SHARED_CREATE: the typed data's own members and nodes, what the wallet
// signs), in the node's JSON shape (chain-api policy.rs policy_json): its
// members by index and address, each class's tree from the last node of
// the class's first run, as the chain reads a rule (shared.rs rules), and
// which members meet each rule alone. Null for a body with no policy.
const CLASS_NAMES = { 1: "money", 2: "policy", 3: "recovery" };
const argBytes = (x) => (String(x || "").replace(/^0x/i, "").match(/../g) || []).map((y) => parseInt(y, 16));
function treeOf(run, i = run.length - 1, depth = 0) {
  const n = run[i], arg = argBytes(n.arg), first = arg.length ? arg[0] : null;
  // the node's depth limit (policy.rs node_json: shared::MAX_DEPTH + 4)
  const of = () => (depth >= 8 ? [] : (n.inputs || []).map(Number).filter((j) => j < i).map((j) => treeOf(run, j, depth + 1)));
  const num = () => arg.reduce((a, b) => a * 256n + BigInt(b), 0n);
  switch (Number(n.op)) {
    case 1: return { op: "member", member: first };
    case 2: return { op: "all", of: of() };
    case 3: return { op: "any", of: of() };
    case 4: return { op: "atLeast", k: first, of: of() };
    case 5: return { op: "after", ms: num().toString() };
    case 6: return { op: "delay", hours: Number(num()) };
    default: return { op: "weight", code: Number(n.op) };
  }
}
// Whether `set` (member indexes) meets a tree, time and weight nodes false.
const meetsTree = (t, set) => (!t ? false : t.op === "member" ? set.has(Number(t.member)) : t.op === "all" ? (t.of || []).every((x) => meetsTree(x, set))
  : t.op === "any" ? (t.of || []).some((x) => meetsTree(x, set)) : t.op === "atLeast" ? (t.of || []).filter((x) => meetsTree(x, set)).length >= Number(t.k) : false);
export function signedPolicy(b) {
  if (!b || !Array.isArray(b.members) || !Array.isArray(b.nodes)) return null;
  const members = b.members.map((m, i) => ({ index: i, address: "0x" + String((m && m.id) || "").slice(-40).toLowerCase() }));
  const runs = [];
  for (const n of b.nodes) {
    const c = Number(n && n.class);
    if (!runs.length || runs[runs.length - 1].class !== c) runs.push({ class: c, nodes: [] });
    runs[runs.length - 1].nodes.push(n);
  }
  const rules = [1, 2, 3].map((c) => {
    const r = runs.find((x) => x.class === c);
    if (!r) return null;
    const tree = treeOf(r.nodes);
    return { class: CLASS_NAMES[c], tree, alone: meetsTree(tree, new Set()) ? [] : members.filter((m) => meetsTree(tree, new Set([m.index]))).map((m) => m.index) };
  }).filter(Boolean);
  return { version: Number(b.version), members, rules, recovery: rules.some((r) => r.class === "recovery") };
}
// Whether the node's reading of the rules (its effect.policy) differs from
// the rules the request's typed data signs: its members, or a rule's
// class or tree. A request whose reading differs is never signed here.
export function rulesMismatch(d) {
  const e = (d && d.effect) || {};
  if (!["policy_set", "recovery_start", "shared_create"].includes(e.kind)) return false;
  const signed = signedPolicy(d.typedData && d.typedData.message && d.typedData.message.body);
  const said = e.policy;
  if (!signed || !said || !Array.isArray(said.members)) return true;
  // the node's JSON keys come sorted (serde_json's map): compared by key
  const canon = (x) => (Array.isArray(x) ? `[${x.map(canon).join(",")}]` : x && typeof x === "object" ? `{${Object.keys(x).sort().map((k) => `${JSON.stringify(k)}:${canon(x[k])}`).join(",")}}` : JSON.stringify(x === undefined ? null : x));
  const mem = (list) => canon(list.map((m) => [Number(m.index), lc(m.address)]));
  const rules = (list) => canon((list || []).map((r) => [r.class, r.tree]));
  return mem(said.members) !== mem(signed.members) || rules(said.rules) !== rules(signed.rules) || !!said.recovery !== signed.recovery;
}
// The rules a request would set (POLICY_SET, RECOVERY_START,
// SHARED_CREATE) or leave (a wallet's removal), as a co-signer must see
// them before signing: each member written out whole, one a line, with
// whether it is new to the rules; each rule in words; the recovery person
// or that there is none; and the members the change takes out. The rules
// set are the request's signed body's (signedPolicy), never the node's
// reading of them; a wallet's removal says what the node reads is left.
// `kind`: "identity" or "shared". Returns { head, members: [{ n,
// address, tags }], rules: [[class words, rule words]], recovery, out,
// policy } or null.
export function newRules(d, kind, names) {
  const e = (d && d.effect) || {};
  const policy = e.kind === "identity_remove" ? (e.rulesAfter && typeof e.rulesAfter === "object" ? e.rulesAfter : null) : signedPolicy(d && d.typedData && d.typedData.message && d.typedData.message.body);
  if (!policy || !Array.isArray(policy.members)) return null;
  const head = { policy_set: e.first ? "Its first rules" : "The new rules", recovery_start: "The members and rules after the recovery", shared_create: "Its members and rules", identity_remove: "The rules once it leaves" }[e.kind];
  if (!head) return null;
  const person = kind === "shared" ? recoveryPersonOf(policy) : null;
  const r = (d && d.rule) || {};
  // who is in the rules now: the rule's members, or for first rules none
  const now = r.kind === "rule" ? (r.members || []).map((m) => lc(m.address)) : [];
  const fresh = e.kind !== "shared_create" && !e.first && now.length > 0;
  const label = (a) => (names ? names(a) : null);
  const members = policy.members.map((m) => {
    const a = lc(m.address);
    const tags = [label(a), person && same(a, person) ? "Recovery person" : null, fresh && !now.includes(a) ? "New" : null].filter(Boolean);
    return { n: Number(m.index) + 1, address: a, tags };
  });
  const short2 = (a) => { const t = label(a); return person && same(a, person) ? `${short(a)} (recovery person)` : t ? `${short(a)} (${t.toLowerCase()})` : null; };
  const rules = (policy.rules || []).map((x) => [classWords(x.class, kind), ruleWords(x.tree, policy.members, short2)]);
  const recovery = policy.recovery ? null : kind === "shared" ? "No recovery person." : "No recovery rule.";
  const out = fresh ? now.filter((a) => !policy.members.some((m) => same(m.address, a))) : [];
  return { head, members, rules, recovery, out, policy };
}
// When one wallet alone meets the rule for the wallets and the rules (the
// node's `alone` of that rule): a warning, else null.
export function aloneWords(policy, kind) {
  const r = ((policy && policy.rules) || []).find((x) => x.class === "policy");
  const idx = r && Array.isArray(r.alone) ? r.alone : [];
  if (!idx.length) return null;
  const who = idx.map((i) => (policy.members || []).find((m) => Number(m.index) === Number(i))).filter(Boolean).map((m) => short(m.address));
  const one = who.length === 1 ? who[0] : `Any one of ${listWords(who, "or")}`;
  return kind === "identity" ? tr`${one} alone can change these rules and add or remove wallets. Anyone who steals ${who.length === 1 ? "it" : "one"} can too.`
    : tr`${one} alone can change the members and rules. Anyone who steals ${who.length === 1 ? "that key" : "one of those keys"} can too.`;
}
// The account a request acts for, in words.
export function accountWords(d, o = {}) {
  const p = (d && d.principal) || {};
  if (p.kind === "shared") return tr`shared wallet ${short(p.id)}`;
  if (p.kind === "identity") return p.handle ? `identity ${displayHandle(p.handle)}` : o.mine ? "your identity" : `identity ${short(p.id)}`;
  return tr("your wallet");
}
// The lines under the title: what happens and when.
export function effectLines(d, o = {}) {
  const e = (d && d.effect) || {};
  const out = [];
  const at = (ms) => whenHere(sec(ms));
  switch (e.kind) {
    case "policy_set": {
      // a change to a rule with a wait or another time or weight condition
      // waits on the chain whichever way it goes (1.12), so it isn't
      // called looser
      const nodes = (d && d.typedData && d.typedData.message && d.typedData.message.body && d.typedData.message.body.nodes) || [];
      const timedRule = nodes.some((n) => [5, 6].includes(Number(n.op)) || Number(n.op) >= 16);
      if (e.first) out.push(tr("These are its first rules. They apply as soon as the change is in a block."));
      else if (e.atOnce) out.push(tr("The new rules are stricter, so they apply as soon as the change is in a block."));
      else if (timedRule) out.push(tr`Changes to a rule with a wait take ${days(e.delayMs)}: the new rules apply about ${at(e.appliesAtMs)}, unless the current rules' signers cancel them.`);
      else out.push(tr`The new rules are looser, so they wait ${days(e.delayMs)}: they apply about ${at(e.appliesAtMs)}, unless the current rules' signers cancel them.`);
      if (e.replacesWaiting) out.push(tr("They replace the change that is waiting now."));
      if (e.dropsWaiting) out.push(tr("The looser change that is waiting now is dropped."));
      break;
    }
    case "recovery_start":
      out.push(tr`The new members and rules wait ${days(e.delayMs)}: they apply about ${at(e.appliesAtMs)}, unless the current rules' signers cancel them.`);
      if (e.replacesWaiting) out.push(tr("This replaces the recovery that is waiting now."));
      break;
    case "policy_cancel":
      out.push(e.cancels === "recovery" ? tr("The recovery stops. The rules in force stay.") : tr("The waiting change is dropped. The rules in force stay."));
      break;
    case "shared_create":
      out.push(tr`Its ID will be ${short(e.account)}. It holds its own balance, and money leaves it only under its rules.`);
      break;
    // A member's removal unbinds it: the rules become ALL over the members
    // still bound, or end with none left, and a waiting change or recovery
    // is dropped whether or not it names the wallet (chain-exec
    // bindings/mod.rs:265-322). A wallet only the waiting change names:
    // that change goes, the rules in force stay (:320-322).
    case "identity_remove":
      if (e.rulesAfter && typeof e.rulesAfter === "object") out.push(tr("It is a member of the signing rules. Until you set new rules, every member that stays signs each change they cover."), RULES_DROPPED);
      else if (e.rulesAfter === "none") out.push(tr`No member of its rules is left, so its rules end. ${RULES_ENDED}`, RULES_DROPPED);
      else if (e.dropsWaiting) out.push(tr("The change that is waiting names this wallet, so it is dropped. The rules in force stay."));
      break;
    default: break;
  }
  return out;
}
const days = (ms) => { const d = Math.round(Number(ms) / 86_400_000); return d === 1 ? "a day" : `${d} days`; };

// Why the chain would refuse it as the node reads it now, in words.
const FAILS = {
  MEMBER_UNPROVEN: "A member's wallet has never signed anything on the 6529 chain, so the chain would refuse it. Send any transaction from that wallet first.",
  MEMBER_NOT_BOUND: "A member isn't a wallet of the identity, so the chain would refuse it.",
  POLICY_NOT_DIRECT: "An identity's rules can only name wallets, so the chain would refuse it.",
  RECOVERY_PENDING: "A recovery is waiting, so looser rules can't be set. Cancel the recovery first.",
  WEAKENING_PENDING: "A looser change of the rules is waiting, so a recovery can't start until it applies or is cancelled.",
  NOT_FOUND: "Nothing of that kind is waiting, so there is nothing to cancel.",
};
// A code the page has no words for is said plainly, never by its name.
const ownKey = (t, k) => (t && typeof k === "string" && Object.prototype.hasOwnProperty.call(t, k) ? t[k] : null);
export function failWords(f, kind) {
  if (!f || typeof f !== "object") return null;
  const byKind = ownKey(PROPOSAL_KIND_FAILS, kind);
  if (ownKey(byKind, f.name)) return byKind[f.name];
  if (typeof kind === "string" && kind.startsWith("proposal_") && ownKey(PROPOSAL_FAILS, f.name)) return PROPOSAL_FAILS[f.name];
  return ownKey(FAILS, f.name) || tr("The chain would refuse it as it stands.");
}
// A send of a proposal (effect `proposal_execute3`) carries out a change
// of the shared wallet's rules, and the node runs that change as the chain
// would, in `does`, with its own kind and refusal (chain-api policy.rs
// proposal_execute3_effect). That refusal in its own words, or null: for
// example a stop with nothing waiting, where the send's own code is the
// change's NOT_FOUND, not a missing proposal.
export function doesFailWords(e) {
  const d = e && typeof e === "object" && e.does && typeof e.does === "object" ? e.does : null;
  // A send can fail before the chain checks the change itself.
  return d && d.fails && e.fails && typeof e.fails.name === "string" && e.fails.name === d.fails.name ? failWords(d.fails, d.kind) : null;
}
// The refusal in a reading's effect `e` in words, the change's own first.
export function effectFailWords(e) {
  if (!e || typeof e !== "object" || !e.fails) return null;
  return doesFailWords(e) || failWords(e.fails, e.kind);
}
// A proposal's refusals (rule version 10, proposals.js), as the node reads
// them before anything is signed.
const PROPOSAL_FAILS = {
  NOT_FOUND: "No shared wallet or proposal has that ID on the chain, so the chain would refuse it.",
  NOT_PROPOSAL_MODE: "This shared wallet pays by co-signing, not by proposal, so the chain would refuse it.",
  PROPOSAL_CLOSED: "This proposal no longer takes approvals: it was paid or cancelled, or its time ran out.",
  PROPOSAL_APPROVAL_INVALID: "The chain can't read the approval your wallet signed, so it would refuse it.",
};
// The refusals of a change of a shared wallet's rules, a recovery or a stop
// by proposal (rule version 15), by the reading's kind, read before
// PROPOSAL_FAILS: the same code means another thing for each (chain-api
// policy.rs proposal_create2_effect, proposal_execute3_effect,
// proposal_approve3_effect).
const PROPOSAL_KIND_FAILS = {
  proposal_create2: {
    CREATOR_NOT_ELIGIBLE: "Only a member of this shared wallet can propose a change of its rules, so the chain would refuse it.",
    TOO_MANY_PROPOSALS: "This wallet already has a proposal of its own open for this shared wallet, so the chain would refuse another.",
    EXPIRED_AT_EXECUTION: "Its time for approvals would end before the chain takes it, so the chain would refuse it.",
    LIMIT: "Its approvals would stay open longer than the chain allows, so the chain would refuse it. Choose a shorter time.",
    RULE_NOT_MET: "This shared wallet has no recovery rule, so the chain would refuse it.",
  },
  proposal_execute3: {
    APPROVAL_FORM: "This doesn't match the proposal on the chain, so the chain would refuse it.",
    ACTION_OUT_OF_BOUNDS: "The new rules have more members, or REP conditions that need more approvers, than the chain allows now, so the chain would refuse it.",
    RULE_NOT_MET: "The proposal doesn't have the approvals its rule needs yet, so the chain would refuse it.",
  },
  proposal_approve3: {
    APPROVAL_FORM: "This proposal is in the chain's older form, which takes no approval of this kind, so the chain would refuse it.",
    PROPOSAL_APPROVAL_INVALID: "This doesn't match the proposal on the chain, or this wallet can't approve or close it, so the chain would refuse it.",
  },
};

// ---------------------------------------------------------------- who signs
// Where a request stands, from the node's reading `d`: { signed (the
// addresses whose signatures count), more (the fewest still needed, or
// null), from (the addresses whose signature still helps), done (the rule
// is met by the minimal-set rule), dead (it can't be met any more) }.
// Whether the wallet that signs first has signed. A 6529 wallet signs with
// a key of its own, whose address isn't always the wallet's: the node names
// the wallet on that row.
// A change to a wallet's own rules that adds signers: each new one approves
// it too, which only the Wallet page's own flows gather (`rule.needed`).
export const needsNewSigners = (d) => !!(d && d.rule && d.rule.kind === "wallet" && Array.isArray(d.rule.needed) && d.rule.needed.length > 0);
export const entry0Signed = (d) => !!(d && d.entry0) && ((d && d.signatures) || []).some((s) => s.ok && (same(s.wallet, d.entry0) || same(s.address, d.entry0)));
export function progressOf(d) {
  const r = (d && d.rule) || {};
  const sigs = (d && d.signatures) || [];
  const ok = sigs.filter((s) => s.ok).map((s) => lc(s.address));
  const e0 = lc(d && d.entry0), joiner = d && d.joiner ? lc(d.joiner) : null;
  const has0 = entry0Signed(d);
  const need0 = e0 && !has0 ? [e0] : [];
  const needJ = joiner && !ok.includes(joiner) ? [joiner] : [];
  if (r.kind === "rule") {
    const ms = r.members || [];
    const signed = ms.filter((m) => m.signed).map((m) => lc(m.address));
    const from = ms.filter((m) => m.helps).map((m) => lc(m.address)).filter((a) => a !== e0);
    const more = r.fewestMore == null ? null : Number(r.fewestMore) + needJ.length;
    return { kind: "rule", signed: [...new Set([...(has0 ? [e0] : []), ...signed, ...(joiner && ok.includes(joiner) ? [joiner] : [])])], more, from: [...need0, ...needJ, ...from], done: !!d.complete, dead: r.canComplete === false };
  }
  // a 6529 wallet with rules of its own: they govern the request, and the
  // wallet's own signers meet them. This page takes the one that signs
  // first; once it has, a request its rules still refuse is `stuck`.
  if (r.kind === "wallet") {
    const refused = (x) => !!x && typeof x === "object" && x.ok === false;
    const stuck = has0 && !d.complete && (refused(r.verdict) || refused(r.principalAlone) || needsNewSigners(d));
    return { kind: "wallet", signed: [...(has0 ? [e0] : []), ...(joiner && ok.includes(joiner) ? [joiner] : [])], more: d.complete ? 0 : stuck ? null : need0.length + needJ.length, from: [...need0, ...needJ], done: !!d.complete, dead: false, stuck };
  }
  if (r.kind === "every") {
    const ws = r.wallets || [];
    const left = ws.filter((w) => !w.signed).map((w) => lc(w.address));
    return { kind: "every", signed: ws.filter((w) => w.signed).map((w) => lc(w.address)), more: left.length, from: left, done: !!d.complete, dead: false };
  }
  if (r.kind === "one") return { kind: "one", signed: has0 ? [e0] : [], more: need0.length + needJ.length, from: [...need0, ...needJ], done: !!d.complete, dead: false };
  return { kind: "none", signed: [], more: null, from: [], done: false, dead: true };
}

// Whether `acct` may sign the request now: { ok, words }. A signature
// that would make the set more than the rule needs is refused here, so no
// wallet signs one (the chain refuses the whole transaction, 0x0212).
export function maySign(d, acct, now) {
  const a = lc(acct);
  if (!d || !isAddress(a)) return { ok: false, words: tr("Connect a wallet first.") };
  const P = progressOf(d);
  const sigs = d.signatures || [];
  if (sigs.some((s) => s.ok && (same(s.address, a) || same(s.wallet, a)))) return { ok: false, words: tr("This wallet has signed this request already.") };
  const w = d.window || {};
  if (w.state === "over" || Number(w.expiresAt) <= now) return { ok: false, words: tr`This request ran out on ${whenHere(sec(w.expiresAt))}. Start it again.` };
  if (d.nonce && d.nonce.state === "used") return { ok: false, words: voidWords(d) };
  // a change the chain would refuse is never signed, whoever asks
  if (d.effect && d.effect.fails) return { ok: false, words: effectFailWords(d.effect) };
  if (d.admission) return { ok: false, words: tr("The chain's rules would refuse this transaction as it stands. Ask for a new request.") };
  if (P.done) return { ok: false, words: tr("Enough wallets have signed. Another signature would be more than the rules need, and the chain would refuse it. Send it instead.") };
  if (P.dead) return { ok: false, words: tr("More wallets signed than the rules need, so the chain would refuse it. Start a new request.") };
  if (P.stuck) return { ok: false, words: walletRuleWords(d, null, true) };
  // the first signer must be a member of the rule (the chain refuses it
  // otherwise, 0x0205), so no member is asked to sign one that can't go
  if (d.rule && d.rule.kind === "rule" && d.rule.entry0Member === false) return { ok: false, words: `${short(d.entry0)}, which signs first, isn't a member of the rule for this change, so the chain would refuse it. Ask a member for a new request.` };
  if (same(a, d.entry0) || (d.joiner && same(a, d.joiner))) return { ok: true, words: same(a, d.entry0) ? tr("The wallet this request was made for, so it signs first.") : tr("The wallet joining, so it signs.") };
  const r = d.rule || {};
  if (r.kind === "rule") {
    const m = (r.members || []).find((x) => same(x.address, a));
    if (!m) return { ok: false, words: tr("This wallet isn't a member of these rules.") };
    if (m.bound === false) return { ok: false, words: tr("This wallet isn't in the identity any more.") };
    if (!m.helps) return { ok: false, words: tr("Your signature can't count with the ones already here. The chain would refuse an extra one.") };
    const cos = sigs.filter((s) => s.ok && s.role === 2).length;
    if (cos + 1 > Number(d.room)) return { ok: false, words: tr("This request has no room for another signature. Ask whoever started it for a new one.") };
    return { ok: true, words: tr("A member whose signature counts toward the rule.") };
  }
  // a wallet's own rules are met by its own signers alone
  if (r.kind === "wallet") return { ok: false, words: tr`Wallet ${short(d.entry0)} signs this under its own rules, so no other wallet's signature counts.` };
  if (r.kind === "every") {
    const w2 = (r.wallets || []).find((x) => same(x.address, a));
    return w2 ? { ok: true, words: tr("A wallet of the identity: every one of them signs its first rules.") } : { ok: false, words: tr("This wallet isn't in the identity.") };
  }
  return { ok: false, words: tr("Only the wallet this request was made for signs it.") };
}
// Why a 6529 wallet's own rules refuse a request, from the node's check:
// `j`, its `entry0Alone` (as if this computer approved, before it does),
// else its `verdict` once the wallet has signed. `after`: the wallet has
// signed. A request takes one approval from a wallet with rules of its own
// for now: the one that signs first.
export function walletRuleWords(d, j = null, after = false) {
  const r = (d && d.rule) || {};
  const k = Number(d && d.entry0KeyType);
  const tail = after ? "so it can't be sent." : "so it can't be approved here.";
  const one = `A signing request carries one approval from a wallet, ${tail}`;
  // a payment from a 6529 wallet's own balance: the Wallet page takes both
  const p = (d && d.principal) || {};
  const pay = d && d.opName === "BALANCE_TRANSFER" && (k === 5 || k === 6) && p.kind !== "identity" && p.kind !== "shared" ? " Send it from the Wallet page instead, where both approve together." : "";
  if (needsNewSigners(d)) return tr`This change adds signers to the wallet, and each new one approves it too, ${tail} Make it from the Wallet page.`;
  if (!j && r.principalAlone && r.principalAlone.ok === false) return tr`Your identity's rules need more than this wallet for this change, ${tail}`;
  const v = j || r.verdict || {};
  if (v.problem === "not_member" || v.name === "KEY_NOT_BOUND") return tr`${k === 5 ? "That recovery code" : k === 6 ? "This computer's passkey" : "This wallet's own key"} isn't one of this wallet's signers now, ${tail}`;
  const code = lc(v.code);
  if (code === "0x0212") return tr`This change needs a second approval from this wallet, such as ${k === 5 ? "the computer you approve with" : "its recovery code"}. ${one}${pay}`;
  // 0x0217 here is a payment's amount: over what's left of the daily limit,
  // or more than the wallet can spend above its reserve (one code for both)
  if (code === "0x0217") return tr`That's more than this wallet can send with one approval right now, so it needs a second approval too. ${one}${pay}`;
  // past what the wallet's limit lets it send now (rule version 17): the
  // payment's approvals already meet its spending rule, so no line about
  // a second approval or the Wallet page, where it is refused the same
  if (code === "0x042f") return OVER_WINDOW_WORDS;
  if (code === "0x0216") return tr`This wallet is locked, so it needs a second approval too. ${one}${pay}`;
  return tr`This wallet's own rules don't allow this change as it stands, ${tail}`;
}
export function voidWords(d) {
  const p = (d && d.principal) || {};
  return p.kind === "shared" ? tr("Another transaction from this shared wallet used its number first, so this request is void. Start it again.")
    : tr`${short(d && d.entry0)} sent another change for this account first, so this request is void. Start it again.`;
}

// ---------------------------------------------------------------- the node's reading, asked
// One reading per request and set of signatures, asked again every 15 s
// (the window, the nonce and the rules can move). `entry0Key`: the key
// this computer would sign first with, so the node says whether that
// approval alone meets a wallet's own rules (`rule.entry0Alone`).
const READ_MS = 15_000;
const describeBody = (unsigned, sigs, entry0Key) => ({ unsigned, signatures: sigs.map(wireItem), ...(entry0Key ? { entry0Key: lc(entry0Key) } : {}) });
const readKey = (unsigned, sigs, entry0Key) => `${lc(unsigned)}|${sigs.map(itemKey).join(",")}${entry0Key ? `|${lc(entry0Key)}` : ""}`;
function readOf(S, A, unsigned, sigs, entry0Key = null) {
  const C = cos(S);
  const key = readKey(unsigned, sigs, entry0Key);
  const v = C.reads[key];
  const now = Date.now();
  if (v && (v.busy || now - v.at < READ_MS)) return v;
  const next = { busy: true, at: now, value: v ? v.value : undefined, error: v ? v.error : null };
  C.reads[key] = next;
  postJson(DESCRIBE, describeBody(unsigned, sigs, entry0Key)).then(
    (r) => { C.reads[key] = { at: Date.now(), value: r && r.data, error: null }; A.rerender(); },
    (e) => { C.reads[key] = { at: Date.now(), value: v ? v.value : undefined, error: e }; A.rerender(); });
  return next;
}
// A reading's refusal in words.
export function readError(e) {
  const err = e && e.data && e.data.error && typeof e.data.error === "object" ? e.data.error : null;
  if (err && err.code === "other_network") return tr("This request is for another network than this validator's.");
  if (e && e.status === 404) return tr("This validator doesn't read signing requests. They come with an update.");
  if (e && e.status === 401) return tr("This page was opened without the validator's one-time link, so it can't read requests. Open it from 6529 Validator.");
  if (err && /^0x[0-9a-fA-F]{4} /.test(String(err.message || ""))) return tr("The chain can't read these bytes as a transaction. Ask for a new request.");
  if (e && e.status === 400) return tr("These bytes aren't one transaction. Ask for a new request.");
  return tr("This validator couldn't read the request. Try again in a moment.");
}

// ---------------------------------------------------------------- the flow
export const cos = (S) => S.cos || (S.cos = { code: "", msg: null, phase: "idle", req: 0, wallet: null, account: null, reads: {}, sent: {}, dropped: {}, hint: {}, with: null });
const busy = (C) => ["connecting", "signing", "sending"].includes(C.phase);
const mayChange = (S) => !(S.session && S.session.admin === false);

// The reads a request's page asks through app.js's refresh: the chain view
// (network, currency), this computer's wallet, and the transaction once
// any member may have sent it; `changed()` draws the page again.
export function signReads(S, get, changed = () => {}) {
  get("chain", "/api/v1/chain", 15000, (v) => { S.chain = v; }, (e) => { if (e && e.status === 404) S.chain = null; });
  get("chainMe", "/api/v1/chain/me", 60000, (v) => { S.chainMe = v; }, (e) => { if (e && e.status === 404) S.chainMe = null; });
  get("id:ops", `${ID_API}/ops`, 60000, (v) => { (S.idv || (S.idv = { tx: {} })).ops = v.data; }, (e) => { if (e && e.status === 404) (S.idv || (S.idv = { tx: {} })).ops = null; });
  const m = /^\/transactions\/sign\/(0x[0-9a-fA-F]{64})$/.exec(S.path);
  if (m) {
    const C = cos(S);
    const set = (x) => { const was = JSON.stringify(C.sent[lc(m[1])]); C.sent[lc(m[1])] = x; if (JSON.stringify(x) !== was) changed(); };
    get(`cos:tx:${lc(m[1])}`, `${ID_API}/tx/${m[1]}`, 4000, (v) => set(v.data), (e) => { if (e && e.status === 404) set(null); });
    const kept = keptRequest(lc(m[1]));
    const rd = kept ? C.reads[readKey(kept.unsigned, kept.sigs)] : null;
    if (rd && rd.value && PTDH_REQUEST_OPS.includes(rd.value.opName)) ptdhNameReads(C, get, rd.value, changed);
  }
}
// The names a proxy's request needs (ptdh.js ptdhNeeds): each identity it
// gives to, each wave and decision it names, and the proxy an end date
// moves, kept in the flow (C.names) as the node answers them.
function ptdhNameReads(C, get, d, changed) {
  const M = C.names || (C.names = { ids: {}, objects: {}, grants: {}, wallets: {} });
  const put = (map, k, v) => { const was = JSON.stringify(map[k]); map[k] = v; if (JSON.stringify(v) !== was) changed(); };
  // a failed read: false when the node has none (a 404, an answer), else
  // "?" only while nothing was read yet, so a passing error never hides a
  // value already read (it asks again)
  const failed = (map, k) => (e) => { if (e && e.status === 404) put(map, k, false); else if (map[k] === undefined) put(map, k, "?"); };
  const need = ptdhNeeds(d, ptdhNames(C, d));
  // the proxy an end date moves
  if (need.grant) get(`cos:grant:${need.grant}`, `${ID_API}/ptdh/grants/${need.grant}?at=head`, 30000, (v) => put(M.grants, need.grant, v.data), failed(M.grants, need.grant));
  // a wallet the proxy was given to: the identity it belongs to, which may change it
  for (const w of need.wallets) get(`cos:wallet:${w}`, `${ID_API}/identities/by-wallet/${w}?at=head`, 60000, (v) => put(M.wallets || (M.wallets = {}), w, v.data), failed(M.wallets || (M.wallets = {}), w));
  for (const id of need.ids) get(`cos:id:${id}`, `${ID_API}/identities/${id}?at=head`, 60000, (v) => put(M.ids, id, v.data), failed(M.ids, id));
  for (const w of need.waves) get(`cos:wave:${w}`, `${ID_API}/waves/${w}?at=head`, 60000, (v) => put(M.objects, w, { number: v.data ? v.data.number : null }), () => {});
  for (const x of need.decisions) get(`cos:decision:${x}`, `${ID_API}/decisions/${x}?at=head`, 60000, (v) => put(M.objects, x, { number: v.data ? v.data.number : null }), () => {});
}
// A proxy's request this page doesn't sign or send as it stands (ptdh.js
// ptdhRequestStop), or null.
const loanStop = (S, d) => (PTDH_REQUEST_OPS.includes(d.opName) ? ptdhRequestStop(d, ptdhNames(cos(S), d)) : null);
// The names read for request `d` (ptdh.js's N).
export function ptdhNames(C, d) {
  const M = (C && C.names) || {};
  const b = (d && d.typedData && d.typedData.message && d.typedData.message.body) || {};
  return { ids: M.ids || {}, objects: M.objects || {}, wallets: M.wallets || {}, grant: d && d.opName === "PTDH_END_SET" ? (M.grants || {})[lc(b.grantId)] : undefined };
}

// The tag the page gives an address it knows: "This validator", "Connected".
export function namesOf(S, C) {
  const me = lc(myWallet(S));
  return (a) => (same(a, me) ? "This validator" : same(a, C && C.account) ? "Connected" : null);
}
// An address in a sentence, with its tag.
export const labelOf = (names) => (a) => { const t = names ? names(a) : null; return t ? `${short(a)} (${t.toLowerCase()})` : null; };

// ---------------------------------------------------------------- the page
export function signPage(S, A) {
  const C = cos(S);
  const m = /^\/transactions\/sign\/(0x[0-9a-fA-F]{64})$/.exec(S.path);
  const top = { on: "transactions", crumb: tr("Transactions") };
  const wrap = (...kids) => ({ top, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap.idpage.cospage", kids)), tab: "transactions", title: tr("Sign a request") });
  const c = S.chain;
  if (c === undefined) return wrap(h("p.loading", tr("Reading the 6529 chain…")));
  if (c === null) return wrap(answer(tr("Signing requests aren't here yet."), tr("This release of the validator doesn't run the 6529 chain.")));
  if (c.state === "off" || c.state === "stopped") return wrap(answer(tr("Sign a request"), tr("The 6529 chain isn't running on this computer, so it can't read requests now.")));
  if (m) return wrap(requestView(S, A, lc(m[1])));
  return wrap(pasteView(S, A));
}
function answer(title, lede, extra) {
  return h("div.idanswer", { "data-answer": "" }, h("h1.h1.mb12", title), h("p.lede", lede), extra ? h("div.mt24", extra) : null);
}

// Paste a code; the requests this browser holds below.
function pasteView(S, A) {
  const C = cos(S);
  const now = nodeNow(S);
  const kept = keptRequests(now);
  const read = () => {
    const r = decodeRequest(C.code);
    if (r.problem) { C.msg = r.problem; return A.rerender(); }
    // the node reads the bytes and names their transaction's ID; the
    // request is kept under it, its signatures added to any held
    C.msg = null;
    postJson(DESCRIBE, { unsigned: r.unsigned, signatures: r.sigs.map(wireItem) }).then((x) => {
      const d = x && x.data;
      if (!d || !/^0x[0-9a-f]{64}$/i.test(String(d.txId))) { C.msg = tr("This validator couldn't read the request. Try again in a moment."); return A.rerender(); }
      // only the signatures the node takes are kept; the request's page
      // says how many it left out, and why
      const rows = Array.isArray(d.signatures) ? d.signatures : [];
      const good = r.sigs.filter((_, i) => rows[i] && rows[i].ok);
      const bad = r.sigs.map((_, i) => rows[i] || { problem: "bad" }).filter((x) => !x.ok).map((x) => String(x.problem || "bad"));
      addSignatures(d.txId, r.unsigned, good, Number(d.window && d.window.expiresAt), Date.now());
      C.dropped[lc(d.txId)] = bad;
      C.code = "";
      A.go(`${SIGN_PATH}/${lc(d.txId)}`);
    }, (e) => { C.msg = readError(e); A.rerender(); });
    A.rerender();
  };
  const head = [h("h1.h1", tr("Sign a request")), h("p.lede", tr("Paste the code another member sent you. This validator reads the request itself before any wallet signs."))];
  const field = h("div.card.sendcard",
    h("label.fld", h("span.fl", h("span.flname", tr("Request code"))),
      h("textarea.input.sigin", { rows: "4", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: "6529sign1.…", value: C.code || "", "aria-label": tr("Request code"), oninput: (e) => { C.code = e.target.value; C.msg = null; } })),
    C.msg ? h("p.fielderr", icon("alert", "g"), C.msg) : null,
    h("div.btns.mt16", btn(tr("Read the request"), { on: read }), btn(tr("Cancel"), { href: "/transactions", cls: "btn-quiet" })));
  const list = kept.length ? h("section.section.idsec",
    h("div.idsechead", h("h2.sechead", tr("Requests in this browser"))),
    h("ul.card.txp-list", kept.map((r) => h("li", h("a.txp-row", { href: `${SIGN_PATH}/${r.txId}`, "data-nav": "" },
      h("span.txp-m", h("b", r.what || tr("A signing request")), h("span.sub", `${r.sigs.length} ${r.sigs.length === 1 ? "signature" : "signatures"}.${timeMs(r.until) === null ? "" : tr` Runs out ${whenHere(sec(r.until))}.`}`)),
      icon("arrow", "g chev")))))) : null;
  return [layout(".idflow", head, [field], []), list];
}

// One request: what it does, who signs, the code, and Sign or Send.
function requestView(S, A, txId) {
  const C = cos(S);
  const kept = keptRequest(txId);
  const sent = C.sent[txId];
  const now = nodeNow(S);
  const cur = curOf(S);
  // Seen in a block that wasn't kept (txstate.js): waiting for a later
  // block; past its expiry, to look for it first. A 503 or no answer
  // leaves the page as it was.
  const m = memo(S), fin = S.chain && S.chain.finalized ? S.chain.finalized.time : null;
  const after = afterWords(m, afterBlock(m, txId, sent, { finalTime: fin, until: kept && kept.until, redraw: A && A.rerender ? () => A.rerender() : null }), txId, { now, at: (ms) => whenHere(sec(ms)) });
  if (after && sent === null) return answer(after.label ? `${after.label}.` : tr("It hasn't shown up yet."), `${kept && kept.what ? `${String(kept.what).replace(/\.?$/, ".")} ` : ""}${after.note}`, h("div.btns", btn(tr("See it on Chain"), { href: `/chain/tx/${txId}`, cls: "btn-ghost" })));
  // on the chain already: where it is
  if (sent && sent.status) return chainState(S, A, txId, sent, kept, after);
  if (!kept) {
    if (sent === undefined) return h("p.loading", tr("Looking for the request…"));
    return answer(tr("This browser has no such request."), tr("Paste its code on Sign a request."), h("div.btns", btn(tr("Sign a request"), { href: SIGN_PATH })));
  }
  // a 6529 wallet with rules of its own that this computer holds signs
  // first: the node is asked with the key it would approve with, so the
  // page knows before any prompt whether that approval alone is enough
  const hints = C.hint || (C.hint = {});
  const hint = hints[txId] || null;
  const rd = readOf(S, A, kept.unsigned, kept.sigs, hint);
  const plain = hint ? C.reads[readKey(kept.unsigned, kept.sigs)] : null;
  const d = rd.value || (plain && plain.value);
  const k0 = d && d.walletPolicy ? entry0Here(S, d) : null;
  const eth0 = d && d.walletPolicy && Number(d.entry0KeyType) === 1 && !entry0Signed(d) && same(C.account, d.entry0);
  const want = k0 && k0.kept ? lc(k0.kept.keyAddress) : eth0 ? lc(C.account) : null;
  if (d && want !== hint) { hints[txId] = want; readOf(S, A, kept.unsigned, kept.sigs, want); }
  if (!d) return rd.error ? answer(tr("This request can't be read."), readError(rd.error), h("div.btns", btn(tr("Back"), { href: SIGN_PATH, cls: "btn-ghost" }))) : h("p.loading", tr("Reading the request…"));
  if (!same(d.txId, txId)) return answer(tr("This request can't be read."), tr("The validator read different bytes than this page holds. Paste the code again."));
  const names = namesOf(S, C);
  const ptdh = PTDH_REQUEST_OPS.includes(d.opName) ? ptdhNames(C, d) : null;
  // the page writes every address out whole; the list of requests keeps
  // the short form
  const title = requestTitle(d, { cur, names, full: true, ptdh });
  const what = requestTitle(d, { cur });
  const acctId = d.principal && d.principal.id ? lc(d.principal.id) : null;
  if (kept.what !== what || kept.principal !== acctId) keepRequest(txId, { ...kept, what, principal: acctId });
  const P = progressOf(d);
  const head = [h("h1.h1", P.done ? tr("Ready to send") : tr("Sign a request")), h("p.lede.cosfull", title)];
  const proposalStep = SIGN_FIRST_ONLY.includes(d.opName);
  const champion = reviewChampion(d);
  const supported = !!champion || (!!REQUEST_OPS[d.opName] && !proposalStep && Number(d.opVersion == null ? 1 : d.opVersion) === 1);
  // a proxy says its own lines (ptdh.js), Everything's warning among them;
  // one the chain would refuse, or whose proxy isn't read yet, isn't signed
  const lines = champion ? champion.lines : ptdh ? ptdhRequestLines(d, ptdh) : effectLines(d, { names });
  const stop = ptdh ? ptdhRequestStop(d, ptdh) : null;
  const fail = d.effect && d.effect.fails ? effectFailWords(d.effect) : d.admission ? "The chain's rules would refuse this transaction as it stands. Ask for a new request." : null;
  // the first signer's signature isn't here: whoever passed the code on
  // made it without signing (a 6529 wallet this computer holds is asked
  // to approve instead)
  const here = entry0Here(S, d);
  const e0 = d.entry0 && !entry0Signed(d) && !(here && here.mem);
  const dropped = (C.dropped || {})[txId] || [];
  // another change used its number (read in a block here): no wallet is
  // asked to sign it any more
  const dead = requestDead(S, kept);
  const body = [
    h("div.card.sendcard.cosreq",
      lines.length ? h("div.coslines", lines.map((x) => (typeof x === "string" ? h("p.small.m0", x) : h("div.fnote.warn.mt8", icon("alert", "g"), h("span", x.warn))))) : null,
      ptdh ? categoryChecks(S, A, txId, d) : null,
      stop ? h(stop.wait ? "p.loading.mt12" : "div.fnote.bad.mt12", stop.wait ? stop.words : [icon("alert", "g"), h("span", stop.words)]) : null,
      rulesView(d, names),
      whoSigns(S, d, P, names),
      feeAndTime(S, d, cur),
      e0 ? h("div.fnote.warn.mt12", icon("alert", "g"), h("span", h("span.mono.cosaddr", lc(d.entry0)), tr(" signs first and hasn't signed it yet. Nothing is sent until it does. Sign only if you expected this request from it."))) : null,
      dropped.length ? h("div.fnote.mt12", icon("info", "g"), h("span", droppedWords(dropped))) : null,
      fail ? h("div.fnote.bad.mt12", icon("alert", "g"), h("span", fail)) : null,
      dead ? h("div.fnote.bad.mt12", icon("alert", "g"), h("span", tr`${DEAD_WORDS} Ask for a new request.`)) : null,
      !supported ? h("div.fnote.bad.mt12", icon("alert", "g"), h("span", proposalStep ? tr("A proposal's step is signed on the proposal's own page, which shows what it pays. Open the proposal from its shared wallet's page.") : tr("This app doesn't sign this kind of transaction, so no wallet here signs it."))) : null),
    codeCard(S, A, txId, kept, d, P),
    C.msg ? h("div.card.bad-card.mt16", h("p.statehead.bad", icon("alert", "g"), h("span", C.msg)), C.why && C.whyOf === C.msg ? whyFold(C.why) : null) : null,
    supported && !dead ? actions(S, A, txId, kept, d, P, now) : null,
    discardRow(S, A, txId),
  ];
  return layout(".idflow.cosflow", head, body, supported && !dead && !P.done && mayChange(S) ? [h("div.wide-only.idcards", walletSide(S, A, d, now))] : []);
}
// A proxy's categories, named by ID only (the node reads no category's name
// from its ID): the one who signs types a name, and the page says whether
// it is that category (identity.js categoryId: the chain's ID of a name).
function categoryChecks(S, A, txId, d) {
  const b = (d.typedData && d.typedData.message && d.typedData.message.body) || {};
  const ids = (b.scope && Array.isArray(b.scope.categories) ? b.scope.categories : []).map(lc);
  if (d.opName !== "PTDH_GRANT" || !ids.length) return null;
  const C = cos(S);
  const typed = C.catNames || (C.catNames = {});
  return h("div.coscats.mt12", ids.map((id) => {
    const k = `${txId}:${id}`;
    const name = String(typed[k] || "").trim();
    const verdict = !name ? null : same(categoryId(name), id) ? ["ok", `Yes: ${name} is the category with ID ${id}.`] : ["bad", `No: ${name} isn't the category with ID ${id}.`];
    return h("label.fld.mt8", h("span.fl", h("span.flname", tr("Type the category's name to check it"))),
      h("span.inp", h("input.v", { type: "text", autocomplete: "off", spellcheck: "false", value: typed[k] || "", "aria-label": tr`The name of the category with ID ${id}`, oninput: (e) => { typed[k] = e.target.value; A.rerender(); } })),
      verdict ? h(`p.small.m0.${verdict[0]}`, verdict[1]) : null);
  }));
}

// A request this browser keeps, not yet in a block, can be discarded: this
// browser forgets it, so a change made here next can take its number (as
// the signing screens' "Discard it" beside a wait for it does). Anyone
// holding its code can still send it until it runs out.
export const DISCARD_WORDS = "Don't want it any more? Discard it: this browser forgets it, and your next change can take its place. Anyone you sent the code to can still send it until it runs out. If someone still sends it after your next change, neither goes through until it runs out.";
function discardRow(S, A, txId) {
  const C = cos(S);
  if (busy(C) || !mayChange(S)) return null;
  return h("div.mt16", h("p.cap.m0", DISCARD_WORDS),
    h("div.btns.mt8", btn(tr("Discard it"), { cls: "btn-sm btn-quiet", on: () => { dropRequest(txId); C.msg = null; A.go(SIGN_PATH); } })));
}

// The rules the request sets, or leaves once a wallet goes (newRules).
export const MISMATCH_WORDS = "This validator's reading of these rules isn't the rules your wallet would sign, so no wallet here signs it. Ask for a new request.";
function rulesView(d, names) {
  const e = d.effect || {};
  const kind = e.kind === "shared_create" || (d.principal && d.principal.kind === "shared") ? "shared" : "identity";
  if (rulesMismatch(d)) return h("div.cosrules", h("div.fnote.bad", icon("alert", "g"), h("span", MISMATCH_WORDS)));
  const R = newRules(d, kind, names);
  if (!R) return null;
  const alone = aloneWords(R.policy, kind);
  return h("div.cosrules",
    alone ? h("div.fnote.warn", icon("alert", "g"), h("span", alone)) : null,
    h("p.small.m0", h("b", `${R.head}:`)),
    h("ul.cosmembers", R.members.map((m) => h("li", h("span.cap", tr`Member ${m.n}`), h("span.mono.cosaddr", m.address), m.tags.length ? h("span.costags", m.tags.map((t) => h("span.tag", t))) : null))),
    h("dl.kv.words.rulekv", R.rules.map(([k, v]) => [h("dt", k), h("dd", `${v.charAt(0).toUpperCase()}${v.slice(1)}.`)]), R.recovery ? [h("dt", tr("Recovery")), h("dd", R.recovery)] : null),
    R.out.length ? h("div.fnote.warn", icon("alert", "g"), h("span", tr`After this, ${R.out.length === 1 ? "this wallet is" : "these wallets are"} no longer in the rules: `, h("span.mono.cosaddr", listWords(R.out)), ".")) : null);
}
// The signatures a pasted code held that the node didn't take, in words.
const DROPPED = { key_type: "a kind of approval the chain doesn't take yet", twice: "the same wallet twice", not_member: "a wallet that isn't a member", not_bound: "a wallet no longer in the identity", not_needed: "a wallet this change doesn't need", noncanonical: "a signature written the wrong way", not_delegate: "a signature from a key that isn't the wallet's delegate", other_role: "a delegate's signature made for another part of this change", bad: "a signature that doesn't read" };
export function droppedWords(list) {
  const why = [...new Set(list.map((p) => DROPPED[p] || DROPPED.bad))];
  return tr`${list.length === 1 ? "1 signature" : `${list.length} signatures`} in the code didn't count, so ${list.length === 1 ? "it was" : "they were"} left out: ${listWords(why)}.`;
}

// Who has signed, who still must, and the rule.
function whoSigns(S, d, P, names) {
  const r = d.rule || {};
  const kind = (d.principal && d.principal.kind) || "identity";
  const tags = (a, extra) => [names(a), extra].filter(Boolean).map((t) => h("span.tag", t));
  const tick = (a, on, extra) => h(on ? "li.cosdone" : "li", icon(on ? "checkc" : "dot", "g"), h("span.mono.cosaddr", lc(a)), h("span.costags", tags(a, extra)), h("span.cap", on ? tr("Signed") : ""));
  const signedSet = new Set(P.signed);
  let ruleLine, rows;
  if (r.kind === "rule") {
    ruleLine = `${classWords(r.class, kind)}: needs ${ruleWords(r.tree, r.members, labelOf(names))}.`;
    rows = (r.members || []).map((m) => tick(m.address, signedSet.has(lc(m.address)), same(m.address, d.entry0) ? tr("Signs first") : null));
    if (d.joiner) rows.push(tick(d.joiner, signedSet.has(lc(d.joiner)), tr("Joining")));
  } else if (r.kind === "wallet") {
    ruleLine = `Wallet ${short(d.entry0)} has rules of its own, so it approves this itself.`;
    rows = [tick(d.entry0, signedSet.has(lc(d.entry0)), tr("Signs first"))];
    if (d.joiner) rows.push(tick(d.joiner, signedSet.has(lc(d.joiner)), tr("Joining")));
  } else if (r.kind === "every") {
    ruleLine = "Its first signing rules: every wallet of the identity signs, so one stolen wallet can't set rules alone.";
    rows = (r.wallets || []).map((w) => tick(w.address, !!w.signed, same(w.address, d.entry0) ? tr("Signs first") : null));
  } else if (r.kind === "one") {
    ruleLine = d.joiner ? `Only ${short(d.entry0)} and the joining wallet sign this.` : `Only ${short(d.entry0)} signs this.`;
    rows = [tick(d.entry0, signedSet.has(lc(d.entry0)))];
    if (d.joiner) rows.push(tick(d.joiner, signedSet.has(lc(d.joiner)), tr("Joining")));
  } else {
    ruleLine = "No wallet can sign this now: the account has no rule for it.";
    rows = [];
  }
  const more = P.done ? "Enough wallets have signed." : P.dead ? "More wallets signed than the rule needs." : P.stuck ? walletRuleWords(d, null, true) : P.more == null ? null
    : P.more === 1 ? `1 more signature: ${listWords(P.from.map(short), "or")}.` : P.from.length > P.more ? `${P.more} more signatures, from any of ${listWords(P.from.map(short), "or")}.` : `${P.more} more signatures, from ${listWords(P.from.map(short))}.`;
  const out = (r.leftOut || []).map(short);
  const left = out.length ? tr`More members signed than the rule needs, so ${listWords(out)} ${out.length === 1 ? "is" : "are"} left out when it is sent.` : null;
  return h("div.cossigners", h("p.small.m0", h("b", ruleLine)), rows.length ? h("ul.coslist", rows) : null, more ? h("p.small.m0", more) : null, left ? h("p.small.m0", left) : null);
}

// The fee, who pays it, and when the request runs out.
function feeAndTime(S, d, cur) {
  const f = d.fee || {}, p = f.payer || null, w = d.window || {};
  const from = !p ? null : p.kind === "wallet" ? `from wallet ${lc(p.account)}, which signs first` : p.kind === "shared" || (d.principal && d.principal.kind === "shared") ? "from the shared wallet's balance" : "from the identity's balance";
  const fee = /^\d+$/.test(String(f.maxFee)) ? `Fee: up to ${feeAmount(String(f.maxFee), true)} ${cur}${from ? `, ${from}` : ""}.${p && p.kind === "wallet" ? " The other signers pay nothing." : ""}` : null;
  const until = w.expiresAt ? `It runs out on ${whenHere(sec(w.expiresAt))}. ${d.principal && d.principal.kind === "shared" ? "It is void sooner if another transaction from this shared wallet goes first." : `It is void sooner if ${short(d.entry0)} sends another change for this account first.`}` : null;
  return h("div.cosmeta", fee ? h("p.idfee", fee) : null, until ? h("p.cap.m0", until) : null,
    d.nonce && d.nonce.state === "used" ? h("div.fnote.bad", icon("alert", "g"), h("span", voidWords(d))) : null,
    d.nonce && d.nonce.state === "later" ? h("div.fnote", icon("info", "g"), h("span", tr("An earlier transaction from this account must go first."))) : null,
    w.state === "over" ? h("div.fnote.bad", icon("alert", "g"), h("span", tr("This request ran out. Start it again."))) : null);
}

// The code to pass on, with Copy.
function codeCard(S, A, txId, kept, d, P) {
  let code = null;
  try { code = encodeRequest(kept.unsigned, kept.sigs); } catch (_) { code = null; }
  if (!code || P.done || P.stuck) return null;
  return h("div.card.coscode.mt16",
    h("p.small.m0", h("b", tr("Pass this code on")), tr` to ${P.from.length ? listWords(P.from.map(short), "or") : "the next member"}. They paste it into Sign a request in their own app.`),
    h("div.codebox", { "aria-label": tr("Request code") }, code),
    h("div.btns.mt12", btn(tr("Copy the code"), { cls: "btn-sm btn-ghost", icon: "copy", on: () => copyText(code).then((ok) => A.flash(ok ? tr("Copied.") : tr("Couldn't copy here."), !ok)) })));
}

// Sign with the connected wallet, or send once the rule is met.
function actions(S, A, txId, kept, d, P, now) {
  const C = cos(S);
  // a proxy's request the chain would refuse, or not checked yet: nothing to sign or send
  if (loanStop(S, d)) return null;
  if (!mayChange(S)) return h("p.cap.mt16", tr("This page was opened without the validator's one-time link, so it can only show the request. Open it from 6529 Validator to sign or send."));
  if (busy(C)) {
    const signing = C.phase === "signing";
    const words = signing ? (C.with === "passkey" ? tr("Waiting for this computer's approval…") : C.with === "code" ? tr("Signing with your recovery code…") : C.with === "checking" ? tr("Checking the request…") : tr`Waiting for ${(C.wallet && C.wallet.info.name) || "your wallet"}…`) : C.phase === "connecting" ? tr("Connecting…") : tr("Sending…");
    const sub = signing && C.with === "passkey" ? tr("Approve in the prompt that opens. It shows 'localhost', not this request.") : signing && C.with === "checking" ? tr("Nothing is signed yet.") : signing && C.with === "code" ? tr("Nothing changes on the chain until the request is sent.") : signing && !C.with ? tr("Check the table, then sign in your wallet.") : tr("Nothing changes until it reaches a block.");
    return h("div.card.tight.row.waitcard.mt16", { role: "status" }, icon("busy", "g you"), h("div.grow", h("b", words), h("p.small.dim.m0", sub)),
      signing ? btn(tr("Cancel"), { cls: "btn-ghost btn-sm", on: () => { C.req++; Object.assign(C, { phase: "idle", with: null }); A.rerender(); } }) : null);
  }
  if (P.done) {
    const ok = sendable(d);
    return h("div.signrow.mt16", h("div.btns", btn(tr("Send it to the chain"), { on: () => send(S, A, txId, kept, d), disabled: !ok })),
      h("p.cap", ok ? tr("Every signature it needs is here. Anyone holding it can send it; it is sent once.") : d.effect && d.effect.fails ? effectFailWords(d.effect) : d.window && d.window.state !== "open" ? tr("Its time window isn't open.") : tr("The chain can't take it as it stands.")));
  }
  return h("div.phone-only.idcards.mt16", walletSide(S, A, d, now));
}

// The wallet: choose one, then what it signs and the check table.
function walletSide(S, A, d, now) {
  const C = cos(S);
  if (loanStop(S, d)) return null;
  // a 6529 wallet this computer holds signs first: its own approval, not
  // MetaMask's
  const e = entry0Here(S, d);
  if (e && e.mem) return sixSide(S, A, d, e, now);
  // a wallet with rules of its own approves alone: no other wallet is
  // offered, though an Ethereum one signs first with MetaMask (and a
  // joining wallet signs too)
  if (d.rule && d.rule.kind === "wallet") {
    const P = progressOf(d);
    const k = Number(d.entry0KeyType);
    const next = P.from.filter((a) => !(same(a, d.entry0) && (k === 5 || k === 6)));
    if (P.stuck || !next.length) return [h("div.card.dashed", h("p.small.m0", P.stuck ? walletRuleWords(d, null, true) : tr`Only wallet ${short(d.entry0)} approves this. Open it on the computer you approve with.`))];
  }
  if (appTalks(S)) {
    const url = sessionLink(S, A, S.path);
    return [h("div.btns", h("a", { class: "btn btn-primary", href: url || "#", target: url ? "_blank" : null, rel: "noopener noreferrer" }, icon("globe", ""), h("span", tr("Sign in your browser")))),
      h("p.cap.mt12", tr("This opens the request in your default browser, signed in. Your wallet signs there."))];
  }
  discover(() => A.rerender());
  if (!C.wallet) return chooseWallet(S, A, C);
  listen(S, A, C);
  const name = (C.wallet && C.wallet.info.name) || "Your wallet";
  const can = mayBrowserWallet(d, C.account, now, name);
  // a wallet that signed already, with members still to sign: the next one
  // is a switch of account away, in this browser
  const P = progressOf(d);
  const done = (d.signatures || []).some((x) => x.ok && same(x.address, C.account));
  const next = done && P.from.length ? ` To sign with ${listWords(P.from.map(short), "or")}, switch to it in ${name}.` : "";
  const card = h("div.card.walletcard", h("div.wname", h("span.wl.mm.sm", name.slice(0, 1)), name), h("div.waddr", short(C.account)),
    h(can.ok ? "div.wline" : done ? "div.wline.next" : "div.wline.bad", icon(can.ok ? "checkc" : done ? "info" : "alert", "g"), h("span", can.words + next)),
    !can.ok ? h("div.btns.mt16", btn(tr("Connect again"), { cls: "btn-sm btn-ghost", on: () => connectWallet(S, A, C, C.wallet) })) : null);
  const others = foundWallets().filter((w) => w !== C.wallet);
  return [card, can.ok ? checkTable(S, d, name) : null,
    h("div.btns.mt16", btn(tr`Sign with ${name}`, { on: () => signWith(S, A, d), disabled: !can.ok }),
      others.map((w) => btn(tr`Use ${w.info.name || "another wallet"}`, { cls: "btn-ghost", on: () => connectWallet(S, A, C, w) }))),
    h("p.cap", tr("Signing adds your signature to the request. Nothing changes on the chain until it is sent."))];
}

// maySign for a browser wallet (MetaMask): it signs first only for an
// Ethereum wallet; a 6529 wallet signs first with its own passkey or code.
function mayBrowserWallet(d, acct, now, name) {
  const can = maySign(d, acct, now);
  if (!can.ok) return can;
  const k = Number(d && d.entry0KeyType);
  const first = same(acct, d && d.entry0) && !entry0Signed(d);
  if ((k === 5 || k === 6) && first) return { ok: false, words: tr`${short(d.entry0)} signs first with ${k === 6 ? "its passkey" : "its recovery code"} on the computer you approve with, not with ${name}.` };
  // an Ethereum wallet with rules of its own: the node judges its key
  // first (the page asks with it), so no signature its rules refuse is made
  if (first && d.rule && d.rule.kind === "wallet") {
    if (needsNewSigners(d)) return { ok: false, words: walletRuleWords(d) };
    const j = d.rule.entry0Alone;
    if (!j || !same(j.key, acct)) return { ok: false, words: tr("Checking this wallet's own rules…") };
    if (j.ok === false) return { ok: false, words: walletRuleWords(d, j) };
  }
  return can;
}

// What the wallet shows, and what each line means.
export function checkLines(d, cur, ptdh = null) {
  const m = (d.typedData && d.typedData.message) || {}, hd = m.header || {}, b = m.body || {};
  const tail = (x) => `…${String(x || "").slice(-4).toLowerCase()}`;
  const lines = [["primaryType", d.typedData && d.typedData.primaryType, "the kind of transaction"], ["principal", tail(hd.principal), accountWords(d)]];
  const e = d.effect || {};
  const kind = e.kind === "shared_create" || (d.principal && d.principal.kind === "shared") ? "shared" : "identity";
  const signed = signedPolicy(b);
  if (Array.isArray(b.members)) {
    // one line a member, its address whole: the id ends in it
    const person = kind === "shared" ? recoveryPersonOf(signed) : null;
    b.members.forEach((m, i) => {
      const a = "0x" + String(m.id || "").slice(-40).toLowerCase();
      lines.push([`members[${i}].id`, tail(m.id), tr`Member ${i + 1}: ${a}${person && same(a, person) ? " (the recovery person)" : ""}`]);
    });
  }
  // one line a rule's step, as the wallet lists the nodes, in words
  if (Array.isArray(b.nodes)) {
    const steps = {};
    b.nodes.forEach((n, i) => {
      const c = Number(n.class), k = (steps[c] = (steps[c] || 0) + 1);
      const ins = (n.inputs || []).map((j) => `step ${Number(j) + 1}`);
      const op = Number(n.op), first = argBytes(n.arg)[0];
      const what = op === 1 ? `member ${Number(first) + 1}${signed && signed.members[first] ? `, ${short(signed.members[first].address)}` : ""}`
        : op === 2 ? tr`all of ${listWords(ins)}` : op === 3 ? tr`any one of ${listWords(ins, "or")}` : op === 4 ? `any ${first} of ${listWords(ins)}`
          : op === 5 ? "a time condition" : op === 6 ? tr`a wait of ${waitWords(argBytes(n.arg).reduce((a, x) => a * 256 + x, 0))}` : "a TDH or REP condition";
      lines.push([`nodes[${i}]`, `${c} · ${op} · [${(n.inputs || []).join(",")}] · ${lc(n.arg)}`, `${classWords(CLASS_NAMES[c] || "other", kind)}, step ${k}: ${what}`]);
    });
  }
  if (PTDH_REQUEST_OPS.includes(d.opName)) lines.push(...ptdhRequestCheck(d, ptdh || {}));
  if (b.wallet) lines.push(["wallet", tail(b.wallet), `${d.opName === "IDENTITY_JOIN" ? "the wallet joining" : "the wallet removed"}: ${lc(b.wallet)}`]);
  if (b.delegate) lines.push(["delegate", tail(b.delegate), tr`the delegate: ${lc(b.delegate)}`]);
  if (b.amount != null) lines.push(["amount", String(b.amount), smallestWords(b.amount, cur)]);
  if (b.recipient) lines.push(["recipient", tail(b.recipient), Number(b.recipientKind) === 2 ? tr`who receives it: 0x${String(b.recipient).slice(-40).toLowerCase()}` : tr`who receives it: shared wallet ${lc(b.recipient)}`]);
  if (b.kind != null && !Array.isArray(b.members)) lines.push(["kind", String(b.kind), Number(b.kind) === 2 ? "a waiting recovery" : "a waiting change of the rules"]);
  if (hd.maxFee != null) lines.push(["maxFee", String(hd.maxFee), feeLimitWords(hd.maxFee, cur)]);
  return lines;
}
function checkTable(S, d, name) {
  return h("div.card.you.checkcard.idcheck.mt16", h("h3", tr`Check this in ${name}`),
    h("table.idchecktab", h("thead", h("tr", h("th", tr("Your wallet shows")), h("th", tr("Means")))),
      h("tbody", checkLines(d, curOf(S), ptdhNames(cos(S), d)).map(([k, v, meaning]) => h("tr", h("td", h("span.idfield", k), v ? [" ", h("span.tail", v)] : null), h("td", meaning || "–"))))));
}

// ---------------------------------------------------------------- wallets
export function chooseWallet(S, A, F, back = "/transactions") {
  const wallets = foundWallets();
  return [wallets.length ? h("div.card", h("span.label", tr("Wallets in this browser")), h("div.wallets", wallets.map((w) => h("button.wallet", { type: "button", onclick: () => connectWallet(S, A, F, w) },
      w.info.icon && /^data:image\/(png|svg\+xml|webp|jpeg|gif);/i.test(w.info.icon) ? h("img", { src: w.info.icon, alt: "" }) : h("span.wl.other", (w.info.name || "?").slice(0, 1).toUpperCase()),
      h("span", w.info.name || tr("Browser wallet"), h("small", F.phase === "connecting" && F.wallet === w ? tr("Connecting…") : "found"))))))
    : h("div.card.dashed", h("p.statehead", icon("info", "g"), tr("No wallet in this browser.")), h("p.small.m0", tr("Use the browser where your wallet is.")), h("div.btns.mt12", linkButton(S, A, false, S.path))),
  F.msg && !F.wallet ? h("p.fielderr", icon("alert", "g"), F.msg) : null,
  back ? h("div.btns.mt20", btn(tr("Cancel"), { href: back, cls: "btn-quiet" })) : null];
}
export async function connectWallet(S, A, F, w) {
  const req = ++F.req;
  Object.assign(F, { wallet: w, phase: "connecting", msg: null });
  A.rerender();
  try {
    const accounts = await w.provider.request({ method: "eth_requestAccounts" });
    if (F.req !== req) return;
    const acct = accounts && accounts[0] ? String(accounts[0]) : "";
    if (!isAddress(acct)) throw Object.assign(new Error("no account"), { code: -1 });
    Object.assign(F, { account: lc(acct), phase: "idle" });
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { wallet: null, phase: "idle", msg: e && e.code === 4001 ? tr`You cancelled in ${w.info.name || "your wallet"}. Nothing was connected.` : tr`${w.info.name || "Your wallet"} didn't answer. Try again.` });
  }
  A.rerender();
}
// A wallet that switches accounts: the page follows it. The flows listened
// for are kept here by provider, never marked on the wallet: an EIP-6963
// announcement is frozen, so writing to it throws.
const LISTENING = new WeakMap();
export function listen(S, A, F) {
  const w = F.wallet;
  const p = w && w.provider;
  if (!p || (typeof p !== "object" && typeof p !== "function") || typeof p.on !== "function") return;
  const flows = LISTENING.get(p) || new WeakSet();
  if (flows.has(F)) return;
  flows.add(F);
  LISTENING.set(p, flows);
  try {
    w.provider.on("accountsChanged", (accounts) => {
      if (F.wallet !== w) return;
      const a = accounts && accounts[0] ? String(accounts[0]) : "";
      if (isAddress(a)) { F.account = lc(a); F.msg = null; A.rerender(); }
    });
  } catch (_) { /* a wallet without events */ }
}

// ---------------------------------------------------------------- a 6529 wallet signs first
// When the wallet that signs first is a 6529 wallet (a passkey, keyType 6,
// or its recovery code, keyType 5, in the transaction's header), the
// computer that holds it approves: with its passkey, or with the recovery
// code typed in. MetaMask signs only Ethereum wallets. A passkey is never
// offered for any other place in a request.

// The 6529 wallet that signs first, while it hasn't: { address, keyType,
// mem (this computer's record of the wallet, or null), kept (the passkey
// this computer approves with, or null) }. Null when the first signer is
// an Ethereum wallet, or has signed.
export function entry0Here(S, d) {
  const k = Number(d && d.entry0KeyType);
  if ((k !== 5 && k !== 6) || !d.entry0 || entry0Signed(d)) return null;
  const mem = walletOf(loadMemory(S), d.entry0);
  return { address: lc(d.entry0), keyType: k, mem, kept: k === 6 && mem ? passkeyHere(mem, d) : null };
}
// The passkey this computer approves with for the wallet `mem`: one the
// chain counts first (the wallet's own key while it has no rules, else
// one of the signers its rules name, never a recovery contact's), this
// computer's own before any other.
export function passkeyHere(mem, d) {
  const r = (d && d.rule) || {};
  const counts = (x) => (d.walletPolicy ? r.kind === "wallet" && (r.members || []).some((m) => !m.helper && same(m.address, x.keyAddress)) : same(x.keyAddress, d.entry0));
  const ks = (mem.signers || []).filter((x) => x.keyType === 6 && !x.contact && x.credentialId && x.x && x.y && x.rpId && counts(x));
  // this browser's own records first: one the node gave (fromNode) may
  // be another computer's
  const rank = (x) => (x.fromNode ? 2 : 0) + (x.label === "This computer" ? 0 : 1);
  return [...ks].sort((a, b) => rank(a) - rank(b))[0] || null;
}

// The side of the page where the 6529 wallet approves.
function sixSide(S, A, d, e, now) {
  const C = cos(S);
  const can = maySign(d, e.address, now);
  const r = d.rule || {};
  const j = d.walletPolicy && r.kind === "wallet" && e.kept && r.entry0Alone && same(r.entry0Alone.key, e.kept.keyAddress) ? r.entry0Alone : null;
  // why this computer can't approve, else null
  let stop = !can.ok ? can.words : null;
  if (!stop && e.keyType === 6 && !e.kept) stop = "This computer has no passkey for this wallet that can approve this. Open it on the computer you approve with.";
  if (!stop && needsNewSigners(d)) stop = walletRuleWords(d);
  if (!stop && j && j.ok === false) stop = walletRuleWords(d, j);
  const card = h("div.card.walletcard", h("div.wname", h("span.wl.other.sm", "6"), tr("6529 wallet")), h("div.waddr", short(e.address)),
    h(stop ? "div.wline.bad" : "div.wline", icon(stop ? "alert" : "checkc", "g"), h("span", stop || can.words)));
  if (stop) return [card];
  if (e.keyType === 6) {
    // a passkey works only at localhost, in a browser that has them: the
    // Wallet page's way there
    const place = passkeyPlace(S, A, S.path);
    if (place) return [card, place];
    const name = e.kept.userName || (e.mem.handle ? passkeyName(e.mem.handle) : null);
    return [card,
      approveLine(platformOf(), e.mem.handle || null, "this request", name),
      h("div.btns.mt16", btn(tr("Approve on this computer"), { icon: "key", on: () => signEntry0(S, A, d, {}), disabled: busy(C) })),
      h("p.cap", tr("Approving adds this wallet's signature to the request. Nothing changes on the chain until it is sent."))];
  }
  const inp = h("input.input.wlcodein", { type: "text", autocomplete: "off", spellcheck: "false", "aria-label": tr("Your recovery code") });
  return [card, h("p.small.mt12", tr("Type your recovery code. It's used for this request only and isn't kept.")), h("p.cap.m0", NEVER_ASKS), inp,
    // the typed code is read once and the box cleared: it isn't kept
    h("div.btns.mt12", btn(tr("Approve with your recovery code"), { icon: "check", on: () => { const codeText = inp.value; inp.value = ""; signEntry0(S, A, d, { codeText }); }, disabled: busy(C) })),
    h("p.cap", tr("Approving adds this wallet's signature to the request. Nothing changes on the chain until it is sent."))];
}

// The 6529 wallet's approval, added to the request: the node judges the
// key before any prompt; the signature and its proof are checked here as
// the chain checks them, then by the node, before the request grows.
async function signEntry0(S, A, d, o = {}) {
  const C = cos(S);
  const txId = lc(d.txId);
  const e = entry0Here(S, d);
  if (!e || !e.mem) return;
  const typedFor = (x, unsigned) => checkRequestTyped(x.typedData, { opName: x.opName, opType: x.opType, opVersion: x.opVersion, championFunding: x.championFunding, committee: x.committee, txId: x.txId, networkId: S.chain && S.chain.network_id, mainnet: !!(S.session && S.session.network === "mainnet"), firstSigners: [e.keyType] })
    .concat(requestLimits(x.typedData, unsigned, { opName: x.opName, opType: x.opType, opVersion: x.opVersion, championFunding: x.championFunding, committee: x.committee, chain: S.chain, now: nodeNow(S) }))
    .concat(Number(x.entry0KeyType) === e.keyType ? [] : ["it names another kind of first signer"]);
  const mismatch = (p) => tr`This validator's reading of the request doesn't match what this computer would approve, so nothing was asked: ${p}.`;
  const can = maySign(d, e.address, nodeNow(S));
  if (!can.ok) { C.msg = can.words; return A.rerender(); }
  // a proxy's request the page has stopped (ptdh.js ptdhRequestStop) is never approved
  const ls = loanStop(S, d);
  if (ls) { C.msg = ls.words; return A.rerender(); }
  const problems = typedFor(d, (keptRequest(txId) || {}).unsigned);
  if (problems.length) { C.msg = mismatch(problems[0]); return A.rerender(); }
  let signer;
  if (e.keyType === 6) {
    if (!e.kept) { C.msg = tr("This computer has no passkey for this wallet."); return A.rerender(); }
    try { signer = passkeySigner(e.kept); } catch (_) { signer = null; }
    if (!signer) { C.msg = tr("This computer's record of its passkey for this wallet can't be read. Open it on the computer you approve with."); return A.rerender(); }
  } else {
    try { signer = codeSigner(parseRecoveryCode(o.codeText || "")); } catch (_) { C.msg = SIGNUP.typedWrong; return A.rerender(); }
  }
  const forget = () => { if (signer.code) signer.code.forget(); };
  try { return await approveFirst(S, A, e, txId, signer, forget, typedFor, mismatch); } finally { forget(); }
}
// signEntry0's steps from the request this browser holds now to its
// approval added (or not); the caller forgets the code's key however they end.
async function approveFirst(S, A, e, txId, signer, forget, typedFor, mismatch) {
  const C = cos(S);
  const kept = keptRequest(txId);
  if (!kept) { forget(); C.msg = tr("This request is no longer in this browser. Paste its code again on Sign a request."); return A.rerender(); }
  const req = ++C.req;
  Object.assign(C, { phase: "signing", with: "checking", msg: null });
  A.rerender();
  // `why`: a refusal's reason, under Details
  const stop = (msg, why = null) => { forget(); if (C.req !== req) return; Object.assign(C, { phase: "idle", with: null, msg, why, whyOf: why ? msg : null }); A.rerender(); };
  // the node reads the request as this browser holds it now, with the key
  // that would approve: judged again (another tab may have signed it, or it
  // ran out, was used or is complete), and the key must be the one the
  // chain counts first, enough alone under the wallet's own rules. Else no
  // prompt.
  const wrongKey = e.keyType === 5 ? "That's not this wallet's recovery code. Nothing was signed." : "This computer's passkey isn't one of this wallet's signers now, so it can't approve this.";
  let before;
  try { before = (await postJson(DESCRIBE, describeBody(kept.unsigned, kept.sigs, signer.keyAddress))).data; } catch (err) { return stop(readError(err)); }
  if (C.req !== req) return forget();
  if (!before || !same(before.txId, txId) || !same(before.entry0, e.address)) return stop(tr("The validator read different bytes than this page holds. Paste the code again."));
  // the page draws from this reading too: under the key it was asked
  // with, and as the plain reading where that key changes nothing (a
  // wallet without rules of its own has no entry0Alone)
  for (const k of before.walletPolicy ? [signer.keyAddress] : [null, signer.keyAddress]) C.reads[readKey(kept.unsigned, kept.sigs, k)] = { at: Date.now(), value: before, error: null };
  const again = maySign(before, e.address, nodeNow(S));
  if (!again.ok) return stop(again.words);
  const fresh = typedFor(before, kept.unsigned);
  if (fresh.length) return stop(mismatch(fresh[0]));
  if (before.walletPolicy) {
    const r = before.rule || {};
    if (r.kind !== "wallet" || !(r.members || []).some((m) => !m.helper && same(m.address, signer.keyAddress))) return stop(wrongKey);
    if (needsNewSigners(before) || (r.principalAlone && r.principalAlone.ok === false)) return stop(walletRuleWords(before));
    if (!r.entry0Alone) return stop(tr("This validator couldn't say whether this approval is enough. Try again in a moment."));
    if (!r.entry0Alone.ok) return stop(walletRuleWords(before, r.entry0Alone));
  } else if (!same(signer.keyAddress, e.address)) return stop(wrongKey);
  // one prompt for a passkey; the code signs on this page
  // the one whole check of the reading this approval signs (wallet-api.js
  // checkDescribed: the op and its version from the typed data's own type,
  // the chain's types, network and rules, a line the change may use, its
  // window, the fee within the chain's, the typed header the held bytes'
  // own), with the signing wallet's own rules on lines 8 to 15
  // (entryRules); approveDrafts signs only that checked copy
  const own = await entryRules(before.typedData.message.header);
  if (C.req !== req) return forget();
  let ck;
  try { ck = checkDescribed({ typedData: before.typedData, championFunding: before.championFunding, committee: before.committee, txId, unsigned: kept.unsigned }, draftCtx(S, own)); } catch (err) { const r = refusalOf(err); return stop(r.words, r.why); }
  C.with = e.keyType === 6 ? "passkey" : "code";
  A.rerender();
  let entry;
  try { [[entry]] = await approveDrafts([ck], [{ signer }]); } catch (err) {
    if (C.req !== req) return forget();
    return stop(err && err.kind === "cancelled" ? tr("Not approved. Nothing was signed.") : err && err.kind === "unsupported" ? BROWSER_WORDS : err && err.words ? err.words : tr("This computer didn't approve. Nothing was signed."));
  }
  forget();
  if (C.req !== req) return;
  // checked as the chain checks it: a refused proof, or one from another
  // key, stops here and the code stays as it was
  const item = sigItem({ keyType: entry.keyType, sig: entry.sig, proof: entry.proof || "" });
  let got = null;
  try {
    const at = fromHex(txId), sig = fromHex(item.sig), proof = fromHex(item.proof);
    got = item.keyType === 6 ? verify6(at, sig, proof).keyAddress : verify5(at, sig, proof);
  } catch (_) { got = null; }
  if (!got || item.keyType !== e.keyType) return stop(e.keyType === 6 ? BROWSER_WORDS : tr("Your recovery code's signature can't be used, so it wasn't added."));
  if (!same(got, signer.keyAddress)) return stop(tr("That approval came from another passkey than the one this computer keeps for this wallet, so it wasn't added. Nothing was sent."));
  // the node reads the new set: the approval counts, as the wallet's
  const sigs = [...kept.sigs, item];
  let after;
  try { after = (await postJson(DESCRIBE, describeBody(kept.unsigned, sigs))).data; } catch (err) { return stop(readError(err)); }
  if (C.req !== req) return;
  const row = ((after && after.signatures) || [])[sigs.length - 1] || {};
  if (!row.ok || !same(row.address, signer.keyAddress) || !(same(row.wallet, e.address) || same(row.address, e.address))) return stop(tr("That approval doesn't count for this request, so it wasn't added."));
  // a proxy's request a read stopped while this computer approved (the
  // proxy ended, its end day came): the approval isn't kept and nothing is
  // sent, so no refused send spends its fee
  const late = loanStop(S, before);
  if (late) return stop(tr`${late.words} The approval wasn't kept.`);
  addSignatures(txId, kept.unsigned, [item], Number(after.window && after.window.expiresAt), Date.now());
  C.reads[readKey(kept.unsigned, sigs)] = { at: Date.now(), value: after, error: null };
  Object.assign(C, { phase: "idle", with: null, msg: null });
  if (sendable(after)) return send(S, A, txId, keptRequest(txId), after);
  A.rerender();
}

// ---------------------------------------------------------------- signing and sending
// The signing wallet's own rules for the whole draft check on lines 8 to
// 15 (a recovery's, a stop's), read here rather than taken from the node's
// reading of the request: for an identity's or shared wallet's request,
// none when its first signer (the header's keyId) is a member of the
// account's rules as this page reads them (a member can't hold rules of
// its own, 0x2212), unknown otherwise; at principal zero, that wallet's
// own rules (wallet-api.js readWallet), unknown when they can't be read.
// Unknown makes the check refuse those lines. Lines 0 to 7 need none.
export async function entryRules(hd) {
  if (!(Number(hd && hd.nonceLane) >= 8)) return {};
  const entry0 = "0x" + String(hd.keyId || "").slice(-40).toLowerCase();
  if (!same(hd.principal, ZERO32)) {
    const R = await getJson(`${ID_API}/policy/${lc(hd.principal)}?at=head`).then((r) => r && r.data, () => undefined);
    const members = R && R.policy && Array.isArray(R.policy.members) ? R.policy.members : null;
    return { walletRules: members && members.some((m) => m && same(String(m.address || ""), entry0)) ? null : undefined };
  }
  const w = await readWallet(entry0).catch(() => null);
  return { walletRules: w && w.known && !w.failed ? w.policy || null : undefined };
}
// A reading of a request this page won't sign: the whole check's sentence
// (send.js refusalOf), the reason under Details.
function refuseReading(C, A, r) {
  Object.assign(C, { phase: "idle", msg: r.words, why: r.why, whyOf: r.words });
  return A.rerender();
}
// Refresh before either irreversible step. A newly selected draw or a
// changed price needs a new review even when the outer request is intact.
async function currentCommittee(S, C, A, req, kept, d, sending) {
  const hint = !sending && d.walletPolicy && !entry0Signed(d) && same(C.account, d.entry0) ? C.account : null;
  let next;
  try { next = (await postJson(DESCRIBE, describeBody(kept.unsigned, kept.sigs, hint))).data; }
  catch { next = null; }
  if (C.req !== req) return false;
  if (next && next.txId === d.txId && next.opType === d.opType && next.opVersion === d.opVersion
      && next.entry0 === d.entry0 && reviewChampion(next) && !next.admission && !next.effect?.fails
      && (sending ? sendable(next) : mayBrowserWallet(next, C.account, nodeNow(S), "your wallet").ok)
      && JSON.stringify(next.committee) === JSON.stringify(d.committee)
      && JSON.stringify(next.championFunding) === JSON.stringify(d.championFunding)
      && JSON.stringify(next.submit) === JSON.stringify(d.submit)) return true;
  delete C.reads[readKey(kept.unsigned, kept.sigs)];
  if (hint) delete C.reads[readKey(kept.unsigned, kept.sigs, hint)];
  Object.assign(C, { phase: "idle", msg: tr("Check the committee and costs again before continuing.") });
  A.rerender();
  return false;
}

async function signWith(S, A, d) {
  const C = cos(S);
  const txId = lc(d.txId);
  const now = nodeNow(S);
  const can = mayBrowserWallet(d, C.account, now, (C.wallet && C.wallet.info.name) || "your wallet");
  if (!can.ok) { C.msg = can.words; return A.rerender(); }
  const name = (C.wallet && C.wallet.info.name) || "your wallet";
  // the request's own bytes, which the signature joins
  const held = keptRequest(txId);
  if (!held) { C.msg = tr("This request is no longer in this browser. Paste its code again on Sign a request."); return A.rerender(); }
  // what this page signs and shows first: the kinds it takes, the rules it
  // shows; then the one whole check of a request the page didn't ask for
  // (wallet-api.js checkDescribed): the chain's types, network and rule
  // version, a line the change may use, no Auto-approve key, sponsor, tip or
  // Ethereum read, its window and the node's clock, a fee within the
  // chain's, and the typed header the request's own bytes' header. The
  // wallet then signs the page's own checked copy, never the node's.
  const problems = checkRequestTyped(d.typedData, { opName: d.opName, opType: d.opType, opVersion: d.opVersion, championFunding: d.championFunding, committee: d.committee, txId: d.txId, networkId: S.chain && S.chain.network_id, mainnet: !!(S.session && S.session.network === "mainnet"), firstSigners: same(C.account, d.entry0) ? [1] : [1, 5, 6] });
  if (rulesMismatch(d)) problems.push("the rules it signs aren't the rules this page shows");
  if (problems.length) return refuseReading(C, A, refusalOf(null, problems[0]));
  // a proxy's request the page has stopped (ptdh.js ptdhRequestStop) never reaches the wallet
  const before = loanStop(S, d);
  if (before) { C.msg = before.words; return A.rerender(); }
  const req = ++C.req;
  const own = await entryRules(d.typedData.message.header);
  if ([0x1103, 0x1112].includes(d.opType) && C.req === req && !await currentCommittee(S, C, A, req, held, d, false)) return;
  if (C.req !== req) return;
  let ck;
  try { ck = checkDescribed({ typedData: d.typedData, championFunding: d.championFunding, committee: d.committee, txId: d.txId, unsigned: held.unsigned }, draftCtx(S, own)); } catch (e) { return refuseReading(C, A, refusalOf(e)); }
  // then a request's own limits (requestLimits: its window, the clocks,
  // the network's fee ceiling), after the whole check's clock words
  const limits = requestLimits(d.typedData, held.unsigned, { opName: d.opName, opType: d.opType, opVersion: d.opVersion, championFunding: d.championFunding, committee: d.committee, chain: S.chain, now });
  if (limits.length) return refuseReading(C, A, refusalOf(null, limits[0]));
  Object.assign(C, { phase: "signing", with: null, msg: null, why: null });
  A.rerender();
  let sig;
  try {
    sig = normalizeSig(await signChecked(C.wallet, C.account, ck));
  } catch (e) {
    if (C.req !== req) return;
    Object.assign(C, { phase: "idle", msg: e && e.code === 4001 ? tr`You cancelled in ${name}. Nothing was signed.` : tr`${name} didn't sign.` });
    return A.rerender();
  }
  if (C.req !== req) return;
  if (!sig) { Object.assign(C, { phase: "idle", msg: tr`${name} gave a signature the chain can't use.` }); return A.rerender(); }
  const kept = keptRequest(txId);
  if (!kept) { Object.assign(C, { phase: "idle", msg: tr("This request is no longer in this browser. Paste its code again on Sign a request.") }); return A.rerender(); }
  const sigs = [...kept.sigs, sig];
  // the node reads the new set: the signature must be this wallet's and count
  let after;
  try { after = (await postJson(DESCRIBE, describeBody(kept.unsigned, sigs))).data; } catch (e) {
    Object.assign(C, { phase: "idle", msg: readError(e) });
    return A.rerender();
  }
  // the proxy's state may have moved while the wallet asked (it ended, its
  // end day came, today's TDH day turned): a stopped request keeps no new
  // signature and is never sent, so no refused send spends its fee
  const late = loanStop(S, d);
  if (late) { Object.assign(C, { phase: "idle", msg: tr`${late.words} The signature wasn't kept.` }); return A.rerender(); }
  const row = (after.signatures || [])[sigs.length - 1] || {};
  if (!row.ok || !same(row.address, C.account)) {
    Object.assign(C, { phase: "idle", msg: !same(row.address, C.account) ? tr`${name} signed with another account than ${short(C.account)}. That signature wasn't added.` : tr("That signature doesn't count toward the rule, so it wasn't added.") });
    return A.rerender();
  }
  addSignatures(txId, kept.unsigned, [sig], Number(after.window && after.window.expiresAt), Date.now());
  C.reads[readKey(kept.unsigned, sigs)] = { at: Date.now(), value: after, error: null };
  Object.assign(C, { phase: "idle", msg: null });
  // the rule met by this signature: send it now
  if (sendable(after)) return send(S, A, txId, keptRequest(txId), after);
  A.rerender();
}

// Ready as the node reads it, and nothing its handler would refuse.
export const sendable = (d) => !!(d && d.ready && !(d.effect && d.effect.fails) && !d.admission && Array.isArray(d.submit) && d.submit.length);
async function send(S, A, txId, kept, d) {
  const C = cos(S);
  // a proxy's request a read has just stopped, the page not yet drawn again:
  // never sent (a refused send would spend its fee)
  const stop = loanStop(S, d);
  if (stop) { C.msg = stop.words; return A.rerender(); }
  if (!sendable(d)) return;
  const req = ++C.req;
  Object.assign(C, { phase: "sending", msg: null });
  A.rerender();
  if ([0x1103, 0x1112].includes(d.opType) && (!await currentCommittee(S, C, A, req, kept, d, true) || C.req !== req)) return;
  try {
    await postJson(SUBMIT, { unsigned: kept.unsigned, signatures: d.submit });
    if (C.req !== req) return;
    C.sent[txId] = { txId, status: "pending" };
    Object.assign(C, { phase: "idle" });
  } catch (e) {
    if (C.req !== req) return;
    if (lostAnswer(e)) { C.sent[txId] = { txId, status: "pending" }; Object.assign(C, { phase: "idle" }); return A.rerender(); }
    Object.assign(C, { phase: "idle", msg: submitWords(e) });
  }
  A.rerender();
}
const SUBMIT_WORDS = {
  SIGNER_THRESHOLD: "The signatures don't meet the rules as they stand now. The rules may have changed. Start a new request.",
  KEY_NOT_BOUND: "One of the signers isn't a member any more, so the chain refused it.",
  NONCE: "Another transaction from this account went first, so this one is void. Start it again.",
  EXPIRED: "It ran out before it reached a block.",
  FEE_UNCOVERED: "The account that pays can't cover the fee.",
  FEE_ALLOWANCE_SPENT: "Today's fee allowance of this account is spent. Signers who meet the spending rule can still act.",
};
// `none`: what stands after it, "Nothing was changed." unless the caller
// has more to say ("" leaves it out).
export function submitWords(e, none = "Nothing was changed.") {
  const err = e && e.data && e.data.error && typeof e.data.error === "object" ? e.data.error : null;
  const m = /^0x[0-9a-fA-F]{4} ([A-Z0-9_]+)/.exec(String((err && err.message) || ""));
  const tail = none ? ` ${none}` : "";
  if (m && SUBMIT_WORDS[m[1]]) return SUBMIT_WORDS[m[1]];
  if (m) return tr`The chain refused it.${tail}`;
  if (e && (e.status === 503 || e.status === 504)) return tr`This validator didn't answer in time.${tail} Try again in a minute.`;
  return tr`This validator couldn't send it.${tail} Try again in a moment.`;
}

// ---------------------------------------------------------------- on the chain
// `after`: seen in a block that wasn't kept, its words (txstate.js).
function chainState(S, A, txId, t, kept, after = null) {
  const final = t.status === "final", inBlock = final || t.status === "in_block", failed = t.status === "failed";
  const title = (kept && kept.what) || tr("The transaction");
  const height = t.height != null ? `Block ${Number(t.height).toLocaleString("en-US")}` : null;
  if (failed) {
    const name = t.result && t.result.name;
    return answer(tr("It didn't go through."), `${title} ${ownKey(FAILS, name) || tr("The chain refused it in its block. Only its fee was paid.")}`,
      h("div.btns", btn(tr("See it on Chain"), { href: `/chain/tx/${txId}`, cls: "btn-ghost" })));
  }
  if (final || inBlock) dropRequest(txId);
  // done as soon as it is in a block with its result, with the note until
  // it is final; one with no result recorded says only where it is. The
  // request's own words lead where this browser kept them.
  const done = final || (inBlock && !!t.result);
  const lead = kept && kept.what ? `${String(kept.what).replace(/\.?$/, ".")} ` : "";
  const lede = after ? `${lead}${after.note}` : final ? title : done ? `${lead}${FINAL_SOON}.` : inBlock ? `${lead}It's in a block. ${FINAL_SOON}.` : tr`${title} It's waiting for a block, which usually takes under a minute.`;
  return h("div.idresult", h("div", { "data-answer": "" }, h("h1.h1.mb12", after ? `${after.label || WAITING}.` : done ? `${DONE}.` : tr("Sent.")), h("p.lede", lede)),
    h("div.card.txcard", h("div.steps.txsteps",
      h("div.step.done", h("span.dot", icon("check", "")), h("b", tr("Signed")), h("span", "")),
      h(`div.step.${inBlock ? "done" : "now"}`, h("span.dot", inBlock ? icon("check", "") : null), h("b", tr("In a block")), h("span", height || tr("Waiting"))),
      h(`div.step.${final ? "ok-final" : inBlock ? "now" : ""}`, h("span.dot", final ? icon("check", "") : null), h("b", tr("Final")), h("span", ""))),
    h("dl.kv", h("dt", tr("Transaction")), h("dd", t.height != null ? h("a.mono", { href: `/chain/tx/${txId}`, "data-nav": "" }, short(txId)) : mono(txId)))));
}
