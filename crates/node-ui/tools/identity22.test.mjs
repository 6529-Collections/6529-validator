// rc.27, Identity (assets/identity.js): the screen each state of the
// chain and the import gives, the identity's tables, the draft checked
// against what the holder asked for before any wallet sees it, the
// bodies of the changes (NFTDelegation's token IDs and expiry), the
// refusals in words, and the join's first signature held until the new
// wallet signs. The node's answers are the chain API's shapes
// (GATEWAY-API.md), every wallet and figure made up.
//
//   node --test crates/node-ui/tools/identity22.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf as rawText, all, clearNonces } from "./dom.mjs";

// the words as a reader sees them: no space before a comma or a full stop
const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");

const { tab } = installDom();
const X = await import("../assets/identity.js");
const J = await import("./idfix-join.mjs");
const POLICY_AT = (p) => `/api/v1/chain/id/policy/${p}?at=head`;
const C = await import("../assets/chain.js");
// The ID a sent change is followed by: the digest of the typed data the
// wallet signed (the page's own), whatever the node answers.
const signedId = (w) => C.eip712Digest(JSON.parse(w.calls.filter(([m]) => m === "eth_signTypedData_v4").at(-1)[1][1])).toLowerCase();

const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const W3 = "0x3c9e0000000000000000000000000000000071d4";
const NEW = "0x2e7d000000000000000000000000000000004c19";
const DEL = "0x6c2a0000000000000000000000000000000019e7";
const P = "0x" + "a1c4".repeat(16);
const NOW = 1797000000000;
// this computer's clock, the test's time (the whole draft check reads Date.now)
Date.now = () => NOW;
// real time too, not only turns: the page drafts a fee on a timer
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };

// ---------------------------------------------------------------- the node's draft, as POST /v1/draft builds it
const SMALL = (t) => /^uint(8|16|32)$/.test(t);
function typedValue(type, v) {
  if (/^uint\d+$/.test(type)) return SMALL(type) ? Number(v) : String(v);
  if (type === "bytes16" && (v === null || v === undefined)) return "0x" + "0".repeat(32);
  if (type === "string") return String(v ?? "");
  return String(v ?? "").toLowerCase();
}
function draftOf(req, change = (x) => x, now = NOW) {
  const spec = X.OPS[req.opType];
  const valid = Number(req.validForMs || 3600000);
  // as the node drafts: from a minute before now to now plus validForMs,
  // the whole window inside the chain's day (VALIDITY_TOO_LONG otherwise)
  if (valid + 60000 > 86400000) throw new Error(`validForMs ${valid}: the window would pass a day (VALIDITY_TOO_LONG)`);
  const header = { ruleVersion: 6, principal: req.principal || Z, keyType: 1, keyId: C.addressWord(req.signer), authRef: Z, nonceLane: 0, nonce: "4", notBefore: String(now - 60000), expiresAt: String(now + valid), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "640000000000000000", maxWork: "120000", tipPerRU: "0" };
  const body = Object.fromEntries(spec.body.map(([n, t]) => [n, typedValue(t, (req.body || {})[n])]));
  const types = { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], [spec.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${spec.primary}Body` }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), [`${spec.primary}Body`]: spec.body.map(([name, type]) => ({ name, type })) };
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
  change(typedData);
  return { txId: C.eip712Digest(typedData), opName: req.opType, typedData, unsigned: "0x01", fee: { maxWork: "120000", worst: "284000000000000000", maxFee: header.maxFee, sizeBytes: 412 }, readAt: 57850 };
}
const check = (op, body, principal, o = {}, change) => {
  const d = draftOf({ opType: op, principal, signer: o.draftSigner || ME, body: o.draftBody || body, validForMs: o.validMs }, change);
  return X.checkIdentityDraft(d.typedData, { op, body, principal, signer: o.signer || ME, networkId: o.networkId || NET, txId: o.txId || d.txId, maxFee: "maxFee" in o ? o.maxFee : d.fee.maxFee, now: o.now || NOW, validMs: o.validMs, mainnet: !!o.mainnet });
};

test("a draft of each change passes the check when it is what was asked", () => {
  assert.deepEqual(check("IDENTITY_JOIN", { wallet: NEW }, P, { validMs: X.JOIN_VALID_MS }), []);
  assert.deepEqual(check("IDENTITY_REMOVE", { wallet: ME }, P), []);
  assert.deepEqual(check("HANDLE_CLAIM", { handle: "sample_holder_2", expectedCurrent: "sample_holder" }, P), []);
  assert.deepEqual(check("IDENTITY_CREATE", X.createBody("sample_holder"), null), []);
  assert.deepEqual(check("IDENTITY_CREATE", X.createBody(""), null), []);
  const set = X.delegationBody({ collection: X.COLLECTIONS[1].contract, delegate: DEL, useCase: 2, token: null, expiry: 1814400000 });
  assert.deepEqual(check("DELEGATION_SET", set, P), []);
  const one = X.delegationBody({ collection: X.ALL_COLLECTIONS, delegate: DEL, useCase: 997, token: "112", expiry: 1814400000 });
  assert.deepEqual(check("DELEGATION_SET", one, P), []);
  const rec = { scope: "wallet", holder: W3, collection: X.COLLECTIONS[2].contract, delegate: DEL, useCase: 1, allTokens: true, tokenId: Z };
  assert.deepEqual(check("DELEGATION_REVOKE", X.revokeBody(rec), P), []);
  assert.deepEqual(check("BALANCE_TRANSFER", X.transferBody("0x" + "80".repeat(32), 10n ** 18n, P), null), []);
});

test("a draft made while the node's head is behind its clock starts at the head and passes", () => {
  const body = { wallet: NEW };
  const back = (ms, validMs) => check("IDENTITY_JOIN", body, P, { validMs }, (t) => { t.message.header.notBefore = String(NOW - ms); });
  assert.deepEqual(back(150_000), [], "the head 150 s behind");
  assert.deepEqual(back(5 * 3_600_000), [], "5 hours behind");
  // a join's 23 hours: never more than a day before its end
  assert.deepEqual(back(3_600_000, X.JOIN_VALID_MS), []);
  assert.match(back(3_600_001, X.JOIN_VALID_MS)[0], /longer than the chain allows/, "a day and a millisecond");
  assert.deepEqual(back(-60_000), [], "a minute after now");
  assert.match(back(-60_001)[0], /start time isn't now/, "later than a minute after now");
  // made more than ten minutes ago, told by its end; ending later than asked
  assert.deepEqual(check("IDENTITY_JOIN", body, P, { now: NOW + 600_000 }), []);
  assert.match(check("IDENTITY_JOIN", body, P, { now: NOW + 600_001 })[0], /made more than ten minutes ago/);
  assert.match(check("IDENTITY_JOIN", body, P, {}, (t) => { t.message.header.expiresAt = String(NOW + 3_720_001); })[0], /valid longer than asked/);
  assert.deepEqual(check("IDENTITY_JOIN", body, P, {}, (t) => { t.message.header.expiresAt = String(NOW + 3_720_000); }), []);
});

test("a draft that differs from the request never reaches the wallet", () => {
  const body = { wallet: NEW };
  const first = (op, b, p, o, ch) => check(op, b, p, o, ch)[0];
  assert.match(first("IDENTITY_JOIN", body, P, { draftBody: { wallet: W3 } }), /its wallet isn't the one you chose/);
  assert.match(first("IDENTITY_JOIN", body, P, { signer: W2 }), /its signer isn't the connected wallet/);
  assert.match(first("IDENTITY_JOIN", body, P, {}, (t) => { t.message.header.principal = "0x" + "b2".repeat(32); }), /it is for another identity/);
  assert.match(first("IDENTITY_JOIN", body, P, { networkId: "0x" + "11".repeat(32) }), /another network/);
  assert.match(first("IDENTITY_JOIN", body, P, { mainnet: true }), /another network than the main one/);
  assert.match(first("IDENTITY_JOIN", body, P, {}, (t) => { t.primaryType = "IdentityRemove"; }), /not a IdentityJoin/);
  assert.match(first("IDENTITY_JOIN", body, P, {}, (t) => { t.types.Extra = []; }), /other types: Extra/);
  assert.match(first("IDENTITY_JOIN", body, P, {}, (t) => { t.message.body.note = "x"; }), /fields its types don't name/);
  assert.match(first("IDENTITY_JOIN", body, P, {}, (t) => { t.message.header.tipPerRU = "5"; }), /adds a tip/);
  assert.match(first("IDENTITY_JOIN", body, P, {}, (t) => { t.message.header.authRef = "0x" + "77".repeat(32); }), /names a grant/);
  assert.match(first("IDENTITY_JOIN", body, P, { maxFee: "1" }), /fee limit isn't the one shown/);
  assert.match(first("IDENTITY_JOIN", body, P, {}, (t) => { t.message.header.expiresAt = String(NOW + 9 * 86400000); }), /valid longer than asked/);
  assert.match(first("IDENTITY_JOIN", body, P, { now: NOW + 3600000 }), /made more than ten minutes ago/);
  assert.match(first("IDENTITY_JOIN", body, P, { txId: "0x" + "12".repeat(32) }), /digest your wallet signs/);
  // an identity's change drafted for an address account, and the reverse
  assert.match(first("IDENTITY_CREATE", X.createBody(""), null, {}, (t) => { t.message.header.principal = P; }), /for an identity, not this wallet/);
  // a typed data the page doesn't know is refused whole
  assert.deepEqual(X.checkIdentityDraft({}, { op: "PROFILE_REPLACE" }), ["this page doesn't sign that kind of change"]);
  assert.deepEqual(X.checkIdentityDraft(null, { op: "IDENTITY_JOIN" }), ["it isn't EIP-712 typed data"]);
});

test("NFTDelegation's fields: token IDs as bytes32, expiry in seconds, and never a body with no end", () => {
  assert.equal(X.tokenWord("112"), "0x" + "0".repeat(62) + "70");
  assert.equal(X.tokenWord("0"), Z);
  assert.equal(X.tokenWord((2n ** 256n - 1n).toString()), "0x" + "f".repeat(64));
  assert.equal(X.tokenWord((2n ** 256n).toString()), null);
  assert.equal(X.tokenWord("12a"), null);
  assert.equal(X.tokenWord("-1"), null);
  assert.equal(X.expiryOf("2027-06-30"), Date.UTC(2027, 5, 30) / 1000);
  assert.equal(X.expiryOf("30/06/2027"), null);
  const b = X.delegationBody({ collection: X.ALL_COLLECTIONS.toUpperCase().replace("0X", "0x"), delegate: DEL, useCase: "3", token: null, expiry: 1814400000 });
  assert.deepEqual(b, { collection: X.ALL_COLLECTIONS, delegate: DEL, useCase: 3, allTokens: 1, tokenId: Z, expiry: "1814400000" });
  // NFTDelegation's "never" (1 Jan 4000) stays for reading old records, and
  // no body this page makes carries it (rule version 9's 0x2123, safety row E12)
  assert.equal(X.NEVER, 64060588800);
  for (const expiry of [null, undefined, X.NEVER, String(X.NEVER), "x"]) assert.equal(X.delegationBody({ collection: X.ALL_COLLECTIONS, delegate: DEL, useCase: 3, token: null, expiry }), null, String(expiry));
  const t = X.delegationBody({ collection: X.ALL_COLLECTIONS, delegate: DEL, useCase: 5, token: "112", expiry: 1814400000 });
  assert.equal(t.allTokens, 0);
  assert.equal(t.expiry, "1814400000");
  assert.equal(X.delegationBody({ collection: X.ALL_COLLECTIONS, delegate: DEL, useCase: 5, token: "x" }), null);
  // a revoke names the record's key: an identity's by its principal, a wallet's by its address word
  const r = { scope: "identity", holder: P, collection: X.ALL_COLLECTIONS, delegate: DEL, useCase: 2, allTokens: false, tokenId: X.tokenWord("7") };
  assert.deepEqual(X.revokeBody(r), { scope: 1, holder: P, collection: X.ALL_COLLECTIONS, delegate: DEL, useCase: 2, allTokens: 0, tokenId: X.tokenWord("7") });
  assert.equal(X.revokeBody({ ...r, scope: "wallet", holder: W3 }).holder, C.addressWord(W3));
  assert.equal(X.revokeBody({ ...r, allTokens: true }).allTokens, 1);
});

test("a day carries its year only when it isn't the clock's year, on both sides of a New Year", () => {
  const dec = Date.UTC(2026, 11, 31, 23, 59, 59), jan = Date.UTC(2027, 0, 1);
  const at = (now) => { Date.now = () => now; return [X.dayWords(dec), X.dayWords(jan)]; };
  try {
    assert.deepEqual(at(dec), ["Thu 31 Dec", "Fri 1 Jan 2027"]);
    assert.deepEqual(at(jan), ["Thu 31 Dec 2026", "Fri 1 Jan"]);
  } finally { Date.now = () => NOW; }
});

test("the use cases and collections NFTDelegation offers, by name", () => {
  assert.deepEqual(X.USE_CASES.map(([n]) => n), [...Array.from({ length: 17 }, (_, i) => i + 1), 997, 998]);
  assert.equal(X.useCaseName(2), "Minting / Allowlist");
  assert.equal(X.useCaseName("997"), "Primary Address");
  assert.equal(X.useCaseName(998), "Delegation Management (Sub-Delegation)");
  assert.equal(X.useCaseName(55), "Use 55");
  assert.deepEqual(X.COLLECTIONS.map((c) => c.name), ["Any collection", "The Memes", "Meme Lab", "6529 Gradient"]);
  assert.equal(X.collectionName("0x" + "88".repeat(20)), "Any collection");
  assert.equal(X.collectionName("0x33FD426905F149f8376e227d0C9D3340AaD17aF1"), "The Memes");
  assert.equal(X.collectionName("0x1234567890123456789012345678901234567890"), "0x1234…7890");
});

test("a wallet's signature as the chain takes it: v 27 or 28, s low", () => {
  const r = "11".repeat(32), sLow = "22".repeat(32);
  assert.equal(X.normalizeSig(`0x${r}${sLow}1b`), `0x${r}${sLow}1b`);
  assert.equal(X.normalizeSig(`0x${r}${sLow}00`), `0x${r}${sLow}1b`);
  assert.equal(X.normalizeSig(`0x${r}${sLow}01`), `0x${r}${sLow}1c`);
  const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const sHigh = (N - 5n).toString(16);
  assert.equal(X.normalizeSig(`0x${r}${sHigh}1b`), `0x${r}${"0".repeat(63)}51c`);
  assert.equal(X.normalizeSig("0x1234"), null);
  assert.equal(X.normalizeSig(`0x${r}${sLow}05`), null);
});

// secp256k1 (SEC 2, 2.4.1), and an address recovered from a signature, in
// plain affine arithmetic: the tests' own, apart from the page's code.
const SECP_P = 2n ** 256n - 2n ** 32n - 977n;
const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP_G = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n, 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n];
const md = (a, m) => ((a % m) + m) % m;
const mpow = (b, e, m) => { let out = 1n; for (b = md(b, m); e > 0n; e >>= 1n) { if (e & 1n) out = (out * b) % m; b = (b * b) % m; } return out; };
const inv = (a, m) => { let [r0, r1, s0, s1] = [md(a, m), m, 1n, 0n]; while (r1) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; } return md(s0, m); };
function padd(p, q) {
  if (!p) return q; if (!q) return p;
  const [x1, y1] = p, [x2, y2] = q;
  if (x1 === x2 && md(y1 + y2, SECP_P) === 0n) return null;
  const l = x1 === x2 ? md(3n * x1 * x1 * inv(2n * y1, SECP_P), SECP_P) : md((y2 - y1) * inv(x2 - x1, SECP_P), SECP_P);
  const x3 = md(l * l - x1 - x2, SECP_P);
  return [x3, md(l * (x1 - x3) - y1, SECP_P)];
}
const pmul = (k, p) => { let out = null; for (let n = k; n > 0n; n >>= 1n) { if (n & 1n) out = padd(out, p); p = padd(p, p); } return out; };
const w32 = (n) => n.toString(16).padStart(64, "0");
function recover(digest, sig) {
  const x = sig.slice(2), r = BigInt("0x" + x.slice(0, 64)), s = BigInt("0x" + x.slice(64, 128)), v = parseInt(x.slice(128), 16);
  let y = mpow(md(r ** 3n + 7n, SECP_P), (SECP_P + 1n) / 4n, SECP_P);
  if ((y & 1n) !== BigInt(v - 27)) y = SECP_P - y;
  const ri = inv(r, SECP_N);
  const q = padd(pmul(md(-BigInt(digest) * ri, SECP_N), SECP_G), pmul(md(s * ri, SECP_N), [r, y]));
  return "0x" + C.keccak256([...(w32(q[0]) + w32(q[1])).match(/../g)].map((b) => parseInt(b, 16))).slice(24);
}

test("a high-s signature becomes its low-s twin, which recovers the same wallet", () => {
  // EIP-712's own example: the Mail digest, signed by keccak256("cow")
  const digest = "0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2";
  const r = "4355c47d63924e8a72e509b65029052eb6c299d53a04e167c5775fd466751c9d";
  const s = 0x07299936d304c153f6443dfa05f40ff007d72911b6f72307f996231605b91562n;
  const low = `0x${r}${w32(s)}1c`;
  const cow = "0xcd2a3d9f938e13cd947ec05abc7fe734df8dd826";
  assert.equal(recover(digest, low), cow);
  // the twin a wallet may give: s above n / 2, v flipped; the same wallet
  const high = `0x${r}${w32(SECP_N - s)}1b`;
  assert.equal(recover(digest, high), cow);
  assert.equal(X.normalizeSig(high), low);
  assert.equal(recover(digest, X.normalizeSig(high)), cow);
  // v as 0 or 1 too, as a hardware wallet may give it
  assert.equal(X.normalizeSig(`0x${r}${w32(SECP_N - s)}00`), low);
  // a low s is left as it is
  assert.equal(X.normalizeSig(low), low);
});

test("the node's refusals in plain words, never its codes", () => {
  const e = (message, code = "inadmissible", status = 422) => ({ status, data: { read: {}, error: { code, message } } });
  assert.equal(X.refusalWords(e("0x210E REJOIN_WAIT, detail 1")), "That wallet left an identity too recently to join another one yet.");
  assert.equal(X.refusalWords(e("0x2101 ADDRESS_BOUND, detail 1")), "That wallet already belongs to an identity.");
  // the chain's most wallets, which the refusal doesn't name: no number
  assert.equal(X.refusalWords(e("0x210F IDENTITY_FULL, detail 0")), "That's more wallets than an identity can hold.");
  assert.equal(X.refusalWords(e("0x210D IMPORT_RUNNING, detail 0")), "Identities open when the import finishes, so nothing was changed.");
  assert.equal(X.refusalWords(e("0x2103 HANDLE_TAKEN, detail 2")), "Another identity has that handle.");
  assert.equal(X.refusalWords(e("rule version 5 doesn't run operation 0x010f version 1", "not_admitted")), "The chain's rules don't run this change yet, so nothing was changed.");
  assert.match(X.refusalWords(e("0x7777 SOMETHING_NEW, detail 0")), /^The chain refused it \(something new\)\. Nothing was changed\.$/);
  assert.match(X.refusalWords({ status: 404 }), /doesn't read identities/);
  assert.match(X.refusalWords({ status: 503 }), /didn't answer in time/);
  for (const w of Object.values({ a: X.refusalWords(e("0x210D IMPORT_RUNNING, detail 0")), b: X.resultWords("LAST_WALLET") })) assert.doesNotMatch(w, /0x[0-9A-F]{4}|[A-Z]{3,}_[A-Z]/);
});

test("a payment past what its wallet's limit lets it send now: one sentence from the node's refusal and from a failed result", () => {
  const OVER = "That's more than this wallet can send at once, so nothing was sent. Send a smaller amount, or wait until its sending limit refills.";
  const e = (message) => ({ status: 422, data: { read: {}, error: { code: "inadmissible", message } } });
  assert.equal(X.OVER_WINDOW_WORDS, OVER);
  // the payment's amount (body field 2) and its tip (header field 15)
  assert.equal(X.refusalWords(e("0x042F OVER_WINDOW, detail 131072")), OVER);
  assert.equal(X.refusalWords(e("0x042F OVER_WINDOW, detail 17760256")), OVER);
  assert.equal(X.resultWords("OVER_WINDOW"), OVER);
  assert.equal(X.resultWords("OVER_WINDOW", "0x" + "ab".repeat(20)), OVER, "no wallet named in it");
  assert.doesNotMatch(OVER, /0x[0-9A-F]{4}|[A-Z]{3,}_[A-Z]|\bhold/i);
});

// 0x0217 in the Wallet page's words, by the field its detail names: body
// field 2 is 131072, 4 262144, 6 393216, header field 13 (maxFee)
// 17629184. The currency is the app's own (CUR).
const API = await import("../assets/wallet-api.js");
const PAY = `That's more than this wallet can send right now. It's either over what's left of its daily limit, or it would leave less in the wallet than its rules keep back. Send less, wait until the daily limit refills, or add ${API.CUR} to the wallet.`;
const FEE = `The fee would leave less in this wallet than its rules keep back. Add ${API.CUR} to the wallet, then try again.`;
const overDaily = (detail) => ({ status: 422, data: { read: {}, error: { code: "inadmissible", message: `0x0217 OVER_DAILY_LIMIT${detail === undefined ? "" : `, detail ${detail}`}` } } });

test("the Identity page, 0x0217 naming body field 2 (a payment's amount): the payment's sentence, and nothing was changed", () => {
  assert.equal(X.refusalWords(overDaily(131072)), `${PAY} Nothing was changed.`);
});

test("the Identity page, 0x0217 naming body field 4 (a payment's amount): the payment's sentence", () => {
  assert.equal(X.refusalWords(overDaily(262144)), `${PAY} Nothing was changed.`);
});

test("the Identity page, 0x0217 naming body field 6 (a buy order's price): the payment's sentence", () => {
  assert.equal(X.refusalWords(overDaily(393216)), `${PAY} Nothing was changed.`);
});

test("the Identity page, 0x0217 naming header field 13 (the fee): what the rules keep back, and nothing about the daily limit", () => {
  const s = X.refusalWords(overDaily(17629184));
  assert.equal(s, `${FEE} Nothing was changed.`);
  assert.doesNotMatch(s, /daily limit/);
});

test("the Identity page, 0x0217 with no detail, or one that can't be read: the payment's sentence", () => {
  for (const d of [undefined, "x"]) assert.equal(X.refusalWords(overDaily(d)), `${PAY} Nothing was changed.`, String(d));
});

test("0x0217 never ends as a failed result, as it is refused first; its name gives the payment's sentence", () => {
  assert.equal(X.resultWords("OVER_DAILY_LIMIT"), PAY);
  assert.equal(X.resultWords("OVER_DAILY_LIMIT", "0x" + "ab".repeat(20)), PAY);
  assert.doesNotMatch(PAY, /0x[0-9A-F]{4}|[A-Z]{3,}_[A-Z]|\(over daily limit\)/);
});

// ---------------------------------------------------------------- the screens
// GET /chain's base fees: every honest fee limit here well inside what they
// allow for its work and size (the whole draft check refuses a fee limit far
// above them, and fails closed without them)
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const CHAIN = { state: "live", network_id: NET, rule_version: 6, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true }, fees: { base: BASE_FEES } };
const OPS6 = { ruleVersion: 6, currencyAsset: "0x" + "80".repeat(32), rejoinWaitMs: 86400000, ops: ["BALANCE_TRANSFER", "IDENTITY_CREATE", "HANDLE_CLAIM", "IDENTITY_JOIN", "IDENTITY_REMOVE", "DELEGATION_SET", "DELEGATION_REVOKE"].map((name) => ({ name })) };
const MB = (o = {}) => ({ import: { fileHash: "0x" + "4f".repeat(32), count: 4096, next: 4096, startMs: NOW - 3600000, doneHeight: 900, completed: true, ...o } });
const ID = (o = {}) => ({ principalId: P, kind: "person", status: "active", handle: "sample_holder", anchor: ME, primary: W2, primarySource: "delegation", wallets: [ME, W2, W3], rep: { total: "12400", raters: 21 }, nic: { total: "-20", raters: 1 }, xtdh: "20820", level: { level: 42, raw: "362400", rep: "12400", tdh: "350000", tdhDay: 20777 }, ...o });
const RICH = { available: "3200000000000000000" };
function state(o = {}) {
  return { idPreMs: 0, path: o.path || "/identity", session: { admin: true, mode: "node", network: "devnet" }, chain: "chain" in o ? o.chain : CHAIN, chainMe: { wallet: ME }, awards: { account: ME }, now: () => NOW / 1000,
    idv: { ops: "ops" in o ? o.ops : OPS6, membership: "membership" in o ? o.membership : MB(), mine: "mine" in o ? o.mine : ID(), mineFor: ME, totals: o.totals, deleg: o.deleg, wdeleg: o.wdeleg, balance: "balance" in o ? o.balance : RICH, tx: o.tx || {} }, idf: o.idf };
}
// a form's answers already in hand: a wallet's identity (false: none), where it left one
const known = (o) => Object.fromEntries(Object.entries(o).map(([k, value]) => [k, { at: Date.now(), value }]));
const flowOf = (o) => ({ wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, target: null, hold: null, ask: {}, ...o });
const actions = () => { const A = { went: null, flashed: null, rerender() {}, go(p) { A.went = p; }, flash(t) { A.flashed = t; } }; return A; };
const view = (S, A = actions()) => X.identityPage(S, A);
const words = (S) => textOf(view(S).main);

test("Croatian stolen-wallet instructions point to the actual Identity action", async () => {
  const { useLanguage } = await import("../assets/language.js");
  const { keyFaq } = await import("../assets/pages.js");
  const read = (path) => JSON.parse(readFileSync(new URL(".." + path, import.meta.url), "utf8"));
  try {
    await useLanguage("hr-HR", [], read);
    const S = state();
    const button = all(view(S).main, "button").find((b) => textOf(b) === X.LEAVE);
    assert.ok(button);
    const step = keyFaq(S).flat(Infinity).find((s) => typeof s === "string" && s.includes("koji nije ukraden"));
    assert.ok(step?.includes("„" + textOf(button) + "”"));
    assert.match(step, /potpis novčanika koji odlazi/);
  } finally {
    await useLanguage("en-US", [], read);
  }
});

test("each state of the chain and the import has its own screen", () => {
  assert.equal(X.screenOf(state({ chain: undefined })), "loading");
  assert.equal(X.screenOf(state({ chain: null })), "no-chain");
  assert.equal(X.screenOf(state({ chain: { ...CHAIN, state: "stopped" } })), "chain-off");
  assert.equal(X.screenOf(state({ chain: { ...CHAIN, state: "before_start" } })), "chain-soon");
  assert.equal(X.screenOf(state({ chain: { ...CHAIN, state: "catching_up" } })), "catching-up");
  assert.equal(X.screenOf(state({ ops: undefined })), "loading");
  assert.equal(X.screenOf(state({ ops: null })), "no-routes");
  assert.equal(X.screenOf(state({ ops: { ...OPS6, ops: [{ name: "BALANCE_TRANSFER" }] } })), "not-open");
  assert.equal(X.screenOf(state({ membership: MB({ next: 100, completed: false }) })), "importing");
  // no import record yet: identities stay closed
  assert.equal(X.screenOf(state({ membership: { import: { count: 0, next: 0, completed: false } } })), "importing");
  assert.equal(X.screenOf(state({ mine: undefined })), "loading");
  assert.equal(X.screenOf(state({ mine: null })), "no-identity");
  assert.equal(X.screenOf(state()), "identity");
  // the wallet changed under the read: loading until its own identity comes
  const S = state();
  S.chainMe = { wallet: W3 };
  assert.equal(X.screenOf(S), "loading");
  assert.equal(X.importShare(MB({ next: 2540, completed: false })).toFixed(2), "0.62");
  assert.equal(X.importShare({ import: { count: 0 } }), null);
});

test("the screens' headlines say what they are about, in plain words", () => {
  assert.match(words(state({ chain: null })), /^Identities aren't here yet\. This release of the validator doesn't run the 6529 chain\.$/);
  assert.match(words(state({ ops: { ...OPS6, ops: [{ name: "BALANCE_TRANSFER" }] } })), /^Identities aren't open yet\. They open with a chain update\. 0x7a3f…c91e This validator Not open yet/);
  const imp = words(state({ membership: MB({ next: 2540, completed: false }) }));
  assert.match(imp, /^Identities open when the import finishes\. This validator is importing the identities that came with this release\. If this wallet has one, it shows here when that's done\./);
  assert.doesNotMatch(imp, /Importing/);
  assert.match(imp, /62% imported/);
  // no identity: both ways in, and the headline said once
  const none = view(state({ mine: null }));
  assert.match(textOf(none.main), /^This wallet has no identity yet\. Create a new identity, or add this wallet to one you have\. .*Create an identity Add it to your identity$/);
  const lone = all(none.main, "svg.idring")[0];
  assert.equal(lone.getAttribute("aria-label"), "No identity: 0x7a3f…c91e");
  assert.equal(all(lone, "circle.idr-hub.empty").length, 1);
  assert.equal(all(lone, "line.idr-spoke.empty").length, 1);
  // read-only: no way to change it
  const ro = state({ mine: null });
  ro.session.admin = false;
  assert.doesNotMatch(words(ro), /Create an identity/);
  for (const S of [state(), state({ mine: null }), state({ membership: MB({ completed: false, next: 1 }) })]) {
    const t = words(S);
    assert.doesNotMatch(t, /0x210D|IMPORT_RUNNING|P61|anchor|Nothing to do|seamless|robust|leverage|unlock|empower|elevate|delve|journey|!/i);
  }
});

const rec = (o) => ({ scope: "identity", holder: P, collection: X.ALL_COLLECTIONS, delegate: DEL, useCase: 1, allTokens: true, tokenId: Z, expiry: String(X.NEVER), expired: false, source: "set", setHeight: 10, ...o });
const GRAD = X.COLLECTIONS[3].contract;

test("the identity: its handle, its wallets around its level, REP by category, its delegations", () => {
  const S = state({
    totals: [
      { matter: "rep", category: { id: "0x" + "ff".repeat(32), name: "ALL" }, total: "12400", raters: 21 },
      { matter: "rep", category: { id: "0x01", name: "Artist" }, total: "3100", raters: 7 },
      { matter: "rep", category: { id: "0x02", name: "Builder" }, total: "9300", raters: 14 },
      { matter: "nic", category: { id: Z, name: null }, total: "-20", raters: 1 },
    ],
    deleg: [rec({ useCase: 2, setHeight: 20, collection: X.COLLECTIONS[1].contract }), rec({ useCase: 997, delegate: W2, source: "imported", setHeight: 4 })],
    wdeleg: { [W3]: [rec({ scope: "wallet", holder: W3, useCase: 5, collection: GRAD, expired: true, expiry: "1772323200", allTokens: false, tokenId: X.tokenWord("112"), source: "imported" })] },
  });
  const v = view(S);
  assert.equal(v.tab, "identity");
  assert.equal(v.title, "Identity");
  const t = textOf(v.main);
  assert.match(t, /^sample_holder Change your handle/);
  // A level is REP and TDH (rule version 6): no xTDH on the screen, even
  // where the identity carries a frozen xTDH.
  assert.doesNotMatch(t, /xtdh/i);
  // the ring: the level in the middle, every wallet around it, the primary and this validator's marked
  const ring = all(v.main, "svg.idring")[0];
  assert.equal(all(ring, "circle.idr-node").length, 3);
  assert.equal(all(ring, "circle.idr-node.prim").length, 1);
  assert.equal(all(ring, "circle.idr-node.mine").length, 1);
  assert.match(textOf(ring), /0x7a3f…c91e This validator/);
  assert.equal(ring.getAttribute("aria-label"), "sample_holder: level 42, 3 wallets");
  // the narrow window's tree: the same wallets, Leave on the signing wallet's alone, then Add a wallet
  const tree = all(v.main, "div.idtree")[0];
  // the narrow window: the figures beside the hub, then each wallet a row that opens to Copy, and this validator's to Leave
  assert.match(textOf(tree), /^42 Level REP 12,400 · 21 ratings NIC −20 · 1 rater Balance for fees 3\.20 \$fake6529 Add \$fake6529 Wallets 3 0x7a3f…c91e This validator Copy address Leave this identity 0x5eed…a1b2 Primary Copy address 0x3c9e…71d4 Copy address Add a wallet Removing another wallet comes in a later update\.$/);
  assert.equal(all(tree, "details").length, 3);
  // no action anywhere on the page takes out another wallet
  const leaves = (n) => all(n, "button").filter((b) => textOf(b) === "Leave this identity");
  assert.equal(leaves(tree).length, 1);
  assert.equal(leaves(all(v.main, "section.idwsec")[0]).length, 1);
  assert.match(textOf(all(v.main, "section.idwsec")[0]), /^Wallets 3 Add a wallet 0x7a3f0+c91e 0x7a3f…c91e This validator Leave this identity 0x5eed.*Removing another wallet comes in a later update\.$/);
  assert.doesNotMatch(t, /\bRemove\b/);
  // the headline is the handle: the hub holds the level alone
  assert.match(textOf(ring), / 42 Level$/);
  assert.doesNotMatch(textOf(ring), /sample_holder/);
  assert.ok(all(v.main, "section.idwsec")[0], "the wide window's wallets table, which a narrow one hides (app.css)");
  // REP's count is the chain's count of ratings, one per rater per category (14 + 7): ratings, not people
  assert.match(t, /REP 12,400 from 21 ratings NIC −20 from 1 rater Balance for fees 3\.20 \$fake6529/);
  assert.match(t, /REP by category Category Raters REP Builder 14 9,300 Artist 7 3,100 All categories – 12,400 All categories has 21 ratings\. A rater who rates in several categories gives one in each\./);
  assert.doesNotMatch(t, /\b21 raters\b|counts once in All categories/);
  // delegations in force, then the ended ones with no Revoke
  // one table, so the columns line up: the delegations in force, then Ended under its own heading
  const tables = all(v.main, "table.iddeleg");
  assert.equal(tables.length, 1);
  const rows = all(tables[0], "tr").filter((r) => r.parentNode.tagName === "TBODY");
  assert.deepEqual(rows.map((r) => textOf(r)), [
    "Minting / Allowlist The Memes 0x6c2a…19e7 No end Every wallet Revoke",
    "Primary Address Imported from NFTDelegation Any collection 0x5eed…a1b2 No end Every wallet Revoke",
    "Ended",
    "Avatar Display Imported from NFTDelegation 6529 Gradient, token 112 0x6c2a…19e7 Ended Sun 1 Mar 2026 Only 0x3c9e…71d4",
  ]);
  assert.doesNotMatch(t, /An ended delegation/);
  // a phone's list: the use and Revoke, the delegate, then one line of the rest
  const items = all(all(v.main, "div.iddlist")[0], "li");
  assert.deepEqual(items.map((li) => textOf(li)), [
    "Minting / Allowlist Revoke 0x6c2a…19e7 The Memes · No end · Every wallet",
    "Primary Address Imported from NFTDelegation Revoke 0x5eed…a1b2 Any collection · No end · Every wallet",
    "Avatar Display Imported from NFTDelegation 0x6c2a…19e7 6529 Gradient, token 112 · Ended Sun 1 Mar 2026 · Only 0x3c9e…71d4",
  ]);
  // Imported: a small tag, its whole words in its title; Revoke as quiet as a wallet's Leave
  const tag = all(v.main, "span.idimp")[0];
  assert.equal(tag.getAttribute("title"), "Imported from NFTDelegation");
  for (const b of all(v.main, "button.idrevoke")) assert.ok(b.classList.contains("idwact") && b.classList.contains("quiet"));
  // one wallet left: it can't leave, and the page says why
  const one = textOf(view(state({ mine: ID({ wallets: [ME], primary: ME }) })).main);
  assert.doesNotMatch(one, /Remove|Leave this identity|later update/);
  assert.match(one, /An identity keeps at least one wallet, so this one can't leave\./);
  // the count of the chain's most only where the node gives it (GET ops
  // maxWalletsPerIdentity, 4 to 16 as the rule set sets it); the node
  // above gives none, so no number of the page's own
  assert.doesNotMatch(t, /\bof 16\b|\b16 wallets|the most an identity holds/);
  const ws = (n) => Array.from({ length: n }, (_, i) => "0x" + String(i).padStart(40, "a"));
  for (const cap of [16, 4]) {
    const capped = view(state({ ops: { ...OPS6, maxWalletsPerIdentity: cap } }));
    assert.match(textOf(all(capped.main, "div.idtree")[0]), new RegExp(`Wallets 3 of ${cap} 0x7a3f`));
    assert.match(textOf(all(capped.main, "section.idwsec")[0]), new RegExp(`^Wallets 3 of ${cap} Add a wallet`));
    // at the most: no more can join, and the page says so in place of the button
    const full = textOf(view(state({ ops: { ...OPS6, maxWalletsPerIdentity: cap }, mine: ID({ wallets: ws(cap) }) })).main);
    assert.doesNotMatch(full, /Add a wallet/);
    assert.match(full, new RegExp(`${cap} of ${cap}, the most an identity holds\\.`));
  }
  const lowered = view(state({ ops: { ...OPS6, maxWalletsPerIdentity: 4 }, mine: ID({ wallets: ws(6) }) })).main;
  for (const sel of ["div.idtree", "section.idwsec"]) {
    const words = textOf(all(lowered, sel)[0]);
    assert.match(words, /This identity has 6 wallets\. The limit is now 4\. No more wallets can join\./);
    assert.doesNotMatch(words, /6 of 4|4 of 4|Add a wallet/);
  }
  // where the node gives no most: full at 16, the most any
  // rule set allows, in words with no number, in the tree and in Wallets;
  // under 16, Add a wallet as before
  const unknown = view(state({ mine: ID({ wallets: ws(16) }) })).main;
  assert.doesNotMatch(textOf(unknown), /Add a wallet/);
  // the count stays a count ("16", never "16 of 16")
  assert.doesNotMatch(textOf(unknown), /of 16|at most 16|the most an identity holds/);
  assert.match(textOf(all(unknown, "div.idtree")[0]), /Wallets 16 .*No more wallets can join this identity\./);
  assert.match(textOf(all(unknown, "section.idwsec")[0]), /^Wallets No more wallets can join this identity\./);
  const fifteen = view(state({ mine: ID({ wallets: ws(15) }) })).main;
  assert.match(textOf(all(fifteen, "div.idtree")[0]), /Add a wallet/);
  assert.match(textOf(all(fifteen, "section.idwsec")[0]), /^Wallets 15 Add a wallet/);
  assert.doesNotMatch(textOf(fifteen), /No more wallets can join/);
});

test("Leave is on the signing wallet's row: the wallet connected for a change when it is in the identity, else this validator's", () => {
  const rowsWithLeave = (S) => all(all(view(S).main, "div.idtree")[0], "li").filter((li) => /Leave this identity/.test(textOf(li))).map((li) => textOf(li).split(" ")[0]);
  assert.deepEqual(rowsWithLeave(state()), ["0x7a3f…c91e"]);
  assert.equal(X.leaver(state(), ID()), ME);
  // a wallet of the identity connected: its row
  const S = state({ idf: flowOf({ wallet: wallet(W3), account: W3 }) });
  assert.deepEqual(rowsWithLeave(S), ["0x3c9e…71d4"]);
  assert.equal(X.leaver(S, ID()), W3);
  // a wallet outside it connected: this validator's row still
  assert.deepEqual(rowsWithLeave(state({ idf: flowOf({ wallet: wallet(NEW), account: NEW }) })), ["0x7a3f…c91e"]);
  // this validator's wallet outside the identity, and none connected: no Leave
  assert.equal(X.leaver(state(), ID({ wallets: [W2, W3] })), null);
  // read-only: no Leave, and no line about later
  const ro = state();
  ro.session.admin = false;
  assert.doesNotMatch(textOf(view(ro).main), /Leave this identity|later update/);
});

test("the tables' sums: REP from the identity's own total, NIC from its one", () => {
  const R = X.ratingTables([{ matter: "rep", category: { name: "ALL" }, total: "12400", raters: 31 }], ID());
  assert.deepEqual(R.all, { total: "12400", raters: 21 });
  assert.deepEqual(R.nic, { total: "-20", raters: 1 });
  assert.deepEqual(X.ratingTables([{ matter: "rep", category: { name: "ALL" }, total: "5", raters: 2 }], null).all, { total: "5", raters: 2 });
  assert.equal(X.whole("-1234567"), "−1,234,567");
  assert.equal(X.whole("x"), "–");
});

test("removing a wallet says who becomes primary, and a Primary Address delegation that stops applying", () => {
  const id = ID({ anchor: ME, primary: W2, primarySource: "delegation", wallets: [ME, W2, W3] });
  assert.equal(X.nextPrimary(id, W3), null);
  // the delegate of the primary record leaves: the anchor is primary again
  assert.equal(X.nextPrimary(id, W2), ME);
  // the anchor leaves while it is primary: the lowest remaining address
  assert.equal(X.nextPrimary(ID({ primary: ME, primarySource: "anchor" }), ME), W3);
  const said = (S, w) => X.removalWords(S, S.idv.mine, w).map((x) => textOf(L.h("p", x)));
  const S = state({ deleg: [rec({ useCase: 997, delegate: W2 })] });
  assert.deepEqual(said(S, W2), ["While this wallet is out, 0x7a3f…c91e is the primary wallet."]);
  assert.deepEqual(said(state({ mine: ID({ primary: ME, primarySource: "anchor" }) }), ME), ["0x3c9e…71d4 becomes the primary wallet."]);
  assert.deepEqual(said(S, ME), []);
  assert.deepEqual(said(S, W3), []);
});
const L = await import("../assets/lib.js");

test("the most wallets an identity holds is the node's (GET ops maxWalletsPerIdentity), never a number of the page's own", () => {
  const at = (ops) => L.walletCap({ idv: { ops } });
  assert.equal(at({ maxWalletsPerIdentity: 4 }), 4);
  assert.equal(at({ maxWalletsPerIdentity: 16 }), 16);
  // not read yet, the read failed, or a node that doesn't give it: none
  for (const ops of [undefined, null, {}, { maxWalletsPerIdentity: null }, { maxWalletsPerIdentity: 0 }, { maxWalletsPerIdentity: -4 }, { maxWalletsPerIdentity: 4.5 }, { maxWalletsPerIdentity: "x" }]) assert.equal(at(ops), null, JSON.stringify(ops));
  assert.equal(L.walletCap(undefined), null);
  assert.equal(L.walletCap({}), null);
  // where a join or a merge stops: at the node's most, else at 16, the
  // most any rule set allows (4 to 16), never said
  assert.equal(L.walletStop({ idv: { ops: { maxWalletsPerIdentity: 4 } } }), 4);
  assert.equal(L.walletStop({ idv: { ops: { maxWalletsPerIdentity: 16 } } }), 16);
  for (const ops of [undefined, null, {}, { maxWalletsPerIdentity: 0 }]) assert.equal(at(ops) === null && L.walletStop({ idv: { ops } }), 16, JSON.stringify(ops));
  assert.equal(L.walletStop(undefined), 16);
  assert.equal(X.fullWords(null), "No more wallets can join this identity.");
  assert.equal(X.overWords(4), "An identity holds at most 4 wallets.");
  assert.equal(X.overWords(null), "That's more wallets than an identity can hold.");
  // the words: "3 of 4" with it, "3" alone without
  assert.equal(X.capWords(3, 4), "3 of 4");
  assert.equal(X.capWords(3, null), "3");
  assert.equal(X.walletsWords(1, null), "1 wallet");
  assert.equal(X.walletsWords(2, 4), "2 of 4 wallets");
  assert.equal(X.fullWords(4), "4 of 4, the most an identity holds.");
});

test("the delegations listed once each, the identity's and its wallets', newest first and expired last", () => {
  const r = (o) => ({ scope: "identity", holder: P, collection: X.ALL_COLLECTIONS, delegate: DEL, useCase: 1, allTokens: true, tokenId: Z, expired: false, setHeight: 1, ...o });
  const rows = X.delegationRows({ deleg: [r({ setHeight: 5 }), r({ useCase: 2, setHeight: 9 }), r({ useCase: 3, expired: true, setHeight: 99 })], wdeleg: { a: [r({ setHeight: 5 })] } });
  assert.deepEqual(rows.map((x) => x.useCase), [2, 1, 3]);
  assert.equal(X.expiryWords({ expiry: String(X.NEVER) }), "No end");
  assert.equal(X.expiryWords({ expiry: String(Date.UTC(2027, 5, 30) / 1000) }), "Wed 30 Jun 2027");
  assert.equal(X.expiryWords({ expiry: "1772323200", expired: true }), "Ended Sun 1 Mar 2026");
});

// ---------------------------------------------------------------- reading: this validator's node only
test("the screen reads this validator's own routes, and nothing off its origin", async () => {
  const asked = [];
  const S = state();
  S.path = "/identity/tx/0x" + "7e".repeat(32);
  X.identityReads(S, (name, path, ms, apply) => asked.push(path));
  assert.deepEqual(asked, [
    "/api/v1/chain/id/ops", "/api/v1/chain/id/membership?at=head", `/api/v1/chain/id/identities/by-wallet/${ME}?at=head`,
    `/api/v1/chain/id/ratings/totals/${P}?at=head`, `/api/v1/chain/id/delegations/by-holder/${P}?at=head`,
    `/api/v1/chain/id/delegations/by-holder/${ME}?at=head`, `/api/v1/chain/id/delegations/by-holder/${W2}?at=head`, `/api/v1/chain/id/delegations/by-holder/${W3}?at=head`,
    `/api/v1/chain/account/${P}`, `/api/v1/chain/id/tx/0x${"7e".repeat(32)}`,
  ]);
  for (const p of asked) assert.match(p, /^\/api\/v1\//);
  // an identity with no balance on the chain (404) holds 0
  const S0 = state({ balance: undefined });
  X.identityReads(S0, (name, path, ms, apply, onErr) => { if (name === "id:balance") onErr({ status: 404 }); });
  assert.deepEqual(S0.idv.balance, { available: "0" });
  // the page's own file names no other place to ask
  const src = readFileSync(new URL("../assets/identity.js", import.meta.url), "utf8").split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");
  assert.doesNotMatch(src, /https?:\/\/|wss?:\/\/|6529\.io|seize\.io/);
  // before the wallet is known: chain/me first, then its identity in the same refresh
  const S2 = state();
  S2.chainMe = undefined; S2.awards = undefined;
  const got = [];
  globalThis.fetch = async (path) => { got.push(path); const body = path === "/api/v1/chain/me" ? { wallet: ME } : { read: {}, data: ID() }; return { ok: true, status: 200, json: async () => body }; };
  const jobs = [];
  X.identityReads(S2, (name, path, ms, apply) => { if (name === "id:boot") jobs.push(fetch(path).then((r) => r.json()).then(apply)); });
  await Promise.all(jobs);
  await settle();
  assert.equal(S2.idv.mine.principalId, P);
  assert.deepEqual(got.slice(0, 2), ["/api/v1/chain/me", `/api/v1/chain/id/identities/by-wallet/${ME}?at=head`]);
});

// ---------------------------------------------------------------- a change, from the press to the node
function wallet(account, sign = () => "0x" + "11".repeat(32) + "22".repeat(32) + "1b") {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); if (method === "eth_requestAccounts") return [w.account]; if (method === "wallet_requestPermissions") return []; return sign(params); } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
let sent = [];
let reply = {};
function serve() {
  sent = [];
  reply = {};
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const r = reply[path];
    const [status, out] = r ? r(body) : [404, {}];
    return { ok: status < 400, status, json: async () => out };
  };
}
const drafts = () => sent.filter(([p]) => p.endsWith("/draft")).map(([, b]) => b);
const signsOf = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4");
const press = (S, A, text) => { const b = all(view(S, A).main, "button").find((x) => textOf(x).includes(text) && !x.hasAttribute("disabled")); assert.ok(b, `a button ${text}`); b.click(); };
const disabled = (S, text) => all(view(S).main, "button").find((x) => textOf(x).includes(text)).hasAttribute("disabled");

test("adding a wallet from a wallet in the identity: held until the new wallet signs the same draft, then both go", async () => {
  serve();
  tab.clear(); clearNonces();
  const first = wallet(ME);
  const S = state({ path: "/identity/wallets/add", idf: flowOf({ wallet: first, account: ME, form: { wallet: NEW }, ask: known({ [`i:${NEW}`]: false, [`l:${NEW}`]: null }) }) });
  const A = actions();
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { read: {}, data: { txId: "0x" + "7e".repeat(32), accepted: true } }];
  freeOf(P, S);
  // before the identity's control read is in: Sign off, nothing said of who signs by when
  const pre = textOf(view(S, A).main);
  assert.match(pre, /Checking which of your identity's wallets are long-standing…/);
  assert.doesNotMatch(pre, /must sign by/);
  assert.ok(disabled(S, "Sign with MetaMask"));
  await readsIn(S, A);
  const t0 = textOf(view(S, A).main);
  assert.match(t0, /^Add a wallet\. Two wallets sign the same change: one already in this identity, and the new one, in either order\./);
  assert.match(t0, /That wallet can join\./);
  // the window the first signature is kept, said as a date before and after
  assert.match(t0, /Both wallets must sign by Sat 12 Dec, 13:40 UTC\./);
  assert.doesNotMatch(t0, /This browser keeps/);
  await settle();
  // the fee before signing, from the identity's balance
  assert.match(textOf(view(S, A).main), /Fee: up to 0\.64 \$fake6529, from the identity's balance \(3\.20\)\./);
  press(S, A, "Sign with MetaMask");
  await settle();
  // the draft the page asked for: this identity, this wallet, a day to finish
  assert.deepEqual(drafts().at(-1), { opType: "IDENTITY_JOIN", principal: P, signer: ME, body: { wallet: NEW }, validForMs: X.JOIN_VALID_MS });
  assert.equal(signsOf(first).length, 1);
  assert.equal(sent.filter(([p]) => p.endsWith("/submit")).length, 0);
  const held = JSON.parse(tab.getItem("validator.identity.join"));
  assert.equal(held.joining, NEW);
  assert.equal(held.next, NEW);
  assert.equal(held.sigRole, 0);
  const t = textOf(view(S, A).main);
  assert.match(t, /0x7a3f…c91e signed\. The other wallet can sign until Sat 12 Dec, 13:40 UTC\. This browser keeps the first signature until then\./);
  assert.match(t, /Next, switch to 0x2e7d…4c19 in MetaMask\./);
  // a reload keeps it: the tab's storage holds it until it expires
  S.idf.hold = null;
  assert.ok(X.heldJoin(S, P, NOW));
  assert.equal(X.heldJoin(S, P, NOW + 2 * 86400000), null, "expired with its draft");
  assert.equal(X.heldJoin(S, "0x" + "b2".repeat(32), NOW), null, "another identity's");
  // the wallet still offers the first account: the page says to switch, and keeps the first signature
  press(S, A, "Sign with 0x2e7d…4c19");
  await settle();
  assert.match(S.idf.msg, /MetaMask is on 0x7a3f…c91e\. Switch to 0x2e7d…4c19 in MetaMask, then sign again\./);
  first.account = NEW;
  press(S, A, "Sign with 0x2e7d…4c19");
  await settle();
  const signs = signsOf(first);
  assert.equal(signs.length, 2);
  assert.equal(signs[1][1][0], NEW);
  assert.equal(signs[1][1][1], signs[0][1][1], "the same typed data both times");
  const sub = sent.find(([p]) => p.endsWith("/submit"))[1];
  assert.deepEqual(sub.signatures.map((s) => [s.role, s.keyType]), [[0, 1], [4, 1]]);
  assert.equal(sub.signatures[0].sig, held.sig);
  // followed by the change the page computed and the wallets signed, whatever the node answered
  assert.equal(A.went, `/identity/tx/${signedId(first)}`);
  assert.equal(tab.getItem("validator.identity.join"), null, "dropped once sent");
});

test("adding a wallet from the new wallet: it signs first as the joiner, then a wallet of the identity", async () => {
  serve();
  tab.clear(); clearNonces();
  const w = wallet(NEW, () => "0x" + "33".repeat(32) + "44".repeat(32) + "1c");
  const S = state({ path: "/identity/wallets/add", idf: flowOf({ wallet: w, account: NEW, ask: known({ [`i:${NEW}`]: false, [`l:${NEW}`]: null }) }) });
  const A = actions();
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { read: {}, data: { txId: "0x" + "7a".repeat(32), accepted: true } }];
  freeOf(P, S);
  await readsIn(S, A);
  const t = textOf(view(S, A).main);
  assert.match(t, /The new wallet\. It signs first, then 0x7a3f…c91e\./);
  assert.match(t, /New wallet signs Identity wallet signs Sent New wallet 0x2e7d000000000000000000000000000000004c19 That wallet can join\. Which wallet of the identity signs next 0x7a3f…c91e 0x5eed…a1b2 0x3c9e…71d4/);
  // another of the identity's wallets can sign second
  press(S, A, "0x5eed…a1b2");
  // its fee shows first (the background draft): the draft is held to it
  view(S, A);
  await settle();
  press(S, A, "Sign with MetaMask");
  await settle();
  // the header's signer is the identity's wallet; the joiner signs it
  assert.deepEqual(drafts().at(-1), { opType: "IDENTITY_JOIN", principal: P, signer: W2, body: { wallet: NEW }, validForMs: X.JOIN_VALID_MS });
  assert.equal(signsOf(w)[0][1][0], NEW);
  const held = JSON.parse(tab.getItem("validator.identity.join"));
  assert.deepEqual([held.sigRole, held.next, held.signer], [4, W2, W2]);
  w.account = W2;
  press(S, A, "Sign with 0x5eed…a1b2");
  await settle();
  const sub = sent.find(([p]) => p.endsWith("/submit"))[1];
  // role 0 the identity's wallet, signed second; role 4 the joiner's, held
  assert.deepEqual(sub.signatures.map((s) => [s.role, s.sig.slice(2, 4)]), [[0, "33"], [4, "33"]]);
  assert.equal(sub.signatures[1].sig, held.sig);
});

test("with no identity, this validator's wallet joins one from a wallet already in it", async () => {
  serve();
  tab.clear(); clearNonces();
  // an identity with no signing rules, as its rules route answers (idfix-join.mjs)
  const T = ID({ principalId: J.NONE, handle: "sample_other", wallets: [W3], anchor: W3, primary: W3 });
  rulesRoute(J.NONE);
  ruleOff(J.NONE);
  const w = wallet(W3);
  const S = state({ mine: null, path: "/identity/wallets/add", idf: flowOf({ wallet: w, account: W3, ask: known({ [`i:${W3}`]: T, [`i:${ME}`]: false, [`l:${ME}`]: null, [`b:${T.principalId}`]: RICH.available }) }) });
  const A = actions();
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  const t = textOf(view(S, A).main);
  assert.match(t, /^Add this wallet\. Two wallets sign the same change: one already in your identity, and this one, in either order\./);
  // no go-ahead beside the joining wallet while the identity's rules are read
  assert.match(t, /Joining 0x7a3f00000000000000000000000000000000c91e This validator's wallet\. Your identity sample_other/);
  await readsIn(S, A);
  assert.match(textOf(view(S, A).main), /Joining 0x7a3f00000000000000000000000000000000c91e This validator's wallet\. That wallet can join\. Your identity sample_other/);
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "IDENTITY_JOIN", principal: T.principalId, signer: W3, body: { wallet: ME }, validForMs: X.JOIN_VALID_MS });
});

// ---------------------------------------------------------------- joining an identity under its signing rules
// IDENTITY_JOIN is a POLICY change: with rules in force the wallets that
// sign it must meet the identity's rule for changing wallets, and the
// joining wallet signs besides (chain-tx envelope.rs:1178-1198, chain-exec
// handlers/membership.rs:39-43). This form signs with one wallet of the
// identity: it goes on only where that wallet meets the rule alone. The
// rules are the node's own route's answer (idfix-join.mjs).
function rulesRoute(p) { reply[POLICY_AT(p)] = () => [200, J.routes[POLICY_AT(p)]]; }
// its control read, saying the identity control rule doesn't run there, as
// at this file's rule version 6
function ruleOff(p) { reply[CTL_AT(p)] = () => [200, { read: {}, data: control({ principalId: p, controlRule: false, decides: false }) }]; }
// an identity with no signing rules, as its rules route answers, and its
// control read saying the rule doesn't run: Add a wallet waits for both
// (this page's own identity: the identity page's read of its rules)
function freeOf(p, S) {
  if (S) S.rv = { shared: {}, wallets: {}, id: { account: p, policy: null, pending: null }, idFor: p };
  else reply[POLICY_AT(p)] = () => [200, { read: { at: "head" }, data: { account: p, kind: "identity", status: "active", policy: null, pending: null, seq: null } }];
  ruleOff(p);
}
async function readsIn(S, A) { view(S, A); await settle(); view(S, A); await settle(); }
const enabledSign = (S, A) => all(view(S, A).main, "button").some((b) => /Sign with/.test(textOf(b)) && !b.hasAttribute("disabled"));
function joiningUnder(p, signer = J.A) {
  const T = ID({ principalId: p, handle: "sample_other", wallets: [J.A, J.B], anchor: J.A, primary: J.A });
  return state({ mine: null, path: "/identity/wallets/add", idf: flowOf({ wallet: wallet(signer), account: signer, ask: known({ [`i:${signer}`]: T, [`i:${ME}`]: false, [`l:${ME}`]: null, [`b:${p}`]: RICH.available }) }) });
}

test("joining an identity whose rules let the connected wallet approve alone: the rule's words, no one-wallet line, and it signs as before", async () => {
  serve();
  tab.clear(); clearNonces();
  const S = joiningUnder(J.ONE), A = actions();
  rulesRoute(J.ONE);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  const t0 = textOf(view(S, A).main);
  assert.match(t0, /Checking your identity's signing rules…/);
  assert.ok(!enabledSign(S, A), "no signing while the rules are read");
  await settle();
  // the node's own route, never another site
  assert.deepEqual([...new Set(sent.filter(([u]) => /\/policy\//.test(u)).map(([u]) => u))], [POLICY_AT(J.ONE)]);
  const t = textOf(view(S, A).main);
  assert.match(t, /Your identity's signing rules let 0x3c9e…71d4 approve a new wallet by itself\. It and this validator's wallet must sign by Sat 12 Dec, 13:40 UTC\./);
  assert.doesNotMatch(t, /Both wallets must sign|Checking your identity's signing rules/);
  assert.match(t, /That wallet can join\./, "the joining wallet is free, and nothing stops it");
  assert.ok(!t.includes(X.ONE_WALLET));
  // the lede says only that the rules decide; the note says what they need
  assert.ok(t.startsWith(`Add this wallet. ${X.JOIN_RULED_LEDE}`), t.slice(0, 120));
  assert.doesNotMatch(t, /Two wallets sign the same change/);
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "IDENTITY_JOIN", principal: J.ONE, signer: J.A, body: { wallet: ME }, validForMs: X.JOIN_VALID_MS });
});

test("joining an identity whose rules need both its wallets: what the chain needs, where to add it, Sign off, no one-wallet line", async () => {
  serve();
  tab.clear(); clearNonces();
  const S = joiningUnder(J.BOTH), A = actions();
  rulesRoute(J.BOTH);
  view(S, A);
  await settle();
  const t = textOf(view(S, A).main);
  assert.match(t, /Your identity's signing rules need both 0x3c9e…71d4 and 0x5eed…a1b2 to approve a new wallet, and this validator's wallet signs too\. This form signs with one wallet of your identity, so add this validator's wallet from Signing rules on the validator of a wallet already in your identity\./);
  // this validator's wallet has no identity yet, so its own Signing rules can't add it;
  // and no green line above the red stop
  assert.doesNotMatch(t, /on your identity's page|That wallet can join/);
  assert.doesNotMatch(t, /Both wallets must sign|must sign by|approve a new wallet by itself/);
  assert.ok(!t.includes(X.ONE_WALLET));
  // the lede says only that the rules decide; the note says what they need
  assert.ok(t.startsWith(`Add this wallet. ${X.JOIN_RULED_LEDE}`), t.slice(0, 120));
  assert.doesNotMatch(t, /Two wallets sign the same change/);
  assert.ok(!enabledSign(S, A));
  // nothing drafted once the rules are known, and nothing signed
  const before = drafts().length;
  view(S, A);
  await settle();
  assert.equal(drafts().length, before);
  assert.deepEqual(signsOf(S.idf.wallet), []);
});

test("joining an identity with no signing rules: the route's answer with no policy, both wallets sign, and the one-wallet line", async () => {
  serve();
  tab.clear(); clearNonces();
  const S = joiningUnder(J.NONE), A = actions();
  rulesRoute(J.NONE);
  ruleOff(J.NONE);
  view(S, A);
  await settle();
  view(S, A);
  await settle();
  const t = textOf(view(S, A).main);
  assert.match(t, /Both wallets must sign by Sat 12 Dec, 13:40 UTC\./);
  assert.ok(t.includes(X.ONE_WALLET));
  // no rules: two wallets sign, as the lede says
  assert.ok(t.startsWith("Add this wallet. Two wallets sign the same change: one already in your identity, and this one, in either order."), t.slice(0, 120));
  assert.doesNotMatch(t, /signing rules (let|need)/);
  assert.ok(enabledSign(S, A));
});

// ---------------------------------------------------------------- joining with no rules, under the control rule
// With no signing rules in force, the identity control rule (chain-exec
// control.rs:10-27; 6529.io's joinStart) decides a join: its signer must
// be long-standing (else 0x2116), it applies at once when that one
// signature is more than half of the long-standing wallets, else it waits
// memberChangeDelayMs and applies from 00:00 UTC after that day if it
// still can; a waiting change counts against 0x2117 (2 per proposing
// wallet, 32 per identity). The form reads the identity's control
// (GET identities/{p}/control, the node's own route) and goes by its
// controlRule; Sign waits for that read, and while it is missing GET
// /chain's rule version (11) words the signer only. This file's chain is
// at rule version 6: a read saying the rule runs decides it.
const CTL_AT = (p) => `/api/v1/chain/id/identities/${p}/control?at=head`;
const control = (o = {}) => ({ principalId: J.NONE, controlRule: true, decides: true, policyInForce: false, tdhDay: 20799,
  wallets: [J.A, J.B].map((wallet) => ({ wallet, standing: "senior" })), seniors: 2, atOnceSigners: 2, memberChangeDelayMs: 3 * 86400000, pending: [], lapsed: [], ...o });
async function joinNone(ctl, rv) {
  serve();
  tab.clear(); clearNonces();
  const S = joiningUnder(J.NONE), A = actions();
  // rv "none": GET /chain without a rule version
  if (rv === "none") S.chain = { ...S.chain, rule_version: undefined };
  else if (rv != null) S.chain = { ...S.chain, rule_version: rv };
  rulesRoute(J.NONE);
  // ctl: the read's data; null, the route not served (a 404); "empty", a
  // 200 whose data is null; "down", a 503
  if (ctl === "empty") reply[CTL_AT(J.NONE)] = () => [200, { read: {}, data: null }];
  else if (ctl === "down") reply[CTL_AT(J.NONE)] = () => [503, { read: {}, error: { code: "unavailable", message: "the chain engine didn't answer in time" } }];
  else if (ctl) reply[CTL_AT(J.NONE)] = () => [200, { read: {}, data: ctl }];
  const m = view(S, A).main;
  const first = textOf(m), firstSign = all(m, "button").some((b) => /Sign with/.test(textOf(b)) && !b.hasAttribute("disabled"));
  await settle();
  const mid = textOf(view(S, A).main);
  await settle();
  return { S, A, first, firstSign, mid, t: textOf(view(S, A).main) };
}
// The connected wallet's card, once per drawing of it: its line, whose
// class says the icon (wline a check, .next the info icon, .bad the stop).
const cardLines = (S, A) => all(view(S, A).main, "div.walletcard").flatMap((c) => all(c, "div.wline"));

test("joining with no rules where the join waits: the wait, the earliest day, who can cancel, and Sign", async () => {
  const { S, A, t } = await joinNone(control());
  assert.match(t, /Both wallets must sign by Sat 12 Dec, 13:40 UTC\. The join then waits 3 days, and any long-standing wallet of your identity can cancel it\./);
  assert.match(t, /joins sample_other on Tue 15 Dec at the earliest, after 00:00 UTC, unless a long-standing wallet cancels it first or it can no longer apply then\./);
  assert.match(t, /A long-standing wallet of your identity\. It signs first, then this validator's wallet\./);
  assert.doesNotMatch(t, /once both wallets sign|isn't one yet|changes waiting/);
  assert.ok(enabledSign(S, A));
  // the node's own route, for the identity joined
  assert.ok(sent.some(([u]) => u === CTL_AT(J.NONE)));
});

test("joining with no rules where the one signature is more than half: it applies once both sign", async () => {
  const { S, A, t } = await joinNone(control({ wallets: [{ wallet: J.A, standing: "senior" }, { wallet: J.B, standing: "probation" }], seniors: 1, atOnceSigners: 1 }));
  assert.match(t, /Both wallets must sign by Sat 12 Dec, 13:40 UTC\.(?! The join then waits)/);
  assert.match(t, /joins sample_other once both wallets sign\./);
  // every signer under the rule is long-standing (chain-exec control.rs:10-12)
  assert.match(t, /A long-standing wallet of your identity\. It signs first, then this validator's wallet\./);
  assert.doesNotMatch(t, /at the earliest|waits|isn't one yet/);
  assert.ok(enabledSign(S, A));
});

test("joining with no rules from a wallet that isn't long-standing, or one with too many changes waiting: a red stop, Sign off", async () => {
  let r = await joinNone(control({ wallets: [{ wallet: J.A, standing: "probation" }, { wallet: J.B, standing: "senior" }], seniors: 1, atOnceSigners: 1 }));
  assert.match(r.t, /Only a long-standing wallet of your identity can approve a new wallet, and 0x3c9e…71d4 isn't one yet\./);
  assert.doesNotMatch(r.t, /Both wallets must sign|That wallet can join/);
  assert.ok(!enabledSign(r.S, r.A));
  // the wallet card says the same stop, never a check
  const lines = cardLines(r.S, r.A);
  assert.ok(lines.length >= 1);
  for (const l of lines) {
    assert.equal(textOf(l), "0x3c9e…71d4 isn't long-standing yet. Connect a long-standing wallet of your identity.");
    assert.ok(l.classList.contains("bad"), "the card's line is the red stop");
  }
  assert.doesNotMatch(r.t, /A long-standing wallet of your identity\. It signs first/);
  const change = (proposer, i) => ({ changeId: "0x" + String(i).padStart(64, "0"), kind: "join", proposer, wallet: "0x" + String(i).padStart(40, "9"), policyMembers: null, dueMs: 1797300000000 });
  r = await joinNone(control({ pending: [change(J.A, 1), change(J.A, 2)] }));
  assert.match(r.t, /0x3c9e…71d4 already has 2 changes waiting, the most one wallet can have\. Add a wallet from another long-standing wallet, or once one of these changes has ended\./);
  assert.ok(!enabledSign(r.S, r.A));
  r = await joinNone(control({ pending: [...Array(32).keys()].map((i) => change(J.B, i + 1)) }));
  assert.match(r.t, /Your identity already has 32 changes waiting, the most it can have\. Add a wallet once one of them has ended\./);
  assert.doesNotMatch(r.t, /0x3c9e…71d4 already has/);
  assert.ok(!enabledSign(r.S, r.A));
  // one change of its own waiting, 31 in all: it still goes, and waits
  r = await joinNone(control({ pending: [change(J.A, 1), ...[...Array(30).keys()].map((i) => change(J.B, i + 2))] }));
  assert.match(r.t, /The join then waits 3 days/);
  assert.ok(enabledSign(r.S, r.A));
});

test("joining with no rules: the control read while out and when it fails, and the rule version only as the fallback", async () => {
  // rule version 16, no answer: it asks, then says it couldn't read, Sign off
  let r = await joinNone(null, 16);
  assert.match(r.mid, /Checking which of your identity's wallets are long-standing…/);
  assert.match(r.t, /This page couldn't read which of your identity's wallets are long-standing\. It asks again in a moment\./);
  assert.doesNotMatch(r.t, /Both wallets must sign/);
  assert.ok(!r.S.idf.ask[`ctl:${J.NONE}`] || r.S.idf.ask[`ctl:${J.NONE}`].value === "?");
  assert.ok(!enabledSign(r.S, r.A));
  // a read saying the rule doesn't run decides, at rule version 16 too
  r = await joinNone(control({ controlRule: false, decides: false }), 16);
  assert.match(r.t, /Both wallets must sign by Sat 12 Dec, 13:40 UTC\.(?! The join then waits)/);
  assert.doesNotMatch(r.t, /long-standing/);
  assert.ok(enabledSign(r.S, r.A));
  // the read out, failed (404 or 503) or empty, at any rule version or
  // none: Sign stays off and nothing says how the join goes. The rule
  // version words only who signs: long-standing from 11; before it, or
  // with none, a wallet in your identity, which holds either way
  for (const rv of [16, 11, 10, "none"]) {
    for (const ctl of [null, "empty", "down"]) {
      r = await joinNone(ctl, rv);
      const at = `rule version ${rv}, read ${ctl}`;
      assert.ok(!r.firstSign, `${at}: Sign off while the reads are out`);
      assert.match(r.mid, /Checking which of your identity's wallets are long-standing…/, at);
      assert.match(r.t, /This page couldn't read which of your identity's wallets are long-standing\. It asks again in a moment\./, at);
      assert.ok(!enabledSign(r.S, r.A), `${at}: Sign off`);
      assert.doesNotMatch(r.first + r.mid + r.t, /Both wallets must sign|once both wallets sign|at the earliest/, at);
      // the wallet card: from rule version 11 who signs, with the info
      // icon, never a check while the read is out; before it, a wallet in
      // your identity, which holds either way
      const card = cardLines(r.S, r.A);
      assert.ok(card.length >= 1, at);
      if (rv === "none" || rv < 11) assert.match(r.t, /A wallet in your identity\. It signs first/, at);
      else {
        for (const l of card) {
          assert.equal(textOf(l), "A long-standing wallet of your identity signs first, then this validator's wallet.", at);
          assert.ok(l.classList.contains("next"), `${at}: the info line, not a check`);
        }
        assert.doesNotMatch(r.t, /A long-standing wallet of your identity\. It signs first/, at);
      }
      // nor does the joining wallet show a go-ahead beside the unread line
      assert.doesNotMatch(r.t, /That wallet can join/, at);
    }
  }
  // before rule version 11, as the read says: the words before the rule, Sign on
  r = await joinNone(control({ controlRule: false, decides: false }), 10);
  assert.match(r.t, /Both wallets must sign by Sat 12 Dec, 13:40 UTC\.(?! The join then waits)/);
  assert.doesNotMatch(r.t, /long-standing/);
  assert.ok(enabledSign(r.S, r.A));
});

// While a read the join hangs on is out, 404, 503 or null (the identity's
// signing rules, or with none in force its control read), the form shows
// nothing that is signed: no fee, no signing steps, no chooser of who
// signs next. Once the read says the control rule decides, the chooser
// lists only long-standing wallets.
const FEE_LINE = /Fee:/;
const JOIN_STEPS = /Identity wallet signs|New wallet signs/;
const PICK = /Which wallet of the identity signs next/;
test("joining while a read is out: no fee, no signing steps, no chooser; then only long-standing wallets sign next", async () => {
  // joining another identity: the control read out, failed or empty, at each rule version
  for (const rv of [16, 11, 10, "none"]) {
    for (const ctl of [null, "empty", "down"]) {
      const r = await joinNone(ctl, rv);
      const at = `rule version ${rv}, read ${ctl}`;
      for (const [t, when] of [[r.first, "rules read out"], [r.mid, "control read out"], [r.t, "control read failed"]]) {
        assert.doesNotMatch(t, FEE_LINE, `${at}, ${when}: no fee`);
        assert.doesNotMatch(t, JOIN_STEPS, `${at}, ${when}: no steps`);
      }
    }
  }
  // the identity's rules read failed: the same
  serve();
  tab.clear(); clearNonces();
  let S = joiningUnder(J.ONE), A = actions();
  reply[POLICY_AT(J.ONE)] = () => [503, { read: {}, error: { code: "unavailable", message: "the chain engine didn't answer in time" } }];
  view(S, A);
  await settle();
  assert.doesNotMatch(textOf(view(S, A).main), FEE_LINE);
  assert.doesNotMatch(textOf(view(S, A).main), JOIN_STEPS);
  // both reads in: the fee and the steps show
  const ok = await joinNone(control());
  assert.match(ok.t, FEE_LINE);
  assert.match(ok.t, JOIN_STEPS);
  // adding to this identity from the new wallet: nothing while the reads are out
  const fromNew = async (ctl, chain = { ...CHAIN, rule_version: 16 }) => {
    serve();
    tab.clear(); clearNonces();
    const S = state({ chain, path: "/identity/wallets/add", idf: flowOf({ wallet: wallet(NEW), account: NEW, ask: known({ [`i:${NEW}`]: false, [`l:${NEW}`]: null }) }) });
    const A = actions();
    reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
    S.rv = { shared: {}, wallets: {}, id: { account: P, policy: null, pending: null }, idFor: P };
    if (ctl === "empty") reply[CTL_AT(P)] = () => [200, { read: {}, data: null }];
    else if (ctl === "down") reply[CTL_AT(P)] = () => [503, { read: {}, error: { code: "unavailable", message: "the chain engine didn't answer in time" } }];
    else if (ctl) reply[CTL_AT(P)] = () => [200, { read: {}, data: control({ principalId: P, ...ctl }) }];
    const first = textOf(view(S, A).main);
    await readsIn(S, A);
    return { S, A, first, t: textOf(view(S, A).main) };
  };
  for (const ctl of [null, "empty", "down"]) {
    const r = await fromNew(ctl);
    for (const t of [r.first, r.t]) {
      assert.doesNotMatch(t, PICK, `read ${ctl}: no chooser`);
      assert.doesNotMatch(t, FEE_LINE, `read ${ctl}: no fee`);
      assert.doesNotMatch(t, JOIN_STEPS, `read ${ctl}: no steps`);
    }
    assert.ok(disabled(r.S, "Sign with MetaMask"), `read ${ctl}: Sign off`);
  }
  // the control rule decides: only the long-standing wallets, the first of them chosen
  const senior = (w) => ({ wallet: w, standing: "senior" }), probation = (w) => ({ wallet: w, standing: "probation" });
  let r = await fromNew({ wallets: [probation(ME), senior(W2), senior(W3)], seniors: 2, atOnceSigners: 2 });
  assert.match(r.t, /The new wallet\. It signs first, then 0x5eed…a1b2\./);
  assert.match(r.t, /Which wallet of the identity signs next 0x5eed…a1b2 0x3c9e…71d4(?! 0x7a3f)/);
  assert.doesNotMatch(r.t, /isn't one yet/);
  assert.match(r.t, FEE_LINE);
  // a wallet with too many changes waiting: its stop, and the chooser to pick another
  const change = (proposer, i) => ({ changeId: "0x" + String(i).padStart(64, "0"), kind: "join", proposer, wallet: "0x" + String(i).padStart(40, "9"), policyMembers: null, dueMs: 1797300000000 });
  r = await fromNew({ wallets: [senior(ME), senior(W2), senior(W3)], seniors: 3, atOnceSigners: 2, pending: [change(ME, 1), change(ME, 2)] });
  assert.match(r.t, /0x7a3f…c91e already has 2 changes waiting/);
  assert.match(r.t, PICK);
  assert.doesNotMatch(r.t, FEE_LINE);
  assert.doesNotMatch(r.t, JOIN_STEPS);
  // the rule doesn't run, as the read says: every wallet, as before
  r = await fromNew({ controlRule: false, decides: false });
  assert.match(r.t, /Which wallet of the identity signs next 0x7a3f…c91e 0x5eed…a1b2 0x3c9e…71d4/);
});

test("adding a wallet to this identity with no rules: Sign waits for its control read, and for its rules read", async () => {
  const add = async (ctl, o = {}) => {
    serve();
    tab.clear(); clearNonces();
    const S = state({ path: "/identity/wallets/add", ...o, idf: flowOf({ wallet: wallet(ME), account: ME, form: { wallet: NEW }, ask: known({ [`i:${NEW}`]: false, [`l:${NEW}`]: null }) }) });
    const A = actions();
    reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
    if (o.failed) S.rv = { shared: {}, wallets: {}, idErr: P.toLowerCase() };
    else S.rv = { shared: {}, wallets: {}, id: { account: P, policy: null, pending: null }, idFor: P };
    if (ctl === "empty") reply[CTL_AT(P)] = () => [200, { read: {}, data: null }];
    else if (ctl === "down") reply[CTL_AT(P)] = () => [503, { read: {}, error: { code: "unavailable", message: "the chain engine didn't answer in time" } }];
    else if (ctl) reply[CTL_AT(P)] = () => [200, { read: {}, data: control({ principalId: P, wallets: [ME, W2, W3].map((wallet) => ({ wallet, standing: "senior" })), seniors: 3, ...ctl }) }];
    const first = textOf(view(S, A).main), firstOff = disabled(S, "Sign with MetaMask");
    await readsIn(S, A);
    return { S, A, first, firstOff, t: textOf(view(S, A).main) };
  };
  // the control read out, failed (404 or 503) or empty, at rule version 16
  // and with none: Sign off, the line that says so, nothing of how it goes
  for (const chain of [{ ...CHAIN, rule_version: 16 }, { ...CHAIN, rule_version: undefined }]) {
    for (const ctl of [null, "empty", "down"]) {
      const r = await add(ctl, { chain });
      const at = `rule version ${chain.rule_version}, read ${ctl}`;
      assert.ok(r.firstOff, `${at}: Sign off while the read is out`);
      assert.match(r.first, /Checking which of your identity's wallets are long-standing…/, at);
      assert.match(r.t, /This page couldn't read which of your identity's wallets are long-standing\. It asks again in a moment\./, at);
      assert.ok(disabled(r.S, "Sign with MetaMask"), `${at}: Sign off`);
      assert.doesNotMatch(r.first + r.t, /must sign by|joins sample_holder/, at);
    }
  }
  // the read in, the rule on: the join waits, Sign on
  let r = await add({});
  assert.match(r.t, /Both wallets must sign by Sat 12 Dec, 13:40 UTC\. The join then waits 3 days/);
  assert.ok(!disabled(r.S, "Sign with MetaMask"));
  // the identity's own rules read failed: it says so, Sign off, no control read asked
  r = await add({}, { failed: true });
  assert.match(r.t, /This page couldn't read your signing rules\. It asks again in a moment\./);
  assert.doesNotMatch(r.t, /must sign by|long-standing/);
  assert.ok(disabled(r.S, "Sign with MetaMask"));
  assert.ok(!sent.some(([u]) => u === CTL_AT(P)));
});

test("joining while the node doesn't say what the identity's rules are: no signing, no one-wallet line, it asks again", async () => {
  serve();
  tab.clear(); clearNonces();
  const S = joiningUnder(J.ONE), A = actions();
  reply[POLICY_AT(J.ONE)] = () => [503, { read: {}, error: { code: "unavailable", message: "the chain engine didn't answer in time" } }];
  view(S, A);
  await settle();
  const t = textOf(view(S, A).main);
  assert.match(t, /This page couldn't read your signing rules\. It asks again in a moment\./);
  assert.ok(!t.includes(X.ONE_WALLET));
  assert.ok(!enabledSign(S, A));
});

test("who the rules let approve a new wallet, from the route's own policy", () => {
  const pol = (p) => J.routes[POLICY_AT(p)].data.policy;
  for (const v of [null, undefined, "?"]) assert.equal(X.joinUnderRules(v, J.A), null);
  for (const w of [J.A, J.B]) assert.deepEqual(X.joinUnderRules(pol(J.ONE), w), { ok: true, words: `Your identity's signing rules let ${X.short(w)} approve a new wallet by itself.` });
  // a wallet the rules don't name can't sign for the identity under them
  const out = X.joinUnderRules(pol(J.ONE), ME);
  assert.equal(out.ok, false);
  assert.match(out.words, /^Your identity's signing rules need any one of 0x3c9e…71d4 or 0x5eed…a1b2 to approve a new wallet, and this validator's wallet signs too\./);
  assert.equal(X.joinUnderRules(pol(J.BOTH), J.A).ok, false);
  const moneyOnly = { ...pol(J.BOTH), rules: pol(J.BOTH).rules.filter((r) => r.class !== "policy") };
  assert.deepEqual(X.joinUnderRules(moneyOnly, J.A), { ok: false, words: "Your identity's signing rules don't say which wallets approve a new one, so no wallet can join it now." });
});

test("a wallet that can't join: no green line over the refusal, Sign off, and the day it can if the node says", async () => {
  serve();
  tab.clear(); clearNonces();
  const w = wallet(ME);
  const S = state({ path: "/identity/wallets/add", idf: flowOf({ wallet: w, account: ME, form: { wallet: NEW }, ask: known({ [`i:${NEW}`]: false, [`l:${NEW}`]: null }) }) });
  const A = actions();
  reply["/api/v1/chain/id/draft"] = () => [422, { read: {}, error: { code: "inadmissible", message: "0x210E REJOIN_WAIT, detail 1" } }];
  freeOf(P, S);
  await readsIn(S, A);
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.equal(signsOf(w).length, 0);
  const t = textOf(view(S, A).main);
  assert.match(t, /That wallet left an identity too recently to join another one yet\./);
  assert.doesNotMatch(t, /That wallet can join/);
  assert.ok(disabled(S, "Sign with MetaMask"));
  // where the node says when it left: when it can join another, after the
  // chain's rejoin wait (a day at row 6)
  const left = { leftMs: NOW - 2 * 3600000, from: "0x" + "d4".repeat(32) };
  const S2 = state({ path: "/identity/wallets/add", idf: flowOf({ wallet: w, account: ME, form: { wallet: NEW }, ask: known({ [`i:${NEW}`]: false, [`l:${NEW}`]: left }) }) });
  assert.match(textOf(view(S2).main), /That wallet left another identity on Fri 11 Dec\. It can join another identity after Sat 12 Dec, 12:40 UTC\./);
  assert.ok(disabled(S2, "Sign with MetaMask"));
  // the wait is the chain's: ten days after leaving, a day's wait is over,
  // a 30 days' wait is not
  const ten = { leftMs: NOW - 10 * 86400000, from: "0x" + "d4".repeat(32) };
  const S2b = state({ path: "/identity/wallets/add", idf: flowOf({ wallet: w, account: ME, form: { wallet: NEW }, ask: known({ [`i:${NEW}`]: false, [`l:${NEW}`]: ten }) }) });
  // once the identity's rules are read: no go-ahead while they are out
  const A2b = actions();
  freeOf(P, S2b);
  await readsIn(S2b, A2b);
  assert.match(textOf(view(S2b, A2b).main), /That wallet can join\./);
  const S2c = state({ path: "/identity/wallets/add", ops: { ...OPS6, rejoinWaitMs: 30 * 86400000 }, idf: flowOf({ wallet: w, account: ME, form: { wallet: NEW }, ask: known({ [`i:${NEW}`]: false, [`l:${NEW}`]: ten }) }) });
  assert.match(textOf(view(S2c).main), /That wallet left another identity on Tue 1 Dec\. It can join another identity after Thu 31 Dec, 14:40 UTC\./);
  // left this identity: no wait to come back
  const S3 = state({ path: "/identity/wallets/add", idf: flowOf({ wallet: w, account: ME, form: { wallet: NEW }, ask: known({ [`i:${NEW}`]: false, [`l:${NEW}`]: { ...left, from: P } }) }) });
  const A3 = actions();
  freeOf(P, S3);
  await readsIn(S3, A3);
  assert.match(textOf(view(S3, A3).main), /That wallet can join\./);
  // a wallet already in an identity
  const S4 = state({ path: "/identity/wallets/add", idf: flowOf({ wallet: w, account: ME, form: { wallet: NEW }, ask: known({ [`i:${NEW}`]: ID({ principalId: "0x" + "c3".repeat(32) }) }) }) });
  assert.match(textOf(view(S4).main), /That wallet already belongs to an identity\./);
  // a draft for something else: refused before the wallet opens
  serve();
  const S5 = state({ path: "/identity/wallets/add", idf: flowOf({ wallet: w, account: ME, form: { wallet: NEW }, ask: known({ [`i:${NEW}`]: false, [`l:${NEW}`]: null }) }) });
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf({ ...b, body: { wallet: W3 } }) }];
  freeOf(P, S5);
  // its fee shows first (the background draft): the draft is held to it
  await readsIn(S5, A);
  press(S5, A, "Sign with MetaMask");
  await settle();
  assert.equal(signsOf(w).length, 0);
  // one sentence, the reason for Details
  assert.equal(S5.idf.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
  assert.equal(S5.idf.why, "one of its details isn't the one you asked for");
});

test("a wallet leaving warns of the chain's rejoin wait, and its own signature sends it", async () => {
  serve();
  const w = wallet(W3);
  const S = state({ path: "/identity/wallets/remove", idf: flowOf({ wallet: w, account: W3, target: W3 }) });
  const A = actions();
  const t = textOf(view(S, A).main);
  assert.match(t, /^Leave this identity\. The wallet leaving signs this itself\. /);
  // removing another wallet: the page's coming row, not a promise in the lede
  assert.doesNotMatch(t, /Removing another wallet comes in a later update/);
  assert.ok(all(view(S, A).main, "div.idp-coming").map(textOf).includes("Remove a wallet Coming"));
  assert.match(t, /Leaving 0x3c9e0+71d4/);
  assert.match(t, /It can't join or create another identity until Sat 12 Dec, 14:40 UTC\. It can come back to this identity at any time\./);
  assert.match(textOf(view(state({ path: "/identity/wallets/remove", ops: { ...OPS6, rejoinWaitMs: 6 * 3600000 }, idf: flowOf({ wallet: w, account: W3, target: W3 }) })).main), /until Fri 11 Dec, 20:40 UTC\./);
  assert.match(t, /The wallet leaving, so it can sign\./);
  assert.match(t, /Check this in MetaMask MetaMask opens a Signature request from this page\. Under Message, find these lines\. Your wallet shows Means wallet ends …71d4 the wallet leaving/);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { read: {}, data: { txId: "0x" + "7f".repeat(32), accepted: true } }];
  // its fee shows first (the background draft): the draft is held to it
  view(S, A);
  await settle();
  press(S, A, "Sign with MetaMask");
  await settle();
  const sub = sent.find(([p]) => p.endsWith("/submit"))[1];
  assert.deepEqual(sub.signatures.map((s) => s.role), [0]);
  // followed by the change the page computed and the wallets signed, whatever the node answered
  assert.equal(A.went, `/identity/tx/${signedId(w)}`);
  assert.ok(drafts().every((b) => b.opType !== "IDENTITY_REMOVE" || b.signer === b.body.wallet), "only the leaving wallet's own removal is drafted");
});

test("another wallet can't sign a wallet's leaving: Sign stays off, and nothing of it is drafted", async () => {
  serve();
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  // a wallet of the identity, and one outside it
  for (const account of [W2, NEW]) {
    const S = state({ path: "/identity/wallets/remove", idf: flowOf({ wallet: wallet(account), account, target: W3 }) });
    const A = actions();
    assert.match(textOf(view(S, A).main), /Only the wallet leaving, 0x3c9e…71d4, can sign this\. Switch to it in MetaMask\./);
    assert.ok(disabled(S, "Sign with MetaMask"), account);
    await new Promise((r) => setTimeout(r, 5));
    await settle();
  }
  // the fee line asks for the leaving wallet's own removal; nothing takes out another wallet
  assert.ok(drafts().length >= 1);
  assert.ok(drafts().every((b) => b.opType === "IDENTITY_REMOVE" && b.signer === W3 && b.body.wallet === W3), JSON.stringify(drafts()));
  assert.equal(sent.filter(([p]) => p.endsWith("/submit")).length, 0);
  // the node's refusal, if one came back, in words
  // the chain's code for a removal no wallet signed: what holds at every
  // rule version, in this page and in the rules screens' draft reading
  const e = { status: 422, data: { error: { code: "inadmissible", message: "0x2112 REMOVE_NOT_SELF, detail 1" } } };
  assert.equal(X.refusalWords(e), "Only a wallet can sign this removal.");
  const R = await import("../assets/rules.js");
  assert.equal(R.draftWords(e), "Only a wallet can sign this removal.");
});

test("another wallet of the identity connected: it can leave in the chosen one's place, with one press", () => {
  const S = state({ path: "/identity/wallets/remove", idf: flowOf({ wallet: wallet(W2), account: W2, target: W3 }) });
  const A = actions();
  assert.match(textOf(view(S, A).main), /The connected wallet, 0x5eed…a1b2, is in this identity too\. Leave with it instead/);
  all(view(S, A).main, "button").find((b) => textOf(b) === "Leave with it instead").click();
  assert.equal(S.idf.target, W2);
  const t = textOf(view(S, A).main);
  assert.match(t, /Leaving 0x5eed0+a1b2/);
  assert.match(t, /The wallet leaving, so it can sign\./);
  assert.doesNotMatch(t, /Leave with it instead/);
  // a wallet outside the identity: no such offer
  assert.doesNotMatch(textOf(view(state({ path: "/identity/wallets/remove", idf: flowOf({ wallet: wallet(NEW), account: NEW, target: W3 }) })).main), /Leave with it instead/);
});

test("the anchor leaving itself: the page says which wallet becomes primary", () => {
  const S = state({ path: "/identity/wallets/remove", mine: ID({ primary: ME, primarySource: "anchor" }), idf: flowOf({ wallet: wallet(ME), account: ME, target: ME }) });
  const t = textOf(view(S).main);
  assert.match(t, /Leaving 0x7a3f0+c91e/);
  assert.match(t, /0x3c9e…71d4 becomes the primary wallet\./);
  assert.match(t, /The wallet leaving, so it can sign\./);
});

test("the fee before signing: from whose balance, and when it can't pay, the way to add to it", async () => {
  serve();
  const w = wallet(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  const S = state({ path: "/identity/handle", balance: { available: "0" }, idf: flowOf({ wallet: w, account: ME, form: { handle: "sample_holder_2" }, ask: known({ "h:sample_holder_2": { available: true, status: "free" } }) }) });
  view(S);
  await settle();
  const t = textOf(view(S).main);
  assert.match(t, /^Change your handle\. 3 to 15 lowercase letters, digits or underscores\./);
  assert.match(t, /Fee: up to 0\.64 \$fake6529, from the identity's balance\. The identity's balance is 0\.00\. Add \$fake6529 /);
  assert.ok(disabled(S, "Sign with MetaMask"));
  assert.equal(all(view(S).main, "a.idfeeadd")[0].getAttribute("href"), "/identity/fund");
  // a new identity's fee comes from the wallet's own account
  serve();
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  reply[`/api/v1/chain/account/${ME}`] = () => [200, { available: "5000000000000000000" }];
  const S2 = state({ mine: null, path: "/identity/create", idf: flowOf({ wallet: w, account: ME }) });
  view(S2);
  await settle();
  assert.match(textOf(view(S2).main), /^Create an identity\. The identity's balance starts at 0\. .*Fee: up to 0\.64 \$fake6529, from this wallet's balance \(5\.00\)\./);
  // the handle taken: no card of what to sign
  const S3 = state({ path: "/identity/handle", idf: flowOf({ wallet: w, account: ME, form: { handle: "sample_other" }, ask: known({ "h:sample_other": { available: false, status: "claimed" } }) }) });
  const v3 = view(S3);
  assert.match(textOf(v3.main), /sample_other is taken\./);
  assert.equal(all(v3.main, "div.checkcard").length, 0);
});

test("a delegation for this wallet only is the wallet's own record, as on NFTDelegation", async () => {
  serve();
  const w = wallet(W2);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  reply[`/api/v1/chain/account/${W2}`] = () => [200, { available: "5000000000000000000" }];
  const S = state({ path: "/identity/delegations/add", idf: flowOf({ wallet: w, account: W2, form: { covers: "wallet", useCase: "2", delegate: DEL, collection: X.COLLECTIONS[1].contract, date: "2027-06-30" } }) });
  const A = actions();
  const t = textOf(view(S, A).main);
  assert.match(t, /^Add a delegation\. 0x6c2a…19e7 can mint The Memes for 0x5eed…a1b2 only, until Wed 30 Jun 2027\./);
  assert.match(t, /Check this in MetaMask MetaMask opens a Signature request from this page\. Under Message, find these lines\. Your wallet shows Means delegate ends …19e7 the delegate useCase 2 Minting \/ Allowlist collection ends …7af1 The Memes expiry 1814313600 Wed 30 Jun 2027, 00:00 UTC/);
  press(S, A, "Sign with MetaMask");
  await settle();
  const d = drafts().at(-1);
  assert.equal(d.principal, null, "principal zero: the wallet's own record");
  assert.equal(d.signer, W2);
  assert.equal(d.body.expiry, "1814313600", "the date's own expiry, never NEVER");
  // every wallet: the identity's record
  const S2 = state({ path: "/identity/delegations/add", idf: flowOf({ wallet: w, account: W2, form: { useCase: "2", delegate: DEL, covers: "identity", collection: X.ALL_COLLECTIONS, date: "2027-06-30" } }) });
  assert.match(textOf(view(S2).main), /^Add a delegation\. 0x6c2a…19e7 can mint from any collection for every wallet in sample_holder, until Wed 30 Jun 2027\./);
});

test("a failed change names its wallet and the fee it paid", () => {
  const id = "0x" + "7e".repeat(32);
  const S = state({ path: `/identity/tx/${id}`, tx: { [id]: { txId: id, status: "failed", height: 57851, result: { name: "REJOIN_WAIT", feePaid: "284000000000000000" } } } });
  S.idSent = { [id]: { op: "IDENTITY_JOIN", what: NEW, at: NOW, until: NOW + 3600000 } };
  const t = words(S);
  assert.match(t, /^The wallet wasn't added\. 0x2e7d…4c19 left an identity too recently to join another one yet\./);
  assert.match(t, /0x2e7d…4c19 Not added .*Only the fee was paid: 0\.28 \$fake6529 from the identity's balance, in block 57,851\. Wallet 0x2e7d…4c19 Change ID/);
});

test("a change's own page follows it to final", () => {
  const id = "0x" + "7e".repeat(32);
  const S = state({ path: `/identity/tx/${id}`, tx: { [id]: { txId: id, status: "in_block", height: 57851, result: { code: "0x0000", name: "OK", detail: 0, feePaid: "220000000000000000", ruUsed: 1000 } } } });
  S.idSent = { [id]: { op: "DELEGATION_SET", what: "Minting / Allowlist for The Memes to 0x6c2a…19e7", at: NOW, until: NOW + 3600000 } };
  assert.match(words(S), /^Delegation added\. Final in a few minutes\. You can close this page\./);
  // in a block, its result not recorded: only where it is
  S.idv.tx[id] = { txId: id, status: "in_block", height: 57851, result: null };
  assert.match(words(S), /^The delegation is being added\. It's in a block\. Final in a few minutes\. You can close this page\./);
  S.idv.tx[id] = { txId: id, status: "final", height: 57851 };
  assert.match(words(S), /^Delegation added\. Signed In a block Block 57,851 Final Delegation Minting \/ Allowlist for The Memes to 0x6c2a…19e7 Change ID/);
  S.idv.tx[id] = null;
  assert.match(words(S), /Your change hasn't shown up yet\./);
});

test("the page asks a wallet for its accounts and a signature, nothing else", () => {
  const src = readFileSync(new URL("../assets/identity.js", import.meta.url), "utf8");
  const asked = [...src.matchAll(/request\(\{ method: "([^"]+)"/g)].map((m) => m[1]);
  assert.ok(asked.length >= 3);
  for (const m of asked) assert.ok(["eth_requestAccounts", "eth_signTypedData_v4"].includes(m), m);
});

test("a delegation said as one sentence as the holder fills it in", () => {
  const S = state();
  const say = (f, acct = ME) => X.delegationSentence({ S, id: S.idv.mine, f, acct });
  assert.equal(say({}), "Choose a delegate and what it can do.");
  const any = X.ALL_COLLECTIONS, all = { covers: "identity", date: "2027-06-30" };
  assert.equal(say({ delegate: DEL, useCase: "2" }), "Choose a collection.", "no collection until one is picked");
  assert.equal(say({ delegate: DEL, useCase: "2", collection: X.COLLECTIONS[1].contract, ...all }), "0x6c2a…19e7 can mint The Memes for every wallet in sample_holder, until Wed 30 Jun 2027.");
  assert.equal(say({ delegate: DEL, useCase: "2", collection: any, ...all }), "0x6c2a…19e7 can mint from any collection for every wallet in sample_holder, until Wed 30 Jun 2027.");
  assert.equal(say({ delegate: DEL, useCase: "5", collection: any, covers: "wallet", date: "2027-06-30" }), "0x6c2a…19e7 can use any collection for avatar display for 0x7a3f…c91e only, until Wed 30 Jun 2027.");
  assert.equal(say({ delegate: DEL, useCase: "997", collection: any, ...all }), "0x6c2a…19e7 becomes the primary wallet for every wallet in sample_holder, until Wed 30 Jun 2027.");
  assert.equal(say({ delegate: DEL, useCase: "3", collection: any, covers: "identity", date: "2027-06-30" }), "0x6c2a…19e7 can receive airdrops of any collection for every wallet in sample_holder, until Wed 30 Jun 2027.");
});

test("adding to the identity's balance never asks for more than the wallet holds with the fee", async () => {
  serve();
  const w = wallet(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  reply[`/api/v1/chain/account/${ME}`] = () => [200, { available: "5000000000000000000" }];
  const S = state({ path: "/identity/fund", idf: flowOf({ wallet: w, account: ME, form: { amt: "5" } }) });
  view(S);
  await settle();
  const t = textOf(view(S).main);
  assert.match(t, /5\.00 plus the fee is more than this wallet holds\. The most you can add is 4\.36\./);
  assert.ok(disabled(S, "Sign with MetaMask"));
  // Max: the balance less the most fee
  press(S, actions(), "Max");
  assert.equal(S.idf.form.amt, "4.36");
  assert.doesNotMatch(textOf(view(S).main), /more than this wallet holds/);
});

test("the primary after a removal, by the chain's rules: the anchor's lowest-address move and the Primary Address delegate", () => {
  const D997 = (delegate, o = {}) => ({ scope: "identity", holder: P, collection: X.ALL_COLLECTIONS, delegate, useCase: 997, allTokens: true, tokenId: Z, expired: false, setHeight: 5, ...o });
  // the primary named by a delegation to W2; the anchor ME
  const id = ID({ anchor: ME, primary: W2, primarySource: "delegation", wallets: [ME, W2, W3] });
  const deleg = [D997(W2)];
  // neither: nothing changes
  assert.equal(X.nextPrimary(id, W3, deleg), null);
  // the delegate leaves: the delegation stops applying, the anchor is primary
  assert.equal(X.nextPrimary(id, W2, deleg), ME);
  // the anchor leaves while the delegation names W2: W2 stays primary
  assert.equal(X.nextPrimary(id, ME, deleg), null);
  // an older delegation to W3 takes over when the newer one's delegate leaves
  assert.equal(X.nextPrimary(id, W2, [D997(W2, { setHeight: 9 }), D997(W3, { setHeight: 4 })]), W3);
  // primary by anchor: the anchor leaves, the lowest remaining address becomes anchor and primary
  const byAnchor = ID({ anchor: W2, primary: W2, primarySource: "anchor", wallets: [ME, W2, W3] });
  assert.equal(X.nextPrimary(byAnchor, W2, []), W3);
  assert.equal(X.nextPrimary(byAnchor, ME, []), null);
  // the words follow: said only when the primary changes
  const said = (S, w) => X.removalWords(S, S.idv.mine, w).map((x) => textOf(L.h("p", x)));
  assert.deepEqual(said(state({ deleg }), ME), []);
  assert.deepEqual(said(state({ mine: byAnchor, deleg: [] }), W2), ["0x3c9e…71d4 becomes the primary wallet."]);
});

test("once sent, a joining wallet is being added; once in a block it is one of the group", () => {
  const id = "0x" + "7e".repeat(32);
  const S = state({ path: `/identity/tx/${id}`, tx: { [id]: { txId: id, status: "pending" } } });
  S.idSent = { [id]: { op: "IDENTITY_JOIN", what: NEW, at: NOW, until: NOW + 3600000 } };
  const v = view(S);
  const ring = all(v.main, "svg.idring")[0];
  assert.match(textOf(ring), /0x2e7d…4c19 Being added/);
  assert.doesNotMatch(textOf(v.main), /Needs to sign|Hasn't signed/);
  assert.equal(all(ring, "line.idr-spoke.empty").length, 0, "a solid line");
  // in a block: done, one of the group, before it is final
  S.idv.tx[id] = { txId: id, status: "in_block", height: 57851, result: { code: "0x0000", name: "OK", detail: 0, feePaid: "220000000000000000", ruUsed: 1000 } };
  const inb = textOf(all(view(S).main, "svg.idring")[0]);
  assert.match(inb, /0x2e7d…4c19/);
  assert.doesNotMatch(inb, /Being added/);
  S.idv.tx[id] = { txId: id, status: "final", height: 57851 };
  const fin = textOf(all(view(S).main, "svg.idring")[0]);
  assert.match(fin, /0x2e7d…4c19/);
  assert.doesNotMatch(fin, /Being added/);
  assert.equal(view(S).top.crumb, "Identity");
});

test("every check table shows the draft's own fee limit: drafted in the background once the form is complete", async () => {
  serve();
  const w = wallet(W3);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  const S = state({ path: "/identity/wallets/remove", idf: flowOf({ wallet: w, account: W3, target: W3 }) });
  S.idPreMs = 60000;
  // before the background draft is back: the limit, no raw number
  view(S);
  await settle();
  const t0 = textOf(view(S).main);
  assert.match(t0, /wallet ends …71d4 the wallet leaving maxFee at most 0\.64 \$fake6529 /);
  assert.doesNotMatch(t0, /chain's fees|640000000000000000/);
  clearTimeout(S.idf.preT);
  // the background draft: the same request Sign sends, once, and its maxFee as the wallet shows it
  S.idf.pre = null;
  S.idPreMs = 0;
  view(S);
  await settle();
  await new Promise((r) => setTimeout(r, 5));
  await settle();
  const bg = drafts().filter((b) => b.opType === "IDENTITY_REMOVE" && b.body.wallet === W3 && b.signer === W3);
  assert.ok(bg.length >= 1);
  assert.match(textOf(view(S).main), /maxFee 640000000000000000 at most 0\.64 \$fake6529, written with 18 decimal places/);
  // nothing changed: the same request isn't drafted again on every refresh
  const n = drafts().length;
  view(S); view(S);
  await new Promise((r) => setTimeout(r, 5));
  assert.equal(drafts().length, n);
  // a background draft that fails: the row without the raw number. Another
  // wallet leaving: its fee asked first, then its background draft, which fails
  S.idPreMs = 60000;
  S.idf.target = S.idf.account = "0xb04a00000000000000000000000000000000e65f";
  S.idv.mine.wallets = [ME, W2, W3, "0xb04a00000000000000000000000000000000e65f"];
  view(S);
  await settle();
  clearTimeout(S.idf.preT);
  reply["/api/v1/chain/id/draft"] = () => [503, { read: {}, error: { code: "busy", message: "busy" } }];
  S.idf.pre = null;
  S.idPreMs = 0;
  view(S);
  await new Promise((r) => setTimeout(r, 5));
  await settle();
  const t2 = textOf(view(S).main);
  assert.match(t2, /maxFee at most 0\.64 \$fake6529 /);
  assert.doesNotMatch(t2, /640000000000000000/);
});

test("the background draft waits for the holder to stop typing, and goes again when a field changes", async () => {
  serve();
  const w = wallet(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  const S = state({ path: "/identity/delegations/add", idf: flowOf({ wallet: w, account: ME, form: { delegate: DEL, useCase: "2", collection: X.ALL_COLLECTIONS } }) });
  S.idPreMs = 30;
  view(S);
  // typed again before the wait is over: still one draft of the latest form
  S.idf.form.useCase = "3";
  view(S);
  await new Promise((r) => setTimeout(r, 80));
  await settle();
  // (the fee line's own estimate is asked once, as the form opens: use 2)
  const sets = (u, c = X.ALL_COLLECTIONS) => drafts().filter((b) => b.opType === "DELEGATION_SET" && b.body.delegate === DEL && b.body.useCase === u && b.body.collection === c).length;
  assert.equal(sets(2), 1);
  assert.equal(sets(3), 1);
  // another field: drafted again
  S.idf.form.collection = X.COLLECTIONS[1].contract;
  view(S);
  await new Promise((r) => setTimeout(r, 80));
  await settle();
  assert.equal(sets(3, X.COLLECTIONS[1].contract), 1);
});

test("fees that rose since the table showed them: Sign stops and shows the new limit first", async () => {
  serve();
  // a new tab: no change of an earlier test still on its way (pending.js)
  tab.clear(); clearNonces();
  const w = wallet(W3);
  let most = "640000000000000000";
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b, (t) => { t.message.header.maxFee = most; }) }];
  const S = state({ path: "/identity/wallets/remove", idf: flowOf({ wallet: w, account: W3, target: W3 }) });
  const A = actions();
  view(S, A);
  await new Promise((r) => setTimeout(r, 5));
  await settle();
  assert.match(textOf(view(S, A).main), /maxFee 640000000000000000 at most 0\.64/);
  most = "960000000000000000";
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.equal(signsOf(w).length, 0, "the wallet never saw it");
  assert.equal(S.idf.msg, "Fees went up while you filled this in. The fee can now be as much as 0.96 $fake6529. Check it, then sign again.");
  const t = textOf(view(S, A).main);
  assert.match(t, /maxFee 960000000000000000 at most 0\.96 \$fake6529, written with 18 decimal places/);
  // signed again at the new limit: it goes to the wallet
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.equal(signsOf(w).length, 1);
});

test("a whole address shows in groups of four that break only between them, and copies as one string", () => {
  const n = X.fullAddr(ME);
  assert.equal(textOf(n), ME);
  assert.deepEqual(all(n, "span.nw").map((x) => textOf(x)), ["0x7a3f", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "c91e"]);
  assert.equal(all(n, "wbr").length, 9);
});

test("adding to the identity's balance says what the wallet holds, next to Max", async () => {
  serve();
  const w = wallet(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  reply[`/api/v1/chain/account/${ME}`] = () => [200, { available: "5000000000000000000" }];
  const S = state({ path: "/identity/fund", idf: flowOf({ wallet: w, account: ME, form: { amt: "3" } }) });
  view(S);
  await settle();
  const t = textOf(view(S).main);
  assert.match(t, /Amount Your wallet holds 5\.00 /);
  assert.doesNotMatch(t, /The identity holds/);
  assert.match(t, /This wallet pays the amount and the fee\./);
});

test("a joining wallet says only that it needs to sign; the date is the banner's", () => {
  tab.clear(); clearNonces();
  const held = { txId: "0x" + "aa".repeat(32), principal: P, signer: ME, joining: NEW, next: NEW, sigRole: 0, unsigned: "0x01", typedData: { message: { header: { maxFee: "1" } } }, sig: "0x" + "ab".repeat(65), until: NOW + 3600000 };
  const S = state({ idf: flowOf({ hold: held }) });
  const t = textOf(view(S).main);
  assert.match(t, /^sample_holder Change your handle · Its page on Chain 0x2e7d…4c19 needs to sign by /);
  const ring = textOf(all(view(S).main, "svg.idring")[0]);
  assert.match(ring, /0x2e7d…4c19 Needs to sign/);
  assert.doesNotMatch(ring, /by /);
  assert.match(t, /0x2e7d…4c19 Needs to sign Finish/);
});

test("a wait in words, from the chain's rejoinWaitMs", () => {
  assert.equal(X.REJOIN_DEFAULT_MS, 86400000, "row 6's rejoinWaitMs, a day");
  assert.equal(X.rejoinMs(state()), 86400000);
  assert.equal(X.rejoinMs(state({ ops: { ...OPS6, rejoinWaitMs: 2 * 86400000 } })), 2 * 86400000);
  assert.equal(X.rejoinMs(state({ ops: { ...OPS6, rejoinWaitMs: null } })), 86400000, "none said: a day");
  assert.equal(X.waitWords(86400000), "a day");
  assert.equal(X.waitWords(30 * 86400000), "30 days");
  assert.equal(X.waitWords(3600000), "an hour");
  assert.equal(X.waitWords(6 * 3600000), "6 hours");
  assert.equal(X.waitWords(90 * 60000), "90 minutes");
  assert.equal(X.joinsFrom({ leftMs: 1000, from: P }, 86400000), 86401000);
  assert.equal(X.joinsFrom(null, 86400000), null);
});

test("a join stays signable for 23 hours: the chain refuses a window past a day, and the draft starts a minute early", () => {
  assert.equal(X.JOIN_VALID_MS, 23 * 3600000);
  assert.ok(X.JOIN_VALID_MS + 60000 < 86400000);
});

// ---------------------------------------------------------------- safe delegation defaults (0.29.0, safety audit A2, B1-B9)
// The form starts from the narrow delegation, never NFTDelegation's
// setApprovalForAll shape: this wallet only, a year out, no collection until
// one is picked; the broad uses wait for the holder to confirm in words what
// the delegate can then do.
test("a delegation starts narrow: this wallet only, a year out, no collection until one is picked", () => {
  const w = wallet(ME);
  const S = state({ path: "/identity/delegations/add", idf: flowOf({ wallet: w, account: ME, form: { delegate: DEL, useCase: "2" } }) });
  const v = view(S), t = textOf(v.main);
  const on = all(v.main, "button.idchip.on").map(textOf);
  assert.deepEqual(on, [`Only 0x7a3f…c91e`, "All tokens"], "no collection on; this wallet only");
  assert.equal(all(v.main, 'input[aria-label="Until"]')[0].getAttribute("value"), X.yearOut(Math.floor(NOW / 1000)));
  assert.equal(X.yearOut(Math.floor(NOW / 1000)), new Date(Math.floor(NOW / 86400000) * 86400000 + 365 * 86400000).toISOString().slice(0, 10));
  assert.match(t, /Choose a collection\./);
  assert.ok(disabled(S, "Sign with MetaMask"), "Sign stays off with no collection");
  // a collection picked: Sign on, the record this wallet's own, a year out
  S.idf.form.collection = X.COLLECTIONS[1].contract;
  assert.ok(!disabled(S, "Sign with MetaMask"));
  assert.match(textOf(view(S).main), /0x6c2a…19e7 can mint The Memes for 0x7a3f…c91e only, until /);
  // never "No end" (safety row E12): an old form state asking for it still gets the date
  assert.doesNotMatch(textOf(view(S).main), /No end|never ends/);
  S.idf.form.until = "never";
  assert.match(textOf(view(S).main), /0x6c2a…19e7 can mint The Memes for 0x7a3f…c91e only, until /);
});

// From rule version 9 (Thu 3 Dec) the chain refuses a new delegation with no
// end or one ending more than 366 days out (0x2123 DELEGATION_TERM; safety
// row E12). The form offers no "No end" at any rule version, since one
// signed before the switch could land after it, and caps the date a year
// from the node's day, a day's margin under the chain's 366.
test("a delegation always ends on a date, a year out at most: no No end, a capped date, never NEVER in the body", async () => {
  serve();
  const w = wallet(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  const nowSec = Math.floor(NOW / 1000), day = Math.floor(nowSec / 86400);
  const at = (o = {}) => state({ path: "/identity/delegations/add", idf: flowOf({ wallet: w, account: ME, form: { delegate: DEL, useCase: "2", collection: X.COLLECTIONS[1].contract, ...o } }) });
  const S = at();
  const v = view(S), t = textOf(v.main);
  // no "No end", and no choice between a date and none
  assert.doesNotMatch(t, /No end|never ends|A date/);
  assert.equal(all(v.main, "button.idchip").filter((b) => /No end|A date/.test(textOf(b))).length, 0);
  assert.match(t, /Until It ends on this date\. A delegation can last a year at most\./);
  // the date field: from tomorrow to a year out, and a year out to start
  const input = all(v.main, 'input[aria-label="Until"]')[0];
  assert.equal(input.getAttribute("max"), X.yearOut(nowSec));
  assert.equal(input.getAttribute("min"), new Date((day + 1) * 86400000).toISOString().slice(0, 10));
  const dflt = X.expiryOf(input.getAttribute("value"));
  assert.ok(dflt - day * 86400 <= 366 * 86400 && dflt > nowSec, "the default within the chain's 366 days");
  assert.ok(!disabled(S, "Sign with MetaMask"));
  // a day past the cap: Sign off, with why and the last day
  const past = new Date((day + 366) * 86400000).toISOString().slice(0, 10);
  const late = at({ date: past });
  assert.match(textOf(view(late).main), new RegExp(`A delegation can last a year at most\\. Pick ${L.dayDate(day + 365, true)} or earlier\\.`));
  assert.ok(disabled(late, "Sign with MetaMask"));
  // the last day itself: allowed
  assert.ok(!disabled(at({ date: X.yearOut(nowSec) }), "Sign with MetaMask"));
  // signed: the body carries the date's expiry, never NEVER, even from a form that asked for no end
  const A = actions();
  reply[`/api/v1/chain/account/${ME}`] = () => [200, { available: "5000000000000000000" }];
  const old = at({ until: "never" });
  view(old, A); await settle();
  press(old, A, "Sign with MetaMask");
  await settle();
  const sets = drafts().filter((b) => b.opType === "DELEGATION_SET");
  assert.ok(sets.length >= 1);
  for (const b of sets) {
    assert.notEqual(String(b.body.expiry), String(X.NEVER), JSON.stringify(b.body));
    assert.ok(Number(b.body.expiry) - day * 86400 <= 366 * 86400, b.body.expiry);
  }
  // the chain's refusal, in the same words; old records with no end still read so
  assert.equal(X.refusalWords({ status: 400, data: { error: { message: "0x2123 DELEGATION_TERM term" } } }), "The end date must be after today and within a year. A manager's must also be no later than its own end.");
  assert.equal(X.expiryWords({ expiry: String(X.NEVER) }), "No end");
});

test("the broad uses wait for the holder to confirm what the delegate can then do; the others don't", () => {
  const w = wallet(ME);
  const form = (u) => ({ delegate: DEL, useCase: String(u), collection: X.ALL_COLLECTIONS });
  const said = {
    1: "0x6c2a…19e7 can then act for 0x7a3f…c91e only in every use a delegation covers, minting, airdrops and voting among them, with any collection.",
    17: "Tokens minted for 0x7a3f…c91e only from any collection then go to 0x6c2a…19e7.",
    997: "0x6c2a…19e7 then becomes the primary wallet for 0x7a3f…c91e only.",
    998: "0x6c2a…19e7 then becomes a delegation manager for 0x7a3f…c91e only: it can make and change delegations for 0x7a3f…c91e only.",
  };
  for (const u of [1, 17, 997, 998]) {
    const S = state({ path: "/identity/delegations/add", idf: flowOf({ wallet: w, account: ME, form: form(u) }) });
    const t = textOf(view(S).main);
    assert.ok(t.includes(`Before you sign ${said[u]} I understand what this lets it do`), `${u}: ${t}`);
    assert.ok(disabled(S, "Sign with MetaMask"), `${u}: Sign waits for the confirm`);
    press(S, actions(), "I understand what this lets it do");
    assert.ok(!disabled(S, "Sign with MetaMask"), `${u}: confirmed`);
    // another delegate: confirm again
    S.idf.form.delegate = "0x" + "5e".repeat(20);
    assert.ok(disabled(S, "Sign with MetaMask"), `${u}: the confirm holds for one delegate`);
  }
  for (const [u] of X.USE_CASES.filter(([n]) => ![1, 17, 997, 998].includes(n))) {
    const S = state({ path: "/identity/delegations/add", idf: flowOf({ wallet: w, account: ME, form: form(u) }) });
    assert.doesNotMatch(textOf(view(S).main), /Before you sign|I understand/, String(u));
    assert.ok(!disabled(S, "Sign with MetaMask"), String(u));
  }
  assert.deepEqual(X.BROAD_USES, [1, 17, 997, 998]);
});

test("a delegation's words never say anything-goes", () => {
  const S = state();
  const src = readFileSync(new URL("../assets/identity.js", import.meta.url), "utf8");
  assert.doesNotMatch(src.replace(/\/\/.*$/gm, ""), /anything with|do anything/i);
  for (const [u] of X.USE_CASES) {
    for (const covers of ["wallet", "identity"]) {
      const s = X.delegationSentence({ S, id: S.idv.mine, f: { delegate: DEL, useCase: String(u), collection: X.ALL_COLLECTIONS, covers }, acct: ME });
      assert.doesNotMatch(s, /anything/i, `${u} ${s}`);
    }
    const b = X.broadWords(u, "0x6c2a…19e7", "you", "any collection");
    if (b) assert.doesNotMatch(b, /anything/i, String(u));
  }
  assert.equal(X.delegationSentence({ S, id: S.idv.mine, f: { delegate: DEL, useCase: "1", collection: X.ALL_COLLECTIONS, covers: "identity", date: "2027-06-30" }, acct: ME }),
    "0x6c2a…19e7 can act in every use a delegation covers, minting, airdrops and voting among them, with any collection for every wallet in sample_holder, until Wed 30 Jun 2027.");
});

// ---------------------------------------------------------------- one wallet can lose the identity (safety audit A17)
test("adding a wallet and adding money say that any one wallet can act for the identity", () => {
  const w = wallet(ME);
  const add = state({ path: "/identity/wallets/add", idf: flowOf({ wallet: w, account: ME, form: { wallet: NEW }, ask: known({ [`i:${NEW}`]: false, [`l:${NEW}`]: null }) }) });
  const fund = state({ path: "/identity/fund", idf: flowOf({ wallet: w, account: ME, form: { amt: "1" } }) });
  // the identity's rules read, none in force (GET policy/{p}'s policy null)
  for (const S of [add, fund]) S.rv = { id: { account: P, policy: null, pending: null }, idFor: P };
  for (const S of [add, fund]) assert.ok(words(S).includes("Without signing rules, any one wallet in an identity can make most changes for it, so losing one wallet puts the identity at risk. Add only wallets no one else can sign with."), S.path);
  assert.equal(X.ONE_WALLET, "Without signing rules, any one wallet in an identity can make most changes for it, so losing one wallet puts the identity at risk. Add only wallets no one else can sign with.");
});

test("the one-wallet line only where no signing rules are in force: not while they are read, not under rules", () => {
  const w = wallet(ME);
  const rules = J.routes[POLICY_AT(J.ONE)].data.policy;
  for (const rv of [undefined, { id: { account: P, policy: rules, pending: null }, idFor: P }]) {
    const add = state({ path: "/identity/wallets/add", idf: flowOf({ wallet: w, account: ME, form: { wallet: NEW }, ask: known({ [`i:${NEW}`]: false, [`l:${NEW}`]: null }) }) });
    const fund = state({ path: "/identity/fund", idf: flowOf({ wallet: w, account: ME, form: { amt: "1" } }) });
    for (const S of [add, fund]) {
      S.rv = rv;
      assert.ok(!words(S).includes(X.ONE_WALLET), `${S.path} ${rv ? "under rules" : "rules unread"}`);
    }
  }
});

test("the stolen-wallet help says what a person can do: keep a little in the wallet that leaves, send nothing to the stolen one", () => {
  const read = (f) => readFileSync(new URL(f, import.meta.url), "utf8");
  for (const f of ["../assets/pages.js", "../assets/explain.js", "../tests/fixtures/help/keys.md"]) {
    const t = read(f).replace(/\s+/g, " ");
    assert.match(t, /From Tuesday 1 December, the wallet that leaves pays its fee when the identity has too little left in it, so keep a little in that wallet/, f);
    assert.match(t, /[Ss]end nothing to the stolen wallet/, f);
    assert.doesNotMatch(t, /rule version 7, the wallet that leaves/, `${f}: a spec term on screen`);
    assert.doesNotMatch(t, /send the balance to one of yours|all but the most its own leave can cost/, `${f}: a step no screen can do`);
  }
});

// ---------------------------------------------------------------- done once in a block (txstate.js)
test("a change's own page: done once in a block with the note; seen there and then waiting again; past its expiry, look for it first, even once the check finds another root", async () => {
  const id = "0x" + "7e".repeat(32), root = "0x" + "3b".repeat(32), until = NOW + 3600000;
  const S = state({ path: `/identity/tx/${id}`, tx: { [id]: { txId: id, status: "in_block", height: 57851, block: root, result: { code: "0x0000", name: "OK", detail: 0, feePaid: "220000000000000000", ruUsed: 1000 } } } });
  S.idSent = { [id]: { op: "DELEGATION_SET", what: "Minting / Allowlist for The Memes to 0x6c2a…19e7", at: NOW, until } };
  assert.match(words(S), /^Delegation added\. Final in a few minutes\. You can close this page\. Signed In a block Block 57,851 Final/);
  // its block wasn't kept: in the pool again, then a 404 before its expiry
  S.idv.tx[id] = { txId: id, status: "pending" };
  assert.match(words(S), /^Waiting for a block\. The block it was in wasn't kept\. It can still go into a later block until [^.]+\. /);
  S.idv.tx[id] = null;
  assert.match(words(S), /^Waiting for a block\. The block it was in wasn't kept\. It can still go into a later block until /);
  // past its expiry, the final blocks past it: the three reads, and still only "look for it"
  serve();
  reply["/api/v1/chain"] = () => [200, { ...CHAIN, finalized: { height: 57900, time: until } }];
  reply[`/api/v1/chain/block/57851`] = () => [200, { height: 57851, root: "0x" + "5c".repeat(32), state: "final" }];
  S.now = () => until / 1000;
  S.chain = { ...CHAIN, finalized: { height: 57900, time: until } };
  assert.match(words(S), /^Your change hasn't shown up yet\. The block it was in wasn't kept\. Check whether it appears here before you send it again\./);
  await settle();
  assert.deepEqual(sent.map(([p]) => p).filter((p) => !p.endsWith("/draft")), ["/api/v1/chain", `/api/v1/chain/id/tx/${id}`, "/api/v1/chain/block/57851"]);
  assert.match(words(S), /^Your change hasn't shown up yet\. The block it was in wasn't kept\. Check whether it appears here before you send it again\./);
  assert.doesNotMatch(words(S), /Didn't go through/);
});

test("a change's own page: a 503 at the check stops it there: the block isn't read", async () => {
  const id = "0x" + "7d".repeat(32), root = "0x" + "3b".repeat(32), until = NOW + 3600000;
  const S = state({ path: `/identity/tx/${id}`, tx: { [id]: { txId: id, status: "in_block", height: 57851, block: root } } });
  S.idSent = { [id]: { op: "DELEGATION_SET", what: "Minting / Allowlist for The Memes to 0x6c2a…19e7", at: NOW, until } };
  words(S);
  serve();
  reply["/api/v1/chain"] = () => [200, { ...CHAIN, finalized: { height: 57900, time: until } }];
  reply[`/api/v1/chain/id/tx/${id}`] = () => [503, { error: { code: "unavailable", message: "this node hasn't read its chain yet; ask again shortly" } }];
  reply[`/api/v1/chain/block/57851`] = () => [200, { height: 57851, root: "0x" + "5c".repeat(32), state: "final" }];
  S.now = () => until / 1000;
  S.chain = { ...CHAIN, finalized: { height: 57900, time: until } };
  S.idv.tx[id] = null;
  words(S);
  await settle();
  const t = words(S);
  assert.match(t, /The block it was in wasn't kept\. Check whether it appears here before you send it again\./);
  assert.deepEqual(sent.map(([p]) => p).filter((p) => !p.endsWith("/draft")), ["/api/v1/chain", `/api/v1/chain/id/tx/${id}`]);
});
