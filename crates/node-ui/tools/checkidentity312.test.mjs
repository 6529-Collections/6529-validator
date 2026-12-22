// Release 0.31.2, the whole draft check on Identity (assets/identity.js start(),
// signSecond, signMerge, submit). Every identity change a browser wallet
// signs goes through the one whole draft check (wallet-api.js
// checkedDraft) before the wallet sees it, and the wallet signs only the
// typed data the page built and checked itself, never the node's copy. A
// draft that isn't the change asked for (its body, its line, its fee limit,
// its window) is refused with one sentence, the reason under Details; a
// node whose clock is far from this computer's gets the clock's own words.
// A draft on a number this browser's own unsent request holds waits. A
// join's second signature checks the held draft whole again first. Given
// REP stands for every change start() drafts. Every identity, wallet and
// figure is made up.
//
//   node --test crates/node-ui/tools/checkidentity312.test.mjs
//
// CHECK_ASSETS=<an assets folder> runs these against another release's pages
// (the must-fails).

import { test } from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
const { store, tab } = installDom();
const DIR = process.env.CHECK_ASSETS ? pathToFileURL(process.env.CHECK_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const X = await import(DIR + "identity.js");
const C = await import(DIR + "chain.js");
const K = await import(DIR + "cosign.js");
const R = await import(DIR + "rules.js");
const G = await import(DIR + "pending.js");

const SENTENCE = "Your validator prepared something other than what you asked for. Nothing was signed.";
const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const W3 = "0x3c9e0000000000000000000000000000000071d4";
const OUT = "0x2e7d000000000000000000000000000000004c19";
const NEW = "0x6c2a0000000000000000000000000000000019e7";
const P = "0x" + "a1c4".repeat(16);
const T = "0x" + "b7e2".repeat(16);
const NOW = 1797000000000;
// this computer's clock, the node's time too (wallet-api.js reads Date.now)
Date.now = () => NOW;
const SIG = "0x" + "11".repeat(32) + "22".repeat(32) + "1b";
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };
const hex = (v, bytes) => BigInt(v).toString(16).padStart(bytes * 2, "0");

// ---------------------------------------------------------------- the node
// The node's draft, its small integers as decimal strings (a form the
// chain's types take and not the page's own), so what the wallet is handed
// tells whose copy it is.
const SMALL = (t) => /^uint(8|16|32)$/.test(t);
const unsignedOf = (hd) => "0x" + "4001" + "0001" + NET.slice(2) + hex(hd.ruleVersion, 4) + hd.principal.slice(2) + hex(hd.keyType, 1) + hd.keyId.slice(2) + "00" + hex(hd.nonceLane, 4) + hex(hd.nonce, 8) + hex(hd.notBefore, 8) + hex(hd.expiresAt, 8) + "ab".repeat(120);
function draftOf(req, o = {}) {
  const spec = C.TX_TYPES[req.opType];
  const now = o.now ?? NOW;
  const header = { ruleVersion: "9", principal: req.principal || Z, keyType: "1", keyId: C.addressWord(req.signer), authRef: Z, nonceLane: String(req.nonceLane ?? 0), nonce: String(req.nonce ?? 4), notBefore: String(now - 60000), expiresAt: String(now + Number(req.validForMs || 3600000)), ethRefNumber: "0", ethRefHash: Z, feeMode: "3", sponsorRef: Z, maxFee: o.maxFee || "640000000000000000", maxWork: "180000", tipPerRU: "0", ...(o.header || {}) };
  const body = Object.fromEntries(spec.body.map(([n, t]) => [n, /^u?int\d+$/.test(t) ? String((req.body || {})[n] ?? 0) : t === "string" ? String((req.body || {})[n] ?? "") : String((req.body || {})[n] ?? "").toLowerCase()]));
  Object.assign(body, o.body || {});
  const types = { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], [spec.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${spec.primary}Body` }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), [`${spec.primary}Body`]: spec.body.map(([name, type]) => ({ name, type })) };
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
  return { txId: C.eip712Digest(typedData), opName: req.opType, typedData, unsigned: unsignedOf(header), fee: { maxWork: "180000", worst: "284000000000000000", maxFee: header.maxFee }, feePayer: { kind: "identity", account: req.principal } };
}
let sent = [];
let reply = {};
globalThis.fetch = async (path, o = {}) => {
  const body = o.body ? JSON.parse(o.body) : null;
  sent.push([path, body]);
  const r = reply[path];
  const [status, out] = r ? r(body) : [404, { read: {}, error: { code: "not_found", message: "none" } }];
  return { ok: status < 400, status, json: async () => out };
};
const drafts = () => sent.filter(([p]) => p.endsWith("/draft")).map(([, b]) => b);
const submits = () => sent.filter(([p]) => p.endsWith("/submit"));
function serve(make = (b) => draftOf(b)) {
  sent = [];
  reply = {
    "/api/v1/chain/id/draft": (b) => [200, { read: {}, data: make(b) }],
    "/api/v1/chain/id/submit": (b) => [200, { read: {}, data: { txId: "0x" + "7e".repeat(32), accepted: true } }],
  };
}

// ---------------------------------------------------------------- the screen: Give REP
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const CHAIN = { state: "live", rule_version: 9, network_id: NET, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true }, fees: { base: BASE_FEES } };
const OPS = { ruleVersion: 9, currencyAsset: "0x" + "80".repeat(32), rejoinWaitMs: 86400000, ops: ["BALANCE_TRANSFER", "IDENTITY_CREATE", "HANDLE_CLAIM", "IDENTITY_JOIN", "IDENTITY_REMOVE", "DELEGATION_SET", "DELEGATION_REVOKE", "RATING_SET"].map((name) => ({ name })) };
const MB = { import: { fileHash: "0x" + "4f".repeat(32), count: 4096, next: 4096, startMs: NOW - 3600000, doneHeight: 900, completed: true } };
const ID = (o = {}) => ({ principalId: P, kind: "person", status: "active", handle: "sample_holder", anchor: ME, primary: W2, primarySource: "anchor", wallets: [ME, W2, W3], rep: { total: "12400", raters: 18 }, nic: { total: "-20", raters: 1 }, level: { level: 42, raw: "362400", rep: "12400", tdh: "350000", tdhDay: 20777 }, ...o });
const TID = { principalId: T, kind: "person", status: "active", handle: "sample_other", anchor: OUT, primary: OUT, primarySource: "anchor", wallets: [OUT], rep: { total: "900", raters: 3 }, nic: { total: "0", raters: 0 }, level: { level: 12, raw: "60900", rep: "900", tdh: "60000", tdhDay: 20777 }, mergedInto: null };
const SAMPLE = X.categoryId("Sample");
const known = (o) => Object.fromEntries(Object.entries(o).map(([k, value]) => [k, { at: NOW, value }]));
const ASK = () => known({ "t:handle:sample_other": TID, [`rb:${P}:rep`]: X.bookOf([]), [`rb:${P}:nic`]: X.bookOf([]), [`tc:${T}`]: [] });
function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); return method === "eth_requestAccounts" ? [w.account] : SIG; } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
const signedTyped = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4").map(([, p]) => JSON.parse(p[1]));
function state(o = {}) {
  const w = o.wallet || wallet(o.account || ME);
  const S = { idPreMs: 0, path: o.path || X.RATE_PATH, session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: ME }, awards: { account: ME }, now: () => (NOW + (o.nodeAhead || 0)) / 1000,
    idv: { ops: OPS, membership: MB, mine: ID(), mineFor: ME, balance: { available: "3200000000000000000" }, tx: {} },
    idf: { wallet: w, account: o.account || ME, phase: "idle", msg: null, req: 0, form: o.form || { who: "sample_other", cat: "Sample", value: "40" }, target: null, hold: null, ask: ASK() } };
  return S;
}
const actions = () => { const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} }; return A; };
const view = (S, A = actions()) => X.identityPage(S, A);
async function sign(S, A = actions()) {
  view(S, A);
  await settle();
  const b = all(view(S, A).main, "button").find((x) => textOf(x).includes("Sign with MetaMask") && !x.hasAttribute("disabled"));
  assert.ok(b, "Sign is on");
  b.click();
  await settle();
  return A;
}
function details(S) {
  const d = all(view(S).main, "details").find((x) => /^Details/.test(textOf(all(x, "summary")[0] || x)));
  return d ? textOf(d).replace(/^Details\s*/, "") : null;
}
function fresh() { store.clear(); tab.clear(); }

test("the change asked for is signed over the page's own typed data", async () => {
  fresh();
  let made = null;
  serve((b) => (made = draftOf(b)));
  const S = state();
  await sign(S);
  const signed = signedTyped(S.idf.wallet);
  assert.equal(signed.length, 1, "one signature");
  assert.equal(typeof signed[0].message.header.nonceLane, "number", "the wallet is handed the page's typed data, not the node's");
  assert.equal(typeof signed[0].message.body.matter, "number");
  assert.equal(C.eip712Digest(signed[0]), made.txId, "the same change, by its digest");
  assert.equal(submits().length, 1);
  assert.equal(submits()[0][1].unsigned, made.unsigned);
});

test("a draft the node changed never reaches the wallet: one sentence, the reason under Details", async () => {
  for (const [what, o] of [
    ["another value", { body: { value: "4000" } }],
    ["another line", { header: { nonceLane: "1" } }],
    ["a tip", { header: { tipPerRU: "1" } }],
    ["a later rule version", { header: { ruleVersion: "10" } }],
    ["a window far longer than asked", { header: { expiresAt: String(NOW + 20 * 3600000) } }],
  ]) {
    fresh();
    serve((b) => draftOf(b, o));
    const S = state();
    await sign(S);
    assert.equal(signedTyped(S.idf.wallet).length, 0, `${what}: the wallet was never asked`);
    assert.equal(submits().length, 0, what);
    assert.equal(S.idf.msg, SENTENCE, what);
    assert.ok(details(S), `${what}: the reason under Details`);
  }
});

test("a fee limit far above the chain's fees is refused, even when the node showed it", async () => {
  fresh();
  // the background draft and Sign's draft both say 5.00
  serve((b) => draftOf(b, { maxFee: "5000000000000000000" }));
  const S = state();
  S.idv.balance = { available: "9000000000000000000" };
  await sign(S);
  assert.equal(signedTyped(S.idf.wallet).length, 0, "the wallet was never asked");
  assert.equal(S.idf.msg, SENTENCE);
});

test("a node an hour ahead of this computer gets nothing signed, in the clock's own words", async () => {
  fresh();
  serve((b) => draftOf(b, { now: NOW + 3600000 }));
  const S = state({ nodeAhead: 3600000 });
  await sign(S);
  assert.equal(signedTyped(S.idf.wallet).length, 0, "the wallet was never asked");
  assert.match(S.idf.msg, /^This computer's clock is about 60 minutes off from your validator's\. Set this computer's time, then try again\.$/);
});

test("a draft on the number a signing request this browser keeps unsent holds waits, and nothing is signed", async () => {
  fresh();
  // a request of this identity's, first signed here and waiting for its
  // other signers, on number 4 in (P, ME, 0)
  const hd = { ruleVersion: 9, principal: P, keyType: 1, keyId: C.addressWord(ME), nonceLane: 0, nonce: 4, notBefore: NOW - 60000, expiresAt: NOW + 3600000 };
  K.keepRequest("0x" + "6b".repeat(32), { unsigned: unsignedOf(hd), sigs: [SIG], until: NOW + 3600000, at: NOW, what: "Change this identity's signing rules." });
  serve((b) => draftOf(b));
  const S = state();
  await sign(S);
  assert.equal(signedTyped(S.idf.wallet).length, 0, "the wallet was never asked");
  assert.equal(submits().length, 0);
  assert.match(S.idf.msg, /^A signing request in this browser hasn't gone through yet: Change this identity's signing rules\. A second change now wouldn't go through\./);
});

// ---------------------------------------------------------------- a join's second signature
test("a join's second signature: the held draft checked whole again; one held before the check was kept is never signed", async () => {
  fresh();
  // a held join from an earlier release: its first signature, no record of the check
  const req = { opType: "IDENTITY_JOIN", principal: P, signer: ME, body: { wallet: NEW }, validForMs: 23 * 3600000 };
  const d = draftOf(req);
  const old = { txId: d.txId, principal: P, signer: ME, joining: NEW, next: NEW, sigRole: 0, unsigned: d.unsigned, typedData: d.typedData, sig: SIG, until: NOW + 23 * 3600000, feePayer: d.feePayer };
  const S = state({ path: "/identity/wallets/add" });
  X.holdJoin(S, old);
  const w = wallet(NEW);
  S.idf.wallet = w;
  serve();
  const b = all(view(S).main, "button").find((x) => /Sign with/.test(textOf(x)) && !x.hasAttribute("disabled"));
  assert.ok(b, "the second signature's button");
  b.click();
  await settle();
  assert.equal(signedTyped(w).length, 0, "never signed");
  assert.equal(submits().length, 0);
  assert.equal(S.idf.msg, "This was started before an update, so it can't be signed now. Start over.");
});

// ---------------------------------------------------------------- a number asked for
test("a change asked at a number another press in this window holds waits, and nothing is signed", async () => {
  fresh();
  serve((b) => draftOf(b));
  const S = state();
  S.idf.shownMost = "640000000000000000";
  // another press in this window, at the wallet, holds number 7 in (P, ME, 0)
  const other = { req: 1 };
  R.holdNumber(S, G.nonceSpace({ principal: P, signer: ME }), "7", { token: {}, F: other, req: 1 });
  const spec = { op: "DELEGATION_REVOKE", principal: P, signer: ME, nonce: "7", nonceLane: 0, body: { scope: 1, holder: P, collection: "0x" + "0".repeat(24) + "ffffffffffffffff", delegate: OUT, useCase: 998, allTokens: 1, tokenId: Z } };
  await X.startChange(S, { rerender() {}, go() {}, flash() {} }, null, { ready: true, spec: () => spec });
  await settle();
  assert.equal(drafts().length, 0, "nothing drafted while that press holds a number here");
  assert.equal(signedTyped(S.idf.wallet).length, 0, "the wallet was never asked");
  assert.equal(submits().length, 0);
  assert.equal(S.idf.msg, "Another change from this wallet is waiting for its signature in this window. Sign or cancel it first: a second change now wouldn't go through.");
  // once that press is done, the same number is signed
  other.req = 2;
  S.idf.msg = null;
  await X.startChange(S, { rerender() {}, go() {}, flash() {} }, null, { ready: true, spec: () => spec });
  await settle();
  assert.equal(drafts().at(-1).nonce, "7", "it asked for its number");
  assert.equal(signedTyped(S.idf.wallet).length, 1);
  assert.equal(signedTyped(S.idf.wallet)[0].message.header.nonce, "7");
});

// ---------------------------------------------------------------- the change followed
test("a sent change is followed and kept by the ID the page computed, never one the node answers", async () => {
  fresh();
  let made = null;
  serve((b) => (made = draftOf(b)));
  // the node answers its submit with another change's ID
  reply["/api/v1/chain/id/submit"] = () => [200, { read: {}, data: { txId: "0x" + "7e".repeat(32), accepted: true } }];
  const S = state();
  const A = await sign(S);
  const id = made.txId.toLowerCase();
  assert.equal(A.went, `/identity/tx/${id}`);
  const kept = JSON.parse(tab.getItem("validator.identity.sent"));
  assert.ok(kept[id], "kept under its own ID");
  assert.equal(kept["0x" + "7e".repeat(32)], undefined, "never the node's");
  assert.equal(String(kept[id].nonce), "4", "with its number");
});
