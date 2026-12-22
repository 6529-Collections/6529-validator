// Release 0.31.2, the whole draft check on Send (assets/send.js). Both of Send's
// draft routes go through the one whole draft check before any wallet sees
// the transfer, and the wallet signs only the typed data the page built and
// checked itself, never the node's copy:
//   - this validator's own wallet: POST /api/v1/transfers/draft, sent as
//     { draft_id, signature };
//   - another wallet of the identity: POST /api/v1/chain/id/draft.
// A draft that isn't the transfer asked for (its body, its line, its fee
// limit, its window or the node's clock) is refused with one sentence, the
// reason under Details, and nothing is signed. Several transfers from one
// wallet and line never share a number: a draft on the number of this
// browser's own transfer still on its way is refused unless it names that
// transfer as the one it takes the place of, and a number this browser saw
// used is refused as stale. Every wallet, address and figure is made up.
//
//   node --test crates/node-ui/tools/checksend312.test.mjs
//
// CHECK_ASSETS=<an assets folder> runs these against another release's pages
// (the must-fails).

import { test } from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const { store, tab } = installDom();
const DIR = process.env.CHECK_ASSETS ? pathToFileURL(process.env.CHECK_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const SD = await import(DIR + "send.js");
const C = await import(DIR + "chain.js");
const K = await import(DIR + "cosign.js");
const G = await import(DIR + "pending.js");

const SENTENCE = "Your validator prepared something other than what you asked for. Nothing was signed.";
const E = 10n ** 18n;
const NET = "0x" + "4e".repeat(32);
const ASSET = "0x" + "80".repeat(32);
const Z = "0x" + "0".repeat(64);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const W3 = "0x3c9e0000000000000000000000000000000071d4";
const TO = "0x91c2000000000000000000000000000000004b2e";
const P = "0x" + "a1c4".repeat(16);
const SIG = "0x" + "11".repeat(32) + "22".repeat(32) + "1b";
const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };
const hex = (v, bytes) => BigInt(v).toString(16).padStart(bytes * 2, "0");

// The chain's base fees (GET /chain fees.base): a transfer's most, 0.568,
// sits well inside what they allow for its work and size.
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const chain = (o = {}) => ({ state: "live", reason: null, rule_version: 9, network_id: NET, registry_domain: "0x" + "ab".repeat(32), head: { height: 4710, slot: 4721, time: Date.now() }, currency: { symbol: "$fake6529", asset_id: ASSET, decimals: 18, test: true }, switch: null, rules: { vest_divisor: 91, vest_dust: E.toString() }, fees: { base: BASE_FEES, transfer_estimate: "284000000000000000", transfer_most: "568000000000000000", transfer_max_work: 185300 }, ...o });

// ---------------------------------------------------------------- the node
// A transfer's typed data as this fake node writes it: its small integers
// as decimal strings (a form the chain's types take, and not the page's
// own), so what the wallet is handed tells whose copy it is.
function typedOf(from, body, o = {}) {
  const now = o.now ?? Date.now();
  const header = { ruleVersion: "9", principal: Z, keyType: "1", keyId: C.addressWord(from), authRef: Z, nonceLane: "0", nonce: String(o.nonce ?? 3), notBefore: String(now - 60000), expiresAt: String(now + 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: "3", sponsorRef: Z, maxFee: o.maxFee || "568000000000000000", maxWork: o.maxWork || "143200", tipPerRU: "0", ...(o.header || {}) };
  const t = {
    domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: "BalanceTransfer",
    types: { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], BalanceTransfer: [{ name: "header", type: "TxHeader" }, { name: "body", type: "BalanceTransferBody" }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), BalanceTransferBody: C.TRANSFER_BODY.map(([name, type]) => ({ name, type })) },
    message: { header, body: { assetId: ASSET, amount: String(body.amount), recipientKind: "2", recipient: C.addressWord(body.to), memo: Z, ...(o.body || {}) } },
  };
  return t;
}
// chain-tx Envelope::unsigned_bytes up to the header's expiresAt, then
// bytes of the rest (rules.js headerOfUnsigned reads the header back)
const unsignedOf = (hd) => "0x" + "4001" + "0001" + NET.slice(2) + hex(hd.ruleVersion, 4) + hd.principal.slice(2) + hex(hd.keyType, 1) + hd.keyId.slice(2) + "00" + hex(hd.nonceLane, 4) + hex(hd.nonce, 8) + hex(hd.notBefore, 8) + hex(hd.expiresAt, 8) + "ab".repeat(120);
// POST /transfers/draft: this validator's own wallet. No unsigned bytes,
// as chain-api send.rs gives it.
function ownDraft(amount, o = {}) {
  const t = typedOf(ME, { amount, to: o.to || TO }, o);
  const id = C.eip712Digest(t);
  return { draft_id: `d-${id.slice(2, 18)}`, typed_data: t, tx_id: id, fee: { estimate: "284000000000000000", most: t.message.header.maxFee }, expires: Number(t.message.header.expiresAt), ...(o.extra || {}) };
}
// POST /chain/id/draft: another wallet of the identity.
function idDraft(req, o = {}) {
  const t = typedOf(req.signer, { amount: req.body.amount, to: "0x" + req.body.recipient.slice(-40) }, { maxFee: "600000000000000000", maxWork: "190000", nonce: req.nonce ?? 4, ...o });
  return { txId: C.eip712Digest(t), opName: "BALANCE_TRANSFER", typedData: t, unsigned: unsignedOf(t.message.header), fee: { maxFee: t.message.header.maxFee, maxWork: t.message.header.maxWork, worst: "284000000000000000" }, feePayer: { kind: "wallet", account: req.signer } };
}
let sent = [];
let routes = {};
globalThis.fetch = async (path, opts = {}) => {
  const body = opts.body ? JSON.parse(opts.body) : null;
  sent.push([path, body]);
  const key = path.replace(/0x[0-9a-fA-F]{40,64}/g, "<a>").replace(/\?.*$/, "");
  const r = routes[path] || routes[key];
  const [status, out] = r ? r(body) : [404, { error: { code: "not_found", message: "none" } }];
  return { ok: status < 400, status, json: async () => out };
};
const posted = (p) => sent.filter(([x]) => x === p).map(([, b]) => b);

function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); return method === "eth_requestAccounts" ? [w.account] : SIG; } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
const signedTyped = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4").map(([, p]) => JSON.parse(p[1]));
const known = (o) => Object.fromEntries(Object.entries(o).map(([k, value]) => [k, { at: Date.now(), value }]));
const ID = { principalId: P, kind: "person", status: "active", handle: "sample_holder", anchor: ME, primary: ME, primarySource: "anchor", wallets: [ME, W2, W3] };
const MINE = (most = "600000000000000000") => known({ [`id:${ME}`]: ID, [`bal:${W2}`]: (7n * E).toString(), [`bal:${W3}`]: "0", [`pr:${W2}:${TO}`]: { maxFee: most, maxWork: "190000" } });
function state(o = {}) {
  const S = { session: { admin: true, mode: "node", network: "devnet" }, chain: chain(o.chain), awards: { account: ME, kind: "address", role: "signer", spendable: (21620n * E).toString(), vesting: "0" }, idv: { tx: {} },
    send: { wallet: o.wallet || wallet(o.account || ME), account: o.account || ME, phase: "idle", to: o.to || TO, amt: o.amt || "10", addr: {}, msg: null, req: 0, mostSeen: null, checked: null, from: null, look: o.look || {} } };
  if (o.nodeAhead) S.now = () => (Date.now() + o.nodeAhead) / 1000;
  return S;
}
const actions = () => { const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} }; return A; };
function press(S, A = actions()) {
  const b = all(SD.sendPage(S, A, null).main, "button").find((x) => /Sign in MetaMask/.test(textOf(x)) && !x.hasAttribute("disabled"));
  assert.ok(b, "Sign is on");
  b.click();
  return A;
}
function fresh() { store.clear(); tab.clear(); sent = []; routes = {}; }
// The words under the message: the reason, folded under Details.
function details(S) {
  const page = SD.sendPage(S, actions(), null).main;
  const d = all(page, "details").find((x) => /^Details/.test(textOf(all(x, "summary")[0] || x)));
  return d ? textOf(d).replace(/^Details\s*/, "") : null;
}
const ownSpace = G.nonceSpace({ principal: null, signer: ME, lane: 0 });

// ---------------------------------------------------------------- this validator's own wallet
test("own wallet: the transfer asked for is signed over the page's own typed data, and its number is kept", async () => {
  fresh();
  const d = ownDraft((10n * E).toString());
  routes = { "/api/v1/transfers/draft": () => [200, d], "/api/v1/transfers": () => [200, { id: d.tx_id }] };
  const w = wallet(ME);
  const S = state({ wallet: w });
  const A = press(S);
  await settle();
  const signed = signedTyped(w);
  assert.equal(signed.length, 1, "one signature");
  // the page's own copy: its small integers as numbers, the node's as strings
  assert.equal(typeof signed[0].message.header.feeMode, "number", "the wallet is handed the page's typed data, not the node's");
  assert.equal(typeof signed[0].message.body.recipientKind, "number");
  assert.equal(C.eip712Digest(signed[0]), d.tx_id, "the same transfer, by its digest");
  assert.deepEqual(posted("/api/v1/transfers")[0], { draft_id: d.draft_id, signature: SIG });
  assert.equal(A.went, `/awards/send/${d.tx_id}`);
  const rec = G.pendingSent(S).find(([id]) => id === d.tx_id.toLowerCase());
  assert.ok(rec, "the send is kept while it is on its way");
  assert.equal(rec[1].space, ownSpace);
  assert.equal(String(rec[1].nonce), "3", "with its number");
});

test("own wallet: a draft the node changed never reaches the wallet, in one sentence with the reason under Details", async () => {
  fresh();
  for (const [what, o] of [
    ["another recipient", { to: W3 }],
    ["another amount", { body: { amount: (11n * E).toString() } }],
    ["another line", { header: { nonceLane: "1" } }],
    ["a tip", { header: { tipPerRU: "1" } }],
    ["another fee payer", { header: { feeMode: "1" } }],
  ]) {
    sent = [];
    const d = ownDraft((10n * E).toString(), o);
    routes = { "/api/v1/transfers/draft": () => [200, d], "/api/v1/transfers": () => [200, { id: d.tx_id }] };
    const w = wallet(ME);
    const S = state({ wallet: w });
    press(S);
    await settle();
    assert.equal(signedTyped(w).length, 0, `${what}: the wallet was never asked`);
    assert.equal(posted("/api/v1/transfers").length, 0, `${what}: nothing sent`);
    assert.equal(S.send.msg, SENTENCE, what);
    assert.ok(details(S), `${what}: the reason under Details`);
  }
});

test("own wallet: a fee limit far above the chain's fees is refused even inside what the node said the most was", async () => {
  fresh();
  // the node says its most is 6.00 and drafts a limit of 5.00: under what it
  // showed, far over what the chain's base fees allow for a transfer
  const d = ownDraft((10n * E).toString(), { maxFee: (5n * E).toString() });
  routes = { "/api/v1/transfers/draft": () => [200, d], "/api/v1/transfers": () => [200, { id: d.tx_id }] };
  const w = wallet(ME);
  const S = state({ wallet: w, chain: { fees: { base: BASE_FEES, transfer_estimate: "284000000000000000", transfer_most: (6n * E).toString(), transfer_max_work: 185300 } } });
  press(S);
  await settle();
  assert.equal(signedTyped(w).length, 0, "the wallet was never asked");
  assert.equal(S.send.msg, SENTENCE);
});

test("own wallet: a node whose clock is an hour ahead of this computer's gets nothing signed, in the clock's own words", async () => {
  fresh();
  const ahead = 3600000;
  const d = ownDraft((10n * E).toString(), { now: Date.now() + ahead });
  routes = { "/api/v1/transfers/draft": () => [200, d], "/api/v1/transfers": () => [200, { id: d.tx_id }] };
  const w = wallet(ME);
  const S = state({ wallet: w, nodeAhead: ahead });
  press(S);
  await settle();
  assert.equal(signedTyped(w).length, 0, "the wallet was never asked");
  assert.match(String(S.send.msg), /^This computer's clock is about 60 minutes off from your validator's\. Set this computer's time, then try again\.$/, "the clock's own words, not the mismatch sentence");
});

test("own wallet: a second transfer on the number of the first, still on its way, is refused", async () => {
  fresh();
  const first = ownDraft((10n * E).toString());
  routes = { "/api/v1/transfers/draft": () => [200, first], "/api/v1/transfers": () => [200, { id: first.tx_id }] };
  const w = wallet(ME);
  const S = state({ wallet: w });
  press(S);
  await settle();
  assert.equal(signedTyped(w).length, 1, "the first is signed");
  // the node drafts the second on the same number, naming nothing
  const second = ownDraft((4n * E).toString());
  routes = { "/api/v1/transfers/draft": () => [200, second], "/api/v1/transfers": () => [200, { id: second.tx_id }] };
  Object.assign(S.send, { to: TO, amt: "4", msg: null });
  press(S);
  await settle();
  assert.equal(signedTyped(w).length, 1, "the second never reached the wallet");
  assert.equal(posted("/api/v1/transfers").length, 1, "only the first was sent");
  assert.equal(S.send.msg, SENTENCE);
  // on the next number it goes
  const next = ownDraft((4n * E).toString(), { nonce: 4 });
  routes = { "/api/v1/transfers/draft": () => [200, next], "/api/v1/transfers": () => [200, { id: next.tx_id }] };
  S.send.msg = null;
  press(S);
  await settle();
  assert.equal(signedTyped(w).length, 2, "the next number is signed");
});

test("own wallet: taking the place of an earlier transfer only as this browser's own, in its namespace, on its number", async () => {
  fresh();
  const first = ownDraft((10n * E).toString());
  routes = { "/api/v1/transfers/draft": () => [200, first], "/api/v1/transfers": () => [200, { id: first.tx_id }] };
  const w = wallet(ME);
  const S = state({ wallet: w });
  press(S);
  await settle();
  const named = (id, amt = "10000000000000000000") => ({ replaces: { tx_id: id, to: TO, amount: amt } });
  // a transfer this browser never sent, named on the first one's number
  const stranger = ownDraft((4n * E).toString(), { extra: named("0x" + "9d".repeat(32)) });
  routes = { "/api/v1/transfers/draft": () => [200, stranger], "/api/v1/transfers": () => [200, { id: stranger.tx_id }] };
  Object.assign(S.send, { amt: "4", msg: null });
  press(S);
  await settle();
  assert.equal(S.send.msg, SENTENCE, "a transfer named that this browser didn't send");
  assert.equal(S.send.replacing || null, null, "no notice to sign past");
  // the first one named, on another number
  const moved = ownDraft((4n * E).toString(), { nonce: 7, extra: named(first.tx_id) });
  routes = { "/api/v1/transfers/draft": () => [200, moved], "/api/v1/transfers": () => [200, { id: moved.tx_id }] };
  S.send.msg = null;
  press(S);
  await settle();
  assert.equal(S.send.msg, SENTENCE, "named, but on another number than its own");
  assert.equal(signedTyped(w).length, 1, "neither reached the wallet");
  // the first one named, on its own number: the notice, then signed
  const honest = ownDraft((4n * E).toString(), { extra: named(first.tx_id) });
  routes = { "/api/v1/transfers/draft": () => [200, honest], "/api/v1/transfers": () => [200, { id: honest.tx_id }] };
  S.send.msg = null;
  press(S);
  await settle();
  assert.ok(S.send.replacing, "the notice shows first");
  assert.match(textOf(SD.sendPage(S, actions(), null).main), /This transfer takes the place of an earlier one\./);
  const b = all(SD.sendPage(S, actions(), null).main, "button").find((x) => /Sign in MetaMask/.test(textOf(x)) && !x.hasAttribute("disabled"));
  b.click();
  await settle();
  assert.equal(signedTyped(w).length, 2, "signed past the notice");
});

test("own wallet: a transfer named in place of one this browser has no record of, on a number nothing here holds, waits in plain words, and nothing is signed", async () => {
  fresh();
  // another browser of this wallet sent a transfer the node let go; this
  // browser knows nothing of it, so it can't tell whether that one can
  // still go out on its number
  const elsewhere = ownDraft((4n * E).toString(), { extra: { replaces: { tx_id: "0x" + "9d".repeat(32), to: TO, amount: "10000000000000000000" } } });
  routes = { "/api/v1/transfers/draft": () => [200, elsewhere], "/api/v1/transfers": () => [200, { id: elsewhere.tx_id }] };
  const w = wallet(ME);
  const S = state({ wallet: w });
  Object.assign(S.send, { amt: "4" });
  press(S);
  await settle();
  assert.equal(S.send.msg, "An earlier transfer from this wallet, sent from another browser, holds this number. Send this one from that browser, or once that transfer can no longer go out, within the hour.");
  assert.equal(S.send.replacing || null, null, "no notice to sign past");
  assert.equal(signedTyped(w).length, 0, "nothing signed");
  assert.ok(!sent.some(([p]) => p === "/api/v1/transfers"), "nothing sent");
});

test("own wallet: the same transfer named on another number licenses no number held by a transfer on its way", async () => {
  fresh();
  const first = ownDraft((10n * E).toString());
  routes = { "/api/v1/transfers/draft": () => [200, first], "/api/v1/transfers": () => [200, { id: first.tx_id }] };
  const w = wallet(ME);
  const S = state({ wallet: w });
  press(S);
  await settle();
  // the node names the first as the same transfer (duplicate_of), on the
  // first one's own number
  const dup = ownDraft((10n * E).toString(), { extra: { duplicate_of: { tx_id: first.tx_id, to: TO, amount: (10n * E).toString() } } });
  routes = { "/api/v1/transfers/draft": () => [200, dup], "/api/v1/transfers": () => [200, { id: dup.tx_id }] };
  Object.assign(S.send, { amt: "10", msg: null });
  press(S);
  await settle();
  assert.equal(S.send.msg, SENTENCE);
  assert.equal(S.send.replacing || null, null, "no notice to sign past");
  assert.equal(signedTyped(w).length, 1, "only the first was signed");
});

test("own wallet: a change of this wallet at principal zero on its way, its number unknown here, makes Send wait", async () => {
  fresh();
  const d = ownDraft((10n * E).toString());
  routes = { "/api/v1/transfers/draft": () => [200, d], "/api/v1/transfers": () => [200, { id: d.tx_id }] };
  const w = wallet(ME);
  const S = state({ wallet: w });
  // a merge's Finish from this wallet, sent from the Identity page
  G.noteSent(S, "0x" + "7e".repeat(32), { op: "IDENTITY_MERGE_STEP", at: Date.now(), until: Date.now() + 3600000, space: ownSpace });
  press(S);
  await settle();
  assert.equal(signedTyped(w).length, 0, "the wallet was never asked");
  assert.equal(posted("/api/v1/transfers").length, 0);
  assert.match(S.send.msg, /still waiting for a block/);
});

test("own wallet: a number this browser saw used in a block is refused as stale", async () => {
  fresh();
  const S = state({ wallet: wallet(ME) });
  const used = "0x" + "5a".repeat(32);
  G.noteSent(S, used, { op: "SEND", at: Date.now() - 120000, until: Date.now() + 3000000, space: ownSpace, nonce: "5" });
  S.idv.tx[used] = { txId: used, status: "in_block", height: 4711 };
  for (const nonce of [5, 2]) {
    sent = [];
    const d = ownDraft((10n * E).toString(), { nonce });
    routes = { "/api/v1/transfers/draft": () => [200, d], "/api/v1/transfers": () => [200, { id: d.tx_id }] };
    S.send.msg = null;
    press(S);
    await settle();
    assert.equal(signedTyped(S.send.wallet).length, 0, `${nonce}: the wallet was never asked`);
    assert.equal(S.send.msg, SENTENCE, String(nonce));
  }
  const d = ownDraft((10n * E).toString(), { nonce: 6 });
  routes = { "/api/v1/transfers/draft": () => [200, d], "/api/v1/transfers": () => [200, { id: d.tx_id }] };
  S.send.msg = null;
  press(S);
  await settle();
  assert.equal(signedTyped(S.send.wallet).length, 1, "the next number goes");
});

// ---------------------------------------------------------------- another wallet of the identity
const idState = (o = {}) => state({ account: W2, amt: "1", look: MINE(o.most), ...o });
const idRoutes = (make = (b) => idDraft(b)) => ({ "/api/v1/chain/id/draft": (b) => [200, { read: {}, data: make(b) }], "/api/v1/chain/id/submit": (b) => [200, { read: {}, data: { txId: C.eip712Digest(idDraft({ signer: W2, body: { amount: "1", recipient: C.addressWord(TO) } }).typedData), accepted: true } }] });

test("another wallet: the transfer asked for is signed over the page's own typed data", async () => {
  fresh();
  let made = null;
  routes = idRoutes((b) => (made = idDraft(b)));
  const S = idState();
  const A = press(S);
  await settle();
  const signed = signedTyped(S.send.wallet);
  assert.equal(signed.length, 1);
  assert.equal(typeof signed[0].message.header.nonceLane, "number", "the page's own typed data");
  assert.equal(C.eip712Digest(signed[0]), made.txId);
  assert.deepEqual(posted("/api/v1/chain/id/submit")[0].unsigned, made.unsigned);
  assert.match(A.went, /^\/identity\/tx\/0x/);
});

test("another wallet: a draft the node changed never reaches the wallet, in one sentence", async () => {
  for (const [what, o] of [
    ["another recipient", { body: { recipient: C.addressWord(W3) } }],
    ["another line", { header: { nonceLane: "1" } }],
    ["an identity's principal", { header: { principal: P } }],
    ["a later rule version", { header: { ruleVersion: "10" } }],
  ]) {
    fresh();
    routes = idRoutes((b) => idDraft(b, o));
    const S = idState();
    press(S);
    await settle();
    assert.equal(signedTyped(S.send.wallet).length, 0, `${what}: the wallet was never asked`);
    assert.equal(posted("/api/v1/chain/id/submit").length, 0, what);
    assert.equal(S.send.msg, SENTENCE, what);
    assert.ok(details(S), `${what}: the reason under Details`);
  }
});

test("another wallet: a fee limit far above the chain's fees, or a node an hour ahead, gets nothing signed", async () => {
  fresh();
  routes = idRoutes((b) => idDraft(b, { maxFee: (5n * E).toString() }));
  const S = idState({ most: (6n * E).toString(), amt: "0.5" });
  press(S);
  await settle();
  assert.equal(signedTyped(S.send.wallet).length, 0, "fee: the wallet was never asked");
  assert.equal(S.send.msg, SENTENCE);
  fresh();
  const ahead = 3600000;
  routes = idRoutes((b) => idDraft(b, { now: Date.now() + ahead }));
  const S2 = idState({ nodeAhead: ahead });
  press(S2);
  await settle();
  assert.equal(signedTyped(S2.send.wallet).length, 0, "clock: the wallet was never asked");
  assert.match(String(S2.send.msg), /^This computer's clock is about 60 minutes off from your validator's\. Set this computer's time, then try again\.$/, "the clock's own words, not the mismatch sentence");
});

test("another wallet: a draft on the number a request this browser keeps unsent holds waits, and nothing is signed", async () => {
  fresh();
  const now = Date.now();
  // a signing request of W2's own (a wallet with signing rules of its
  // own), signed here and waiting for its other signer, on number 4
  const hd = { ruleVersion: 9, principal: Z, keyType: 1, keyId: C.addressWord(W2), nonceLane: 0, nonce: 4, notBefore: now - 60000, expiresAt: now + 3600000 };
  const kept = "0x" + "6b".repeat(32);
  K.keepRequest(kept, { unsigned: unsignedOf(hd), sigs: [SIG], until: now + 3600000, at: now, what: "Pay 2.00 $fake6529 to 0x3c9e…71d4." });
  routes = idRoutes((b) => idDraft(b, { nonce: 4 }));
  const S = idState();
  press(S);
  await settle();
  assert.equal(signedTyped(S.send.wallet).length, 0, "the wallet was never asked");
  assert.equal(posted("/api/v1/chain/id/submit").length, 0);
  assert.match(S.send.msg, /^A signing request in this browser hasn't gone through yet: Pay 2\.00 \$fake6529 to 0x3c9e…71d4\. A second change now wouldn't go through\./);
});

test("another wallet: a number this browser saw used in a block is refused as stale", async () => {
  fresh();
  const now = Date.now();
  // a change this tab sent from W2 on 4, read in a block since: the node
  // drafts on 4 again
  const S = idState();
  const landed = "0x" + "4c".repeat(32);
  G.noteSent(S, landed, { op: "SEND", at: now - 120000, until: now + 3000000, space: G.nonceSpace({ principal: null, signer: W2 }), nonce: "4" });
  S.idv.tx[landed] = { txId: landed, status: "in_block", height: 4711 };
  routes = idRoutes((b) => idDraft({ ...b, nonce: undefined }, { nonce: 4 }));
  press(S);
  await settle();
  assert.equal(signedTyped(S.send.wallet).length, 0, "the wallet was never asked");
  assert.equal(S.send.msg, SENTENCE);
});

test("another wallet: a sent transfer is followed and kept by the ID the page computed, never one the node answers", async () => {
  fresh();
  let made = null;
  routes = { "/api/v1/chain/id/draft": (b) => [200, { read: {}, data: (made = idDraft(b)) }], "/api/v1/chain/id/submit": () => [200, { read: {}, data: { txId: "0x" + "5e".repeat(32), accepted: true } }] };
  const S = idState();
  const A = press(S);
  await settle();
  const id = made.txId.toLowerCase();
  assert.equal(A.went, `/identity/tx/${id}`);
  const kept = JSON.parse(tab.getItem("validator.identity.sent"));
  assert.ok(kept[id], "kept under its own ID");
  assert.equal(kept["0x" + "5e".repeat(32)], undefined, "never the node's");
});
