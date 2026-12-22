// Release 0.31.2: the numbers (nonces) this browser's changes hold, one
// store for every tab (assets/pending.js). The chain takes a change's
// number from its namespace: its principal, entry 0's keyId and its line,
// or (account, 0, line) for a shared wallet. The node drafts the next
// number its head holds, which counts nothing still on its way, so two
// drafts before the first lands would share one number and at most one
// would land. The page gives each change its own:
// - changes sent and on their way: the next stacks after them;
// - a change holding a number unsent (a held merge or join, a request this
//   browser keeps for its other signers, a press at the wallet in any tab):
//   nothing more is signed in its namespace until it goes out or ends; a
//   request below the node's next number can't go out any more and stops
//   nothing;
// - a change in a block, done or failed there, used its number; one the
//   node no longer has two minutes after it was sent, or one past its time
//   on an answer taken 30 s or more after it, never did: its number is free,
//   and a change above it waits behind it until the next one takes it.
// The fake node gives every draft that asks for no number its head's next
// number, and takes an asked number as asked. Every identity, wallet and
// figure is made up.
//
//   node --test crates/node-ui/tools/nonces312.test.mjs
//
// NONCES_ASSETS=<an assets folder> runs these against another release's
// pages (the must-fails).

import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
const { store, tab } = installDom();
const DIR = process.env.NONCES_ASSETS ? pathToFileURL(process.env.NONCES_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const X = await import(DIR + "identity.js");
const C = await import(DIR + "chain.js");
const K = await import(DIR + "cosign.js");
const R = await import(DIR + "rules.js");
const G = await import(DIR + "pending.js");
const src = (f) => readFileSync(new URL(f, DIR), "utf8");

const NET = "0x" + "4e".repeat(32);
const NET2 = "0x" + "4f".repeat(32);
const Z = "0x" + "0".repeat(64);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const W3 = "0x3c9e0000000000000000000000000000000071d4";
const OUT = "0x2e7d000000000000000000000000000000004c19";
const P = "0x" + "a1c4".repeat(16);
const P2 = "0x" + "b2d5".repeat(16);
const T = "0x" + "b7e2".repeat(16);
const SH = "0x" + "5e".repeat(32);
const NOW = 1797000000000;
const HOUR = 3600000;
// this computer's clock, the node's time too (wallet-api.js reads Date.now)
Date.now = () => NOW;
const SIG = "0x" + "11".repeat(32) + "22".repeat(32) + "1b";
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };
const hex = (v, bytes) => BigInt(v).toString(16).padStart(bytes * 2, "0");

// ---------------------------------------------------------------- the node
const unsignedOf = (hd, net = NET) => "0x" + "4001" + "0001" + net.slice(2) + hex(hd.ruleVersion ?? 9, 4) + hd.principal.slice(2) + hex(hd.keyType ?? 1, 1) + hd.keyId.slice(2) + "00" + hex(hd.nonceLane ?? 0, 4) + hex(hd.nonce, 8) + hex(hd.notBefore ?? NOW - 60000, 8) + hex(hd.expiresAt ?? NOW + HOUR, 8) + "ab".repeat(120);
// `head`: the next number the head holds; `refuse`: its submit refuses
let node;
let sent = [];
function draftOf(req) {
  const spec = C.TX_TYPES[req.opType];
  const header = { ruleVersion: "9", principal: req.principal || Z, keyType: "1", keyId: C.addressWord(req.signer), authRef: Z, nonceLane: String(req.nonceLane ?? 0), nonce: String(req.nonce ?? node.head), notBefore: String(Date.now() - 60000), expiresAt: String(Date.now() + Number(req.validForMs || HOUR)), ethRefNumber: "0", ethRefHash: Z, feeMode: "3", sponsorRef: Z, maxFee: "640000000000000000", maxWork: "180000", tipPerRU: "0" };
  const body = Object.fromEntries(spec.body.map(([n, t]) => [n, /^u?int\d+$/.test(t) ? String((req.body || {})[n] ?? 0) : t === "string" ? String((req.body || {})[n] ?? "") : String((req.body || {})[n] ?? "").toLowerCase()]));
  const types = { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], [spec.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${spec.primary}Body` }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), [`${spec.primary}Body`]: spec.body.map(([name, type]) => ({ name, type })) };
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
  return { txId: C.eip712Digest(typedData), opName: req.opType, typedData, unsigned: unsignedOf(header), fee: { maxWork: "180000", worst: "284000000000000000", maxFee: header.maxFee }, feePayer: { kind: "identity", account: req.principal } };
}
function serve(o = {}) {
  sent = [];
  node = { head: 4, refuse: false, ...o };
  globalThis.fetch = async (path, opts = {}) => {
    const body = opts.body ? JSON.parse(opts.body) : null;
    sent.push([path, body]);
    const ok = (data) => ({ ok: true, status: 200, json: async () => ({ read: {}, data }) });
    if (path === "/api/v1/chain/id/draft") return ok(draftOf(body));
    if (path === "/api/v1/chain/id/submit") {
      if (node.refuse) return { ok: false, status: 422, json: async () => ({ read: {}, error: { code: "inadmissible", message: "0x2402 FEE_UNCOVERED: the payer can't cover it" } }) };
      return ok({ txId: "0x" + "7e".repeat(32), accepted: true });
    }
    return { ok: false, status: 404, json: async () => ({ read: {}, error: { code: "not_found", message: "none" } }) };
  };
}
const drafts = () => sent.filter(([p]) => p.endsWith("/draft")).map(([, b]) => b);
const submits = () => sent.filter(([p]) => p.endsWith("/submit"));

// ---------------------------------------------------------------- the screen: Give REP
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const CHAIN = { state: "live", rule_version: 9, network_id: NET, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true }, fees: { base: BASE_FEES } };
const OPS = { ruleVersion: 9, currencyAsset: "0x" + "80".repeat(32), rejoinWaitMs: 86400000, ops: ["BALANCE_TRANSFER", "IDENTITY_CREATE", "HANDLE_CLAIM", "IDENTITY_JOIN", "IDENTITY_REMOVE", "DELEGATION_SET", "DELEGATION_REVOKE", "RATING_SET"].map((name) => ({ name })) };
const MB = { import: { fileHash: "0x" + "4f".repeat(32), count: 4096, next: 4096, startMs: NOW - HOUR, doneHeight: 900, completed: true } };
const ID = { principalId: P, kind: "person", status: "active", handle: "sample_holder", anchor: ME, primary: W2, primarySource: "anchor", wallets: [ME, W2, W3], rep: { total: "12400", raters: 18 }, nic: { total: "-20", raters: 1 }, level: { level: 42, raw: "362400", rep: "12400", tdh: "350000", tdhDay: 20777 } };
const TID = { principalId: T, kind: "person", status: "active", handle: "sample_other", anchor: OUT, primary: OUT, primarySource: "anchor", wallets: [OUT], rep: { total: "900", raters: 3 }, nic: { total: "0", raters: 0 }, level: { level: 12, raw: "60900", rep: "900", tdh: "60000", tdhDay: 20777 }, mergedInto: null };
const known = (o) => Object.fromEntries(Object.entries(o).map(([k, value]) => [k, { at: Date.now(), value }]));
const ASK = () => known({ "t:handle:sample_other": TID, [`rb:${P}:rep`]: X.bookOf([]), [`rb:${P}:nic`]: X.bookOf([]), [`tc:${T}`]: [] });
function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); return method === "eth_requestAccounts" ? [w.account] : SIG; } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
const signedTyped = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4").map(([, p]) => JSON.parse(p[1]));
const signedNonces = (w) => signedTyped(w).map((t) => String(t.message.header.nonce));
const FORM = (value = "40") => ({ who: "sample_other", cat: "Sample", value });
// A tab of this browser on Give REP. `chain`: another network's.
function state(o = {}) {
  const w = o.wallet || wallet(ME);
  return { idPreMs: 0, path: X.RATE_PATH, session: { admin: true, mode: "node", network: "devnet" }, chain: o.chain || CHAIN, chainMe: { wallet: ME }, awards: { account: ME }, now: () => NOW / 1000,
    idv: { ops: OPS, membership: MB, mine: ID, mineFor: ME, balance: { available: "3200000000000000000" }, tx: {} },
    idf: { wallet: w, account: ME, phase: "idle", msg: null, req: 0, form: FORM(), target: null, hold: null, ask: ASK() } };
}
const actions = () => { const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} }; return A; };
const view = (S, A = actions()) => X.identityPage(S, A);
// Give REP again on the same tab, as after the last one went out (what
// each identity gives read again).
function again(S, value) { Object.assign(S.idf, { phase: "idle", msg: null, form: FORM(value), target: null, ask: ASK() }); S.path = X.RATE_PATH; }
// The page drawn, its fee shown, then Sign pressed. The drafts the press
// made (the background one that shows the fee isn't the press's).
async function sign(S, A = actions()) {
  view(S, A);
  await settle();
  const before = drafts().length;
  const b = all(view(S, A).main, "button").find((x) => textOf(x).includes("Sign with MetaMask") && !x.hasAttribute("disabled"));
  assert.ok(b, "Sign is on");
  b.click();
  await settle();
  return drafts().slice(before);
}
// The ID of the change the wallet last signed: the page follows and keeps it by that.
const lastId = (w) => C.eip712Digest(signedTyped(w).at(-1)).toLowerCase();
const space = (principal, signer, lane = 0, shared = false) => G.nonceSpace({ principal, signer, lane, shared });
const header = (principal, signer, nonce, lane = 0) => ({ principal: principal || Z, keyId: C.addressWord(signer), nonceLane: lane, nonce: String(nonce) });
const spec = (principal, signer, o = {}) => ({ op: "RATING_SET", principal, signer, ...o });

// each case its own browser: no tab, no store, no kept request of an earlier case
beforeEach(() => { store.clear(); tab.clear(); });

// ---------------------------------------------------------------- stacked
test("must fail without the tracker: changes from one wallet, the first still on its way, take 4, 5 and 6, each drafted at the number it signs", async () => {
  serve({ head: 4 });
  const S = state();
  await sign(S);
  again(S);
  const second = await sign(S);
  again(S);
  const third = await sign(S);
  assert.equal(S.idf.msg, null);
  assert.deepEqual(signedNonces(S.idf.wallet), ["4", "5", "6"], "one number each, in order");
  assert.equal(submits().length, 3, "all three sent");
  // the node drafts its head's 4 each time; the page asks for the next free one
  assert.deepEqual(second.map((b) => b.nonce ?? null), [null, "5"]);
  assert.deepEqual(third.map((b) => b.nonce ?? null), [null, "6"]);
  // each kept with its namespace and number, for every tab
  const v = JSON.parse(store.getItem(`${G.NONCES_KEY}.${NET}`));
  assert.deepEqual(Object.values(v.entries).filter((r) => r.kind === "sent").map((r) => [r.space, r.nonce]).sort(), [["4"], ["5"], ["6"]].map(([n]) => [space(P, ME), n]));
});

test("a change in a block, done or failed there, used its number: the next takes the node's next one, and a draft at a used one is refused", async () => {
  serve({ head: 4 });
  const S = state();
  await sign(S);
  const first = lastId(S.idf.wallet);
  // failed in its block: its number is used all the same
  S.idv.tx[first] = { txId: first, status: "failed", height: 4711, result: { name: "MERGE_RUNNING" } };
  node.head = 5;
  again(S);
  const made = await sign(S);
  assert.deepEqual(made.map((b) => b.nonce ?? null), [null], "drafted once, at the node's 5");
  assert.deepEqual(signedNonces(S.idf.wallet), ["4", "5"]);
  // a node that drafts at 4 again (a head behind, or a lie) gets nothing signed
  S.idv.tx[lastId(S.idf.wallet)] = { status: "in_block", height: 4712 };
  node.head = 4;
  again(S);
  await sign(S);
  assert.deepEqual(signedNonces(S.idf.wallet), ["4", "5"], "never signed");
  assert.equal(S.idf.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
});

test("a change refused before any block holds nothing: the next try takes its number again", async () => {
  serve({ head: 4, refuse: true });
  const S = state();
  await sign(S);
  assert.match(S.idf.msg || "", /can't pay the fee/);
  node.refuse = false;
  again(S);
  await sign(S);
  assert.deepEqual(signedNonces(S.idf.wallet), ["4", "4"]);
});

// ---------------------------------------------------------------- unsent
test("must fail when stacking above an unsent change: a held merge at 4 stops the next everyday change with its words, and nothing is drafted", async () => {
  serve({ head: 4 });
  const S = state();
  const d = draftOf({ opType: "IDENTITY_MERGE", principal: P, signer: ME, body: { from: T, keepHandle: 0 }, validForMs: HOUR });
  X.holdMerge(S, { txId: d.txId, principal: P, from: T, unsigned: d.unsigned, typedData: d.typedData, rows: [], sigs: {}, until: NOW + HOUR, names: { p: "sample_holder", q: "sample_other" } });
  const made = await sign(S);
  assert.deepEqual(made, [], "nothing drafted");
  assert.equal(signedTyped(S.idf.wallet).length, 0, "nothing signed");
  assert.match(S.idf.msg, /^Finish or cancel your waiting merge first; a second change now wouldn't go through\. If you do neither, it lapses after .+\.$/);
});

test("a held merge on line 0 stops nothing on another line: a recovery's line 8 is its own namespace", () => {
  serve({ head: 4 });
  const S = state();
  const d = draftOf({ opType: "IDENTITY_MERGE", principal: P, signer: ME, body: { from: T, keepHandle: 0 }, validForMs: HOUR });
  X.holdMerge(S, { txId: d.txId, principal: P, from: T, unsigned: d.unsigned, typedData: d.typedData, rows: [], sigs: {}, until: NOW + HOUR, names: { p: "sample_holder", q: "sample_other" } });
  assert.match(G.unsentWait(S, spec(P, ME)), /waiting merge/);
  assert.equal(G.unsentWait(S, spec(P, ME, { op: "RECOVERY_START", nonceLane: 8 })), null);
  assert.deepEqual(G.nextNonce(S, spec(P, ME, { op: "RECOVERY_START" }), header(P, ME, 2, 8)), { nonces: ["2"] });
  // the same wallet at principal zero, or for another identity: their own namespaces
  assert.equal(G.unsentWait(S, spec(null, ME)), null);
  assert.equal(G.unsentWait(S, spec(P2, ME)), null);
});

test("a request this browser keeps unsent, from another tab: the next change waits with its words and nothing is signed; once the node's next number passes it, it stops nothing", async () => {
  serve({ head: 4 });
  const S = state();
  // another tab's request (localStorage), signed once, at 4 in (P, ME, 0), whatever change it is
  K.keepRequest("0x" + "71".repeat(32), { unsigned: unsignedOf(header(P, ME, 4)), sigs: [SIG], until: NOW + HOUR, at: NOW, what: "Grant up to 100 of identity sample_holder's TDH as proxy TDH to identity 0xb7e2…b7e2, until Wed 30 Dec 2026.", principal: P });
  await sign(S);
  assert.equal(signedTyped(S.idf.wallet).length, 0, "nothing signed");
  assert.match(S.idf.msg, /^A signing request in this browser hasn't gone through yet: Grant up to 100 of identity sample_holder's TDH as proxy TDH to identity 0xb7e2…b7e2, until Wed 30 Dec 2026\. A second change now wouldn't go through\. Sign this one once that request is in a block, or after .+ if it never is\.$/);
  // its label is the one the page keeps for such a request: requestTitle of the request as the node describes it, with no names read, so the recipient shows by ID
  assert.equal(K.requestTitle({ opName: "PTDH_GRANT", principal: { id: P, kind: "identity", handle: "sample_holder" }, typedData: { message: { body: { endDay: "20817", grantees: [{ kind: "1", id: T }], amounts: ["100"] } } } }, { cur: "$fake6529" }), K.keptRequest("0x" + "71".repeat(32)).what);
  // one above the node's next number stops it too: nothing more is signed in its namespace
  store.clear();
  K.keepRequest("0x" + "72".repeat(32), { unsigned: unsignedOf(header(P, ME, 9)), sigs: [SIG], until: NOW + HOUR, at: NOW, what: null, principal: P });
  S.idf.msg = null;
  await sign(S);
  assert.equal(signedTyped(S.idf.wallet).length, 0);
  assert.match(S.idf.msg, /^A signing request in this browser hasn't gone through yet\./);
  // another change took 9 and more: the head's next is 10, the request can't go out, and stops nothing
  node.head = 10;
  S.idf.msg = null;
  await sign(S);
  assert.equal(S.idf.msg, null);
  assert.deepEqual(signedNonces(S.idf.wallet), ["10"]);
});

test("must fail without the live rule: a kept request stops changes only while it can go out: signed, inside its own window, at or above the node's next number", () => {
  const S = state();
  const hd = (o = {}) => ({ ...header(P, ME, 4), ...o });
  const keep = (id, o, rec = {}) => K.keepRequest("0x" + id.repeat(32), { unsigned: unsignedOf(hd(o)), sigs: [SIG], until: NOW + 23 * HOUR, at: NOW, what: null, principal: P, ...rec });
  // the same rule for the signing rules' screens (rules.js nextNonces) and Identity's
  const ask = (n = 4) => [R.nextNonces(S, spec(P, ME), header(P, ME, n)), G.nextNonce(S, spec(P, ME), header(P, ME, n))];
  const free = (n = 4) => assert.deepEqual(ask(n), [{ nonces: [String(n)] }, { nonces: [String(n)] }]);
  const stops = (n = 4) => { for (const r of ask(n)) assert.match(r.wait, /^A signing request in this browser hasn't gone through yet\./); };
  // a code pasted here that nobody here signed
  keep("b1", {}, { sigs: [] });
  free();
  // signed, starting in 300 days
  store.clear();
  keep("b2", { notBefore: NOW + 300 * 86400000, expiresAt: NOW + 300 * 86400000 + HOUR });
  free();
  // signed, its own window over though the record runs on
  store.clear();
  keep("b3", { notBefore: NOW - 2 * HOUR, expiresAt: NOW - 1 });
  free();
  // signed, in its window, but below the node's next number: another change used it
  store.clear();
  keep("b4", {});
  free(5);
  // signed, starting just under a minute from now, at the node's next number or above: it stops changes
  stops(4);
  store.clear();
  keep("b5", { nonce: 6, notBefore: NOW + 59000, expiresAt: NOW + 2 * HOUR });
  stops(4);
  // the request named as the cause, for the screen's choices
  assert.equal(G.nextNonce(S, spec(P, ME), header(P, ME, 4)).request, "0x" + "b5".repeat(32));
});

test("must fail without the safety rule: a lock, a stop, a recovery's start and the end of an Auto-approve take another free safety line rather than wait, and never share a number with a change held here unsent", () => {
  const S = state();
  const id = "0x" + "c1".repeat(32);
  K.keepRequest(id, { unsigned: unsignedOf(header(P, ME, 4, 9)), sigs: [SIG], until: NOW + HOUR, at: NOW, what: "Stop the waiting change.", principal: P });
  for (const op of ["WALLET_LOCK", "POLICY_CANCEL", "RECOVERY_START", "CAPABILITY_REVOKE"]) {
    const sp = spec(P, ME, { op, nonceLane: 9 });
    // its own line holds this browser's request at 4: the next free line
    assert.deepEqual(G.lineFor(S, sp), { lane: 10 }, op);
    // on that line itself it waits: two versions of 4 would both stall
    assert.match(G.nextNonce(S, sp, header(P, ME, 4, 9)).wait, /^A signing request in this browser hasn't gone through yet: Stop the waiting change\./, op);
    assert.match((G.unsentWait(S, sp) || "") + (G.heldNumberWait(S, sp, header(P, ME, 4, 9), {}) || ""), /hasn't gone through yet/, op);
  }
  // any other change keeps to its own line
  assert.deepEqual(G.lineFor(S, spec(P, ME, { op: "IDENTITY_REMOVE", nonceLane: 9 })), { lane: 9 });
  // a line with a change sent from here whose number isn't known is skipped too
  G.noteSent(S, "0x" + "c3".repeat(32), { op: "POLICY_CANCEL", at: NOW, until: NOW + HOUR, space: space(P, ME, 10) });
  assert.deepEqual(G.lineFor(S, spec(P, ME, { op: "POLICY_CANCEL", nonceLane: 9 })), { lane: 11 });
  // and a line with a link this browser handed on (a recovery's link to a contact)
  G.noteLink(S, "0x" + "c7".repeat(32), { space: space(P, ME, 11), nonce: "4", until: NOW + HOUR, what: "sample_other" });
  assert.deepEqual(G.lineFor(S, spec(P, ME, { op: "POLICY_CANCEL", nonceLane: 9 })), { lane: 12 });
  assert.match(G.nextNonce(S, spec(P, ME, { op: "POLICY_CANCEL", nonceLane: 11 }), header(P, ME, 4, 11)).wait, /^Your request to sample_other is still waiting\. Cancel it, or wait until it lapses after .+\.$/);
  // dropped (cancelled), its line is free again
  G.dropLink(S, "0x" + "c7".repeat(32));
  assert.deepEqual(G.lineFor(S, spec(P, ME, { op: "POLICY_CANCEL", nonceLane: 9 })), { lane: 11 });
  G.noteLink(S, "0x" + "c7".repeat(32), { space: space(P, ME, 11), nonce: "4", until: NOW + HOUR, what: "sample_other" });
  // one sent from here with its number holds nothing up: the next stacks after it on its own line
  G.noteSent(S, "0x" + "c4".repeat(32), { op: "RECOVERY_START", at: NOW, until: NOW + HOUR, space: space(P, ME, 8), nonce: "4" });
  assert.deepEqual(G.lineFor(S, spec(P, ME, { op: "RECOVERY_START", nonceLane: 8 })), { lane: 8 });
  assert.deepEqual(G.nextNonce(S, spec(P, ME, { op: "RECOVERY_START", nonceLane: 8 }), header(P, ME, 4, 8)), { nonces: ["5"] });
  // every safety line held: it waits, in the words of its own line's request
  for (const l of [8, 12, 13, 14, 15]) K.keepRequest("0x" + (0xe0 + l).toString(16).repeat(32), { unsigned: unsignedOf(header(P, ME, 4, l)), sigs: [SIG], until: NOW + HOUR, at: NOW, what: null, principal: P });
  const none = G.lineFor(S, spec(P, ME, { op: "POLICY_CANCEL", nonceLane: 9 }));
  assert.match(none.wait, /Stop the waiting change\./);
  assert.equal(none.request, id);
  // a wallet's own change (principal zero) moves only where the screen
  // knows the wallet's own rules, which the check reads on these lines
  K.keepRequest("0x" + "c5".repeat(32), { unsigned: unsignedOf(header(null, ME, 4, 9)), sigs: [SIG], until: NOW + HOUR, at: NOW, what: null, principal: null });
  assert.match(G.lineFor(S, { op: "WALLET_LOCK", principal: null, signer: ME, nonceLane: 9 }).wait, /hasn't gone through yet/);
  assert.deepEqual(G.lineFor(S, { op: "WALLET_LOCK", principal: null, signer: ME, nonceLane: 9, walletRules: null }), { lane: 10 });
  // the line the Wallet tab drafts its links on (8) is never taken as
  // another line while those links aren't noted here: a busy stop line,
  // every other line held, waits rather than move onto it; a recovery
  // still drafts there, its own line
  const W = state();
  for (const l of [9, 10, 11, 12, 13, 14, 15]) K.keepRequest("0x" + (0xd0 + l).toString(16).repeat(32), { unsigned: unsignedOf(header(P2, ME, 4, l)), sigs: [SIG], until: NOW + HOUR, at: NOW, what: null, principal: P2 });
  assert.match(G.lineFor(W, spec(P2, ME, { op: "POLICY_CANCEL", nonceLane: 9 })).wait, /hasn't gone through yet/);
  assert.deepEqual(G.lineFor(W, spec(P2, ME, { op: "RECOVERY_START", nonceLane: 8 })), { lane: 8 });
  // a request whose number a change read in a block here used can't go
  // through: its page and the list of requests say so, and no wallet is
  // asked to sign it
  const kept = K.keptRequest(id);
  assert.equal(G.requestDead(S, kept), false);
  G.noteSent(S, "0x" + "c6".repeat(32), { op: "POLICY_CANCEL", at: NOW, until: NOW + HOUR, space: space(P, ME, 9), nonce: "4" });
  S.idv.tx["0x" + "c6".repeat(32)] = { status: "in_block", height: 4711 };
  assert.equal(G.requestDead(S, kept), true);
  assert.equal(G.DEAD_WORDS, "This request can't go through any more: another change used its place.");
  assert.match(src("cosign.js"), /const dead = requestDead\(S, kept\);/);
  assert.match(src("cosign.js"), /supported && !dead \? actions\(/);
  assert.match(src("rules.js"), /requestDead\(S, r\) \? DEAD_WORDS/);
});

test("must fail without the choices: a wait for a kept request names it, and offers to finish signing it or discard it, in the same card; discarded, the next change goes", async () => {
  serve({ head: 4 });
  const S = state();
  const id = "0x" + "d1".repeat(32);
  K.keepRequest(id, { unsigned: unsignedOf(header(P, ME, 4)), sigs: [SIG], until: NOW + HOUR, at: NOW, what: "Grant up to 100 of identity sample_holder's TDH as proxy TDH to identity 0xb7e2…b7e2, until Wed 30 Dec 2026.", principal: P });
  const A = actions();
  await sign(S, A);
  assert.equal(signedTyped(S.idf.wallet).length, 0);
  assert.match(S.idf.msg, /^A signing request in this browser hasn't gone through yet: Grant up to 100 of identity sample_holder's TDH as proxy TDH to identity 0xb7e2…b7e2, until Wed 30 Dec 2026\. /);
  const card = all(view(S, A).main, "div").find((x) => /\bbad-card\b/.test(x.getAttribute("class") || "") && textOf(x).includes("Grant up to 100"));
  assert.ok(card, "the wait's card");
  const finish = all(card, "a").find((x) => textOf(x) === "Finish signing it");
  assert.ok(finish, "Finish signing it");
  assert.equal(finish.getAttribute("href"), `/transactions/sign/${id}`);
  // in the request page's own words for discarding, the same in both places
  assert.ok(textOf(card).includes(K.DISCARD_WORDS), textOf(card));
  assert.match(K.DISCARD_WORDS, /If someone still sends it after your next change, neither goes through until it runs out\./);
  const discard = all(card, "button").find((x) => textOf(x) === "Discard it");
  assert.ok(discard, "Discard it");
  discard.click();
  assert.equal(K.keptRequest(id), null, "forgotten in this browser");
  assert.equal(S.idf.msg, null);
  await sign(S, A);
  assert.equal(S.idf.msg, null);
  assert.deepEqual(signedNonces(S.idf.wallet), ["4"]);
  // another wait (not a kept request's) offers neither
  const T2 = state();
  G.noteSent(T2, "0x" + "d2".repeat(32), { op: "RATING_SET", at: NOW, until: NOW + HOUR, space: space(P, ME) });
  serve({ head: 4 });
  await sign(T2);
  assert.match(T2.idf.msg, /still waiting for a block/);
  assert.ok(!/Finish signing it|Discard it/.test(textOf(view(T2).main)));
});

test("a request kept from its first signature holds its number; a code pasted here that nobody here signed holds nothing", () => {
  const S = state();
  K.keepRequest("0x" + "73".repeat(32), { unsigned: unsignedOf(header(P, ME, 4)), sigs: [], until: NOW + HOUR, at: NOW, what: null, principal: P });
  assert.deepEqual(G.nextNonce(S, spec(P, ME), header(P, ME, 4)), { nonces: ["4"] });
  K.keepRequest("0x" + "73".repeat(32), { unsigned: unsignedOf(header(P, ME, 4)), sigs: [SIG], until: NOW + HOUR, at: NOW, what: null, principal: P });
  assert.match(G.nextNonce(S, spec(P, ME), header(P, ME, 4)).wait, /^A signing request in this browser hasn't gone through yet\./);
  // past its window it holds nothing
  K.keepRequest("0x" + "73".repeat(32), { unsigned: unsignedOf({ ...header(P, ME, 4), expiresAt: NOW - 1000 }), sigs: [SIG], until: NOW - 1000, at: NOW - HOUR, what: null, principal: P });
  assert.deepEqual(G.nextNonce(S, spec(P, ME), header(P, ME, 4)), { nonces: ["4"] });
});

// ---------------------------------------------------------------- ending
test("must fail without the reserve: a change the node no longer has keeps its number until its time is over; the change above it says it may still arrive, and until when", async () => {
  serve({ head: 4 });
  const S = state();
  await sign(S);
  const four = lastId(S.idf.wallet);
  const until = Number(signedTyped(S.idf.wallet)[0].message.header.expiresAt);
  again(S);
  await sign(S);
  const five = lastId(S.idf.wallet);
  assert.deepEqual(signedNonces(S.idf.wallet), ["4", "5"]);
  // two minutes on, a 404: this node let it go, but a peer may still hold it
  G.noteTx(S, four, null, NOW + G.SENT_GONE_MS);
  assert.deepEqual(G.nextNonce(S, spec(P, ME), header(P, ME, 4)), { nonces: ["6"] }, "the next change stacks above it");
  S.path = `/identity/tx/${five}`;
  S.idv.tx[five] = { txId: five, status: "pending" };
  assert.match(textOf(view(S).main), /This change waits for an earlier one that may still arrive\. If it doesn't by .+, your next change from this wallet takes its place and this one goes through\./);
  assert.equal(G.gapWords(S, five), G.mayArriveWords(until));
  // the node has it again: it holds, as it did
  G.noteTx(S, four, { txId: four, status: "pending" }, NOW + G.SENT_GONE_MS + 15000);
  assert.deepEqual(G.nextNonce(S, spec(P, ME), header(P, ME, 4)), { nonces: ["6"] });
});

test("must fail without the tracker: past its time, on a later answer, a dropped change's number is free; the very next draft takes it, and the change above it lands once the gap is filled", async () => {
  serve({ head: 4 });
  const S = state();
  await sign(S);
  const four = lastId(S.idf.wallet);
  const until = Number(signedTyped(S.idf.wallet)[0].message.header.expiresAt);
  again(S);
  await sign(S);
  const five = lastId(S.idf.wallet);
  G.noteTx(S, four, null, NOW + G.SENT_GONE_MS);
  // past its time, an answer taken 30 s or more after it still shows no
  // block (this computer's clock and the node's both there)
  const later = until + G.OVER_MS;
  Date.now = () => later;
  try {
    S.now = () => later / 1000;
    G.noteTx(S, four, null, later);
    assert.deepEqual(G.nextNonce(S, spec(P, ME), header(P, ME, 4)), { nonces: ["4"] }, "the very next draft takes 4");
    // 5's page says it waits behind the gap
    S.path = `/identity/tx/${five}`;
    S.idv.tx[five] = { txId: five, status: "pending" };
    assert.match(textOf(view(S).main), /This change waits for an earlier one that won't go out\. Your next change from this wallet takes its place, and this one goes through\./);
    // the next change (another amount) takes 4: the gap is filled
    again(S, "41");
    await sign(S);
    assert.deepEqual(signedNonces(S.idf.wallet), ["4", "5", "4"]);
    const filler = lastId(S.idf.wallet);
    S.path = `/identity/tx/${five}`;
    let t = textOf(view(S).main);
    assert.doesNotMatch(t, /won't go out|may still arrive/);
    assert.match(t, /It's waiting for a block/);
    // the filler in a block, then the one above it: it lands
    S.idv.tx[filler] = { txId: filler, status: "in_block", height: 4711 };
    S.idv.tx[five] = { txId: five, status: "in_block", height: 4712 };
    t = textOf(view(S).main);
    assert.match(t, /It's in a block/);
    assert.deepEqual(G.nextNonce(S, spec(P, ME), header(P, ME, 6)), { nonces: ["6"] });
  } finally {
    Date.now = () => NOW;
  }
});

test("past its time a change ends only on an answer taken 30 s or more after it that still shows no block; then its number is free", async () => {
  serve({ head: 4 });
  const S = state();
  await sign(S);
  const four = lastId(S.idf.wallet);
  const until = Number(signedTyped(S.idf.wallet)[0].message.header.expiresAt);
  const at = (ms) => { S.now = () => ms / 1000; };
  at(until + G.OVER_MS + 1000);
  // no answer since its time: a block made in its last seconds may still show
  assert.deepEqual(G.nextNonce(S, spec(P, ME), header(P, ME, 4)), { nonces: ["5"] });
  G.noteTx(S, four, { txId: four, status: "pending" }, until + G.OVER_MS - 1);
  assert.deepEqual(G.nextNonce(S, spec(P, ME), header(P, ME, 4)), { nonces: ["5"] }, "an answer just short of 30 s after");
  G.noteTx(S, four, { txId: four, status: "pending" }, until + G.OVER_MS);
  assert.deepEqual(G.nextNonce(S, spec(P, ME), header(P, ME, 4)), { nonces: ["4"] });
  // in a block after all (an answer that shows it): used
  const T2 = state();
  T2.now = S.now;
  T2.idv.tx[four] = { txId: four, status: "final", height: 4711 };
  T2.idv.txAt = { [four]: until + G.OVER_MS + 500 };
  assert.deepEqual(G.nextNonce(T2, spec(P, ME), header(P, ME, 5)), { nonces: ["5"] });
  assert.match(G.staleWhy(T2, header(P, ME, 4)), /already used/);
});

test("a link handed on holds its line until it lands or is over, as a sent change: a last-second block can still show, and the app asks about it from any page", () => {
  const S = state();
  const id = "0x" + "e1".repeat(32);
  G.noteLink(S, id, { space: space(P, ME, 8), nonce: "4", until: NOW + HOUR, what: "sample_other" });
  const held = () => G.nextNonce(S, spec(P, ME, { op: "RECOVERY_START", nonceLane: 8 }), header(P, ME, 4, 8));
  assert.match(held().wait, /^Your request to sample_other is still waiting\./);
  // past its time with no answer since: it may still have landed
  S.now = () => (NOW + HOUR + G.OVER_MS + 1000) / 1000;
  assert.match(held().wait, /still waiting/);
  // the app asks about it, on any page
  const asked = [];
  G.nonceReads(S, (name, path) => asked.push(path));
  assert.deepEqual(asked, [`/api/v1/chain/id/tx/${id}`]);
  // an answer just short of 30 s after its time: still held
  G.noteTx(S, id, null, NOW + HOUR + G.OVER_MS - 1);
  assert.match(held().wait, /still waiting/);
  // an answer 30 s or more after it, no block: over, its number free
  G.noteTx(S, id, null, NOW + HOUR + G.OVER_MS);
  assert.deepEqual(held(), { nonces: ["4"] });
  // one read in a block used its number
  const T2 = state();
  G.noteLink(T2, id, { space: space(P, ME, 8), nonce: "4", until: NOW + HOUR, what: "sample_other" });
  T2.idv.tx[id] = { txId: id, status: "in_block", height: 4711 };
  assert.deepEqual(G.nextNonce(T2, spec(P, ME, { op: "RECOVERY_START", nonceLane: 8 }), header(P, ME, 5, 8)), { nonces: ["5"] });
  assert.match(G.staleWhy(T2, header(P, ME, 4, 8)), /already used/);
});

test("a change ends while the holder is on another page: the app asks about every open one, at most every 15 s each, from any page", async () => {
  serve({ head: 4 });
  const S = state();
  await sign(S);
  const four = lastId(S.idf.wallet);
  // another tab, on the Network page, that never opened Identity
  const N = state();
  N.path = "/network";
  N.idv = { tx: {} };
  const asked = [];
  G.nonceReads(N, (name, path, ms, ok) => { asked.push([name, path, ms]); ok({ data: { txId: four, status: "in_block", height: 4711 } }); });
  assert.deepEqual(asked, [[`nonce:${four}`, `/api/v1/chain/id/tx/${four}`, G.SENT_ASK_MS]]);
  // read in a block: 4 is used, and the next change takes the node's 5
  assert.deepEqual(G.nextNonce(N, spec(P, ME), header(P, ME, 5)), { nonces: ["5"] });
  assert.match(G.staleWhy(N, header(P, ME, 4)), /already used/);
  // nothing open: nothing asked
  asked.length = 0;
  G.nonceReads(N, (name, path, ms) => asked.push([name, path, ms]));
  assert.deepEqual(asked, []);
  // the app asks on every page it reads for, not only Identity's
  const app = src("app.js");
  assert.match(app, /\n {2}if \(node\) nonceReads\(S, get\);\n/);
});

// ---------------------------------------------------------------- namespaces
test("the namespaces are the chain's: a shared wallet's change and an identity's on the same line hold separate numbers; so do principal zero and each line", () => {
  const S = state();
  G.noteSent(S, "0x" + "a1".repeat(32), { op: "BALANCE_TRANSFER", at: NOW, until: NOW + HOUR, space: space(SH, ME, 0, true), nonce: "4" });
  // the shared wallet: any member's next change stacks
  assert.deepEqual(G.nextNonce(S, { op: "BALANCE_TRANSFER", principal: SH, signer: W2, shared: true }, header(SH, W2, 4)), { nonces: ["5"] });
  // the identity's change on the same line: its own namespace
  assert.deepEqual(G.nextNonce(S, spec(P, ME), header(P, ME, 4)), { nonces: ["4"] });
  G.noteSent(S, "0x" + "a2".repeat(32), { op: "RATING_SET", at: NOW, until: NOW + HOUR, space: space(P, ME), nonce: "4" });
  assert.deepEqual(G.nextNonce(S, spec(P, ME), header(P, ME, 4)), { nonces: ["5"] });
  assert.deepEqual(G.nextNonce(S, { op: "BALANCE_TRANSFER", principal: SH, signer: ME, shared: true }, header(SH, ME, 4)), { nonces: ["5"] }, "still one past the shared wallet's own");
  // principal zero, another identity, another line, another wallet of the identity
  assert.deepEqual(G.nextNonce(S, spec(null, ME), header(null, ME, 4)), { nonces: ["4"] });
  assert.deepEqual(G.nextNonce(S, spec(P2, ME), header(P2, ME, 4)), { nonces: ["4"] });
  assert.deepEqual(G.nextNonce(S, spec(P, ME), header(P, ME, 4, 1)), { nonces: ["4"] });
  assert.deepEqual(G.nextNonce(S, spec(P, W2), header(P, W2, 4)), { nonces: ["4"] });
  assert.notEqual(space(SH, ME, 0, true), space(P, ME));
});

test("one network's numbers never count on another", () => {
  const S = state();
  G.noteSent(S, "0x" + "a3".repeat(32), { op: "RATING_SET", at: NOW, until: NOW + HOUR, space: space(P, ME), nonce: "4" });
  assert.deepEqual(G.nextNonce(S, spec(P, ME), header(P, ME, 4)), { nonces: ["5"] });
  const B = state({ chain: { ...CHAIN, network_id: NET2 } });
  assert.deepEqual(G.nextNonce(B, spec(P, ME), header(P, ME, 4)), { nonces: ["4"] });
});

test("a change an earlier release kept in this tab still holds its number", () => {
  const S = state();
  tab.setItem(G.SENT_KEY, JSON.stringify({ ["0x" + "a4".repeat(32)]: { op: "RATING_SET", at: NOW, until: NOW + HOUR, space: space(P, ME), nonce: "4" } }));
  tab.setItem(G.GATE_KEY, JSON.stringify({ ["0x" + "a5".repeat(32)]: { op: "GRANT", at: NOW, until: NOW + HOUR, space: space(P, ME), nonce: "5" } }));
  assert.deepEqual(G.nextNonce(S, spec(P, ME), header(P, ME, 4)), { nonces: ["6"] });
  // one kept with no number: the namespace waits, as it did then
  tab.setItem(G.SENT_KEY, JSON.stringify({ ["0x" + "a6".repeat(32)]: { op: "RATING_SET", at: NOW, until: NOW + HOUR, space: space(P, ME) } }));
  assert.match(G.unsentWait(S, spec(P, ME)), /^Your last change from this wallet is still waiting for a block\./);
});

// ---------------------------------------------------------------- tabs
test("two tabs pressing at once, without the browser's lock: never one number; the later press reads again and waits for the other's", async () => {
  const had = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { value: {}, configurable: true });
  try {
    const S1 = state(), S2 = state();
    S1.tabId = "tab-one";
    S2.tabId = "tab-two";
    const sp = spec(P, ME), hd = header(P, ME, 4);
    // tab one's press at the wallet holds 4; tab two's press waits for it
    const one = { token: { press: "p1" }, F: { req: 1 }, req: 1 };
    assert.deepEqual(await G.reserveNumbers(S1, sp, hd, 1, one), { nonces: ["4"] });
    const two = { token: { press: "p2" }, F: { req: 1 }, req: 1 };
    assert.deepEqual(await G.reserveNumbers(S2, sp, hd, 1, two), { wait: G.FLOW_TAB });
    G.freeNumbers(S1, one.token);
    // both at once: tab two chooses 4 and writes it as tab one's choice of 4
    // lands; reading again, it sees the earlier press's and gives way
    const write = store.setItem;
    let raced = false;
    store.setItem = (k, v) => {
      write(k, v);
      if (raced || !k.startsWith(G.NONCES_KEY)) return;
      raced = true;
      const all = JSON.parse(store.getItem(k));
      all.entries[`flow:p1:${space(P, ME)}:4`] = { kind: "flow", space: space(P, ME), nonce: "4", press: "p1", tab: "tab-one", at: NOW, until: NOW + G.PRESS_MS };
      write(k, JSON.stringify(all));
    };
    try {
      const r = await G.reserveNumbers(S2, sp, hd, 1, two);
      assert.deepEqual(r, { wait: G.FLOW_TAB });
    } finally {
      store.setItem = write;
    }
    const left = Object.values(JSON.parse(store.getItem(`${G.NONCES_KEY}.${NET}`)).entries).filter((e) => e.kind === "flow");
    assert.deepEqual(left.map((e) => [e.press, e.nonce]), [["p1", "4"]], "only tab one holds 4");
  } finally {
    if (had) Object.defineProperty(globalThis, "navigator", had);
  }
});

test("with the browser's lock, the choice and its hold are made inside it", async () => {
  const had = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const names = [];
  Object.defineProperty(globalThis, "navigator", { value: { locks: { request: async (name, f) => { names.push(name); return f(); } } }, configurable: true });
  try {
    const S = state();
    const hold = { token: {}, F: { req: 1 }, req: 1 };
    assert.deepEqual(await G.reserveNumbers(S, spec(P, ME), header(P, ME, 4), 1, hold), { nonces: ["4"] });
    assert.deepEqual(await G.reserveAt(S, spec(P, ME), header(P, ME, 4), hold), { nonces: ["4"] }, "its own hold never stops it");
    assert.deepEqual(names, [G.LOCK_NAME, G.LOCK_NAME]);
    assert.equal(G.LOCK_NAME, "validator.nonces");
  } finally {
    if (had) Object.defineProperty(globalThis, "navigator", had);
  }
});

test("a number asked for that a change sent from here holds is refused with the gate's words; a free one is held for the press", async () => {
  const S = state();
  G.noteSent(S, "0x" + "a7".repeat(32), { op: "RATING_SET", at: NOW, until: NOW + HOUR, space: space(P, ME), nonce: "4" });
  const hold = { token: {}, F: { req: 1 }, req: 1 };
  assert.deepEqual(await G.reserveAt(S, spec(P, ME), header(P, ME, 4), hold), { wait: G.IN_THE_WAY });
  assert.deepEqual(await G.reserveAt(S, spec(P, ME), header(P, ME, 5), hold, { since: "4" }), { nonces: ["5"] });
  // held for this press: another press here waits for it
  assert.equal((await G.reserveAt(S, spec(P, ME), header(P, ME, 6), { token: {}, F: { req: 1 }, req: 1 }, { since: "4" })).wait, G.FLOW_WAIT);
});
