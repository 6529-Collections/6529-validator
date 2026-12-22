// Release 0.31.2, the whole draft check on the signing-rules screens (assets/rules.js
// signFirst: a shared wallet's changes, an identity's changes under its
// rules, and the proposals' steps). The draft signFirst is about to sign
// goes through the one whole draft check (wallet-api.js checkedDraft) after
// its own checks and its number (checkRulesDraft and nextNonces, kept), and the wallet signs only the typed data the page
// built and checked itself. A draft that isn't the change asked for (its
// body, line, number, rule version, fee limit) is refused with one
// sentence, the reason under Details; a node far from this computer's clock
// gets the clock's own words; a number this browser saw used is stale; and
// nothing is drafted before the page has shown the fee limit. Every wallet
// and figure is made up.
//
//   node --test crates/node-ui/tools/checkrules312.test.mjs
//
// CHECK_ASSETS=<an assets folder> runs these against another release's pages
// (the must-fails).

import { test } from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";

const { store, tab } = installDom();
const DIR = process.env.CHECK_ASSETS ? pathToFileURL(process.env.CHECK_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const R = await import(DIR + "rules.js");
const G = await import(DIR + "pending.js");
const C = await import(DIR + "chain.js");

const SENTENCE = "Your validator prepared something other than what you asked for. Nothing was signed.";
const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const MGR = "0x6c2a0000000000000000000000000000000019e7";
const P = "0x" + "a1c4".repeat(16);
const NOW = 1797000000000;
// this computer's clock (wallet-api.js reads Date.now)
Date.now = () => NOW;
const SIG = "0x" + "a1".repeat(32) + "11".repeat(32) + "1b";
const MAXFEE = "90000000000000000";
const hex = (v, bytes) => BigInt(v).toString(16).padStart(bytes * 2, "0");
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };

// ---------------------------------------------------------------- the node
// Its typed data writes small integers as decimal strings, a form the
// chain's types take and not the page's own, so what the wallet is handed
// tells whose copy it is. `o.change(typed)` tampers with it.
const unsignedOf = (hd, n) => "0x" + "4001" + "0001" + NET.slice(2) + hex(hd.ruleVersion, 4) + hd.principal.slice(2) + hex(hd.keyType, 1) + hd.keyId.slice(2) + "00" + hex(hd.nonceLane, 4) + hex(hd.nonce, 8) + hex(hd.notBefore, 8) + hex(hd.expiresAt, 8) + hex(n, 2) + "ab".repeat(80);
let node, sent;
function serve(o = {}) {
  sent = [];
  node = { head: 4, now: NOW, n: 0, drafted: new Map(), change: () => {}, maxFee: MAXFEE, ...o };
  globalThis.fetch = async (path, opts = {}) => {
    const body = opts.body ? JSON.parse(opts.body) : null;
    sent.push([path, body]);
    const ok = (data) => ({ ok: true, status: 200, json: async () => ({ read: {}, data }) });
    if (path === "/api/v1/chain/id/draft") {
      const spec = C.TX_TYPES[body.opType];
      const nonce = body.nonce != null ? Number(body.nonce) : node.head;
      const header = { ruleVersion: "9", principal: body.principal || Z, keyType: "1", keyId: C.addressWord(body.signer), authRef: Z, nonceLane: String(body.nonceLane ?? 0), nonce: String(nonce), notBefore: String(node.now - 60000), expiresAt: String(node.now + Number(body.validForMs)), ethRefNumber: "0", ethRefHash: Z, feeMode: "3", sponsorRef: Z, maxFee: node.maxFee, maxWork: "300000", tipPerRU: "0" };
      const typed = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary,
        types: { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], [spec.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${spec.primary}Body` }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), [`${spec.primary}Body`]: spec.body.map(([name, type]) => ({ name, type })), ...Object.fromEntries(Object.entries(spec.structs || {}).map(([k, v]) => [k, v.map(([name, type]) => ({ name, type }))])) },
        message: { header, body: Object.fromEntries(spec.body.map(([n]) => [n, body.body[n] !== null && typeof body.body[n] === "object" ? body.body[n] : String(body.body[n]).toLowerCase()])) } };
      node.change(typed);
      const unsigned = unsignedOf(typed.message.header, ++node.n);
      node.drafted.set(unsigned, { typed, op: body.opType });
      return ok({ txId: C.eip712Digest(typed), opName: body.opType, typedData: typed, unsigned, fee: { maxFee: typed.message.header.maxFee, maxWork: "300000" }, feePayer: { kind: "identity", account: body.principal } });
    }
    if (path === "/api/v1/chain/id/describe") {
      const { typed, op } = node.drafted.get(body.unsigned);
      const signed = body.signatures.length > 0;
      return ok({
        txId: C.eip712Digest(typed), opName: op, typedData: typed, header: typed.message.header, admission: null,
        principal: { id: typed.message.header.principal, kind: "identity", status: "active", handle: null }, entry0: ME,
        rule: { kind: "every", wallets: [{ address: ME }] },
        signatures: signed ? [{ address: ME, role: 0, ok: true, problem: null }] : [], complete: signed,
        submit: signed ? [{ role: 0, keyType: 1, sig: SIG }] : [], ready: signed,
        effect: { kind: op === "IDENTITY_REMOVE" ? "identity_remove" : "delegation_revoke", currency: true, fails: null },
      });
    }
    if (path === "/api/v1/chain/id/submit") return ok({ txId: "0x" + "7e".repeat(32), accepted: true });
    if (path.startsWith("/api/v1/chain/account/")) return { ok: true, status: 200, json: async () => ({ available: "1000000000000000000" }) };
    return { ok: false, status: 404, json: async () => ({ read: {}, error: { code: "not_found", message: "none" } }) };
  };
}
const submits = () => sent.filter(([p]) => p === "/api/v1/chain/id/submit");
function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); return method === "eth_requestAccounts" ? [w.account] : SIG; } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
const signedTx = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4").map(([, p]) => JSON.parse(p[1]));
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "100000000000" }, { resource: 1, kind: "bytes", per_unit: "10000000000" }];
function fresh(o = {}) {
  store.clear();
  tab.clear();
  const w = wallet(ME);
  const S = { now: () => (NOW + (o.nodeAhead || 0)) / 1000, chain: { state: "live", rule_version: 9, network_id: NET, fees: { base: BASE_FEES }, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true } }, session: { admin: true, mode: "node", network: "devnet" }, idv: { tx: {} } };
  const F = { wallet: w, account: ME, phase: "idle", msg: null, req: 0, form: {}, pre: null };
  const A = { went: null, rerender() {}, go(p) { A.went = p; } };
  return { S, F, A, w };
}
// a delegation manager's revoke, the fee limit the screen showed with it
const revoke = (o = {}) => ({ op: "DELEGATION_REVOKE", principal: P, signer: ME, shown: MAXFEE, body: { scope: 1, holder: P, collection: "0x" + "0".repeat(24) + "ffffffffffffffff", delegate: MGR, useCase: 998, allTokens: 1, tokenId: Z }, ...o });
const words = (F) => [F.msg, F.why];

test("the change asked for is signed over the page's own typed data", async () => {
  serve();
  const { S, F, A, w } = fresh();
  await R.signFirst(S, A, F, revoke());
  assert.equal(F.msg, null);
  const signed = signedTx(w);
  assert.equal(signed.length, 1);
  assert.equal(typeof signed[0].message.header.nonceLane, "number", "the wallet is handed the page's typed data, not the node's");
  assert.equal(typeof signed[0].message.body.scope, "number");
  assert.equal(submits().length, 1);
});

test("a draft the node changed never reaches the wallet: one sentence, the reason under Details", async () => {
  for (const [what, change] of [
    ["another delegate", (t) => { t.message.body.delegate = W2; }],
    ["another line", (t) => { t.message.header.nonceLane = "1"; }],
    ["a later rule version", (t) => { t.message.header.ruleVersion = "10"; }],
    ["a tip", (t) => { t.message.header.tipPerRU = "1"; }],
  ]) {
    serve({ change });
    const { S, F, A, w } = fresh();
    await R.signFirst(S, A, F, revoke());
    assert.equal(signedTx(w).length, 0, `${what}: the wallet was never asked`);
    assert.equal(submits().length, 0, what);
    assert.equal(F.msg, SENTENCE, what);
    assert.ok(F.why, `${what}: the reason, for Details`);
  }
});

test("a number asked for and drafted at another is refused in the same sentence", async () => {
  serve({ change: (t) => { t.message.header.nonce = "8"; } });
  const { S, F, A, w } = fresh();
  await R.signFirst(S, A, F, revoke({ nonce: "7", nonceLane: 0 }));
  assert.equal(signedTx(w).length, 0);
  assert.deepEqual(words(F)[0], SENTENCE);
});

test("a fee limit far above the chain's fees is refused even at the limit shown", async () => {
  const big = "5000000000000000000";
  serve({ maxFee: big });
  const { S, F, A, w } = fresh();
  await R.signFirst(S, A, F, revoke({ shown: big }));
  assert.equal(signedTx(w).length, 0, "the wallet was never asked");
  assert.equal(F.msg, SENTENCE);
});

test("a node an hour ahead of this computer gets nothing signed, in the clock's own words", async () => {
  serve({ now: NOW + 3600000 });
  const { S, F, A, w } = fresh({ nodeAhead: 3600000 });
  await R.signFirst(S, A, F, revoke());
  assert.equal(signedTx(w).length, 0, "the wallet was never asked");
  assert.match(F.msg, /^This computer's clock is about 60 minutes off from your validator's\. Set this computer's time, then try again\.$/);
});

test("a number this browser saw used in a block is refused as stale", async () => {
  serve({ head: 4 });
  const { S, F, A, w } = fresh();
  const used = "0x" + "4c".repeat(32);
  G.noteSent(S, used, { op: "DELEGATION_REVOKE", at: NOW - 120000, until: NOW + 3000000, space: G.nonceSpace({ principal: P, signer: ME }), nonce: "4" });
  S.idv.tx[used] = { txId: used, status: "in_block", height: 4711 };
  await R.signFirst(S, A, F, revoke());
  assert.equal(signedTx(w).length, 0, "the wallet was never asked");
  assert.equal(F.msg, SENTENCE);
});

test("nothing is signed before the page has shown the fee limit", async () => {
  serve();
  const { S, F, A, w } = fresh();
  await R.signFirst(S, A, F, revoke({ shown: undefined }));
  assert.equal(signedTx(w).length, 0);
  assert.equal(submits().length, 0);
  assert.equal(F.msg, "This page hasn't shown the fee yet. Sign again in a moment.");
});

// ---------------------------------------------------------------- the lines a recovery and a stop take
// The chain gives a recovery lines 8 to 15 and a stop line 2 or 8 to 15
// (wallet-api.js LANES), so neither is drafted on line 0 any more: a stop
// on line 9 and a recovery on line 8, each counted in its own line.
const OPS9 = { ruleVersion: 9, currencyAsset: "0x" + "80".repeat(32), ops: ["BALANCE_TRANSFER", "POLICY_SET", "POLICY_CANCEL", "RECOVERY_START", "SHARED_CREATE", "IDENTITY_JOIN", "IDENTITY_REMOVE"].map((name) => ({ name })) };
test("cancelling a waiting change is drafted on its own safety line, and signed there", async () => {
  serve();
  const { S, w } = fresh();
  const policy = { version: 1, members: [ME, W2, MGR].map((address, index) => ({ index, address, bound: true })), recovery: false, rules: ["money", "policy"].map((c) => ({ class: c, tree: R.thresholdTree(2, 3), direct: true, fewest: 2, most: 2, alone: [] })) };
  const looser = { ...policy, rules: policy.rules.map((r) => ({ ...r, tree: R.thresholdTree(1, 3), fewest: 1, most: 1, alone: [0, 1, 2] })) };
  Object.assign(S, { path: "/identity/rules/cancel", chainMe: { wallet: ME }, rulesPreMs: 0, idv: { ops: OPS9, mine: { principalId: P, kind: "person", status: "active", handle: "sample_holder", anchor: ME, primary: ME, wallets: [ME, W2, MGR] }, tx: {} },
    rv: { shared: {}, wallets: {}, id: { account: P, kind: "identity", policy, pending: { kind: "weakening", appliesAtMs: String(NOW + 172800000), policy: looser }, seq: "1" }, idFor: P } });
  S.rf = { wallet: w, account: ME, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, path: S.path };
  const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} };
  for (let i = 0; i < 3; i++) { R.rulesPage(S, A); await settle(); }
  const b = all(R.rulesPage(S, A).main, "button").find((x) => textOf(x).includes("Sign with MetaMask") && !x.hasAttribute("disabled"));
  assert.ok(b, "Sign is on");
  b.click();
  await settle();
  assert.equal(S.rf.msg, null);
  const asked = sent.filter(([p]) => p === "/api/v1/chain/id/draft").map(([, x]) => x);
  assert.ok(asked.length && asked.every((x) => x.opType === "POLICY_CANCEL" && Number(x.nonceLane) === R.STOP_LANE), "drafted on the stop's line");
  assert.equal(R.STOP_LANE, 9);
  const signed = signedTx(w);
  assert.equal(signed.length, 1, "signed");
  assert.equal(signed[0].message.header.nonceLane, 9);
});

test("a recovery is drafted on its own safety line; on line 0 the check refuses it", async () => {
  const recovery = (lane) => ({ op: "RECOVERY_START", principal: P, signer: ME, shown: MAXFEE, body: R.policyBody([ME, W2, MGR], { money: 2, policy: 2, recovery: null }), ...(lane === undefined ? {} : { nonceLane: lane }) });
  assert.equal(R.RECOVERY_LANE, 8);
  serve();
  const one = fresh();
  await R.signFirst(one.S, one.A, one.F, recovery(R.RECOVERY_LANE));
  assert.equal(one.F.msg, null);
  assert.equal(signedTx(one.w).length, 1);
  assert.equal(signedTx(one.w)[0].message.header.nonceLane, 8);
  serve();
  const zero = fresh();
  await R.signFirst(zero.S, zero.A, zero.F, recovery(undefined));
  assert.equal(signedTx(zero.w).length, 0, "line 0 never reaches the wallet");
  assert.equal(zero.F.msg, SENTENCE);
});

test("on a safety line, a wallet outside the account's rules is refused before any wallet prompt; a member signs", async () => {
  const policy = { version: 1, members: [W2, MGR].map((address, index) => ({ index, address, bound: true })) };
  const stop = (rules) => ({ op: "POLICY_CANCEL", principal: P, signer: ME, shown: MAXFEE, nonceLane: R.STOP_LANE, walletRules: rules, body: { kind: 1, proposalId: Z } });
  assert.equal(R.ownRulesOf(policy, ME), undefined, "not a member: its own rules unknown");
  assert.equal(R.ownRulesOf({ ...policy, members: [...policy.members, { index: 2, address: ME, bound: true }] }, ME), null, "a member holds none");
  serve();
  const out = fresh();
  await R.signFirst(out.S, out.A, out.F, stop(R.ownRulesOf(policy, ME)));
  assert.equal(signedTx(out.w).length, 0, "never reaches the wallet");
  assert.equal(out.F.msg, SENTENCE);
  serve();
  const member = fresh();
  await R.signFirst(member.S, member.A, member.F, stop(null));
  assert.equal(member.F.msg, null);
  assert.equal(signedTx(member.w).length, 1);
});
