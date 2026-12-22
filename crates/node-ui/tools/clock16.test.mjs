// rc.16: Send compares the node's and the chain's times with the node's
// clock as the page knows it (app.js S.now()), never the browser's own: a
// phone or laptop on the holder's network a few minutes off would otherwise
// refuse every transfer (chain.js takes a draft's start from 10 min before
// to 60 s after now).
//
//   node --test crates/node-ui/tools/clock16.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const X = await import("../assets/send.js");
const C = await import("../assets/chain.js");

const E = 10n ** 18n;
const NET = "0x" + "4e".repeat(32);
const ASSET = "0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";
const ME = "0x7a3f00000000000000000000000000000000c91e";
const OTHER = "0x3d70000000000000000000000000000000011af0";
const TO = "0x91c2000000000000000000000000000000004b2e";
const Z = "0x" + "0".repeat(64);
const NOW = 1797000000000;
const settle = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };

// GET /chain (section 1), as the sample gives it, with this test's network and asset
// GET /chain's base fees: a transfer's most well inside what they allow
// for its work and size (the whole draft check refuses a fee limit far above
// them, and fails closed without them)
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const chain = (o = {}) => ({ state: "live", reason: null, proposes: true, proposes_why: null, start_day: 20774, network_id: NET, registry_domain: "0x" + "ab".repeat(32), head: { height: 4710, slot: 4721, time: NOW }, rule_version: 1, currency: { symbol: "$fake6529", asset_id: ASSET, decimals: 18, test: true }, switch: null, rules: { vest_divisor: 91, vest_dust: E.toString() }, fees: { base: BASE_FEES, transfer_estimate: "284000000000000000", transfer_most: "568000000000000000" }, ...o });
const awards = () => ({ account: ME, kind: "address", role: "signer", spendable: "21620810000000000000000", vesting: "247518650000000000000000" });
function wallet(sign = () => "0x" + "ab".repeat(65)) {
  const w = { calls: [] };
  w.provider = { request: async ({ method, params }) => { w.calls.push(method); if (method === "eth_requestAccounts") return [ME]; return sign(params); } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
function state(o = {}) {
  return { session: { admin: true, mode: "node", network: o.network || "devnet" }, chain: chain(o.chain), awards: awards(), send: { wallet: o.wallet || wallet(), account: o.account || ME, phase: o.phase || "idle", to: o.to || "", amt: o.amt || "", addr: o.addr || {}, msg: null, req: 0, mostSeen: null, checked: o.checked || null } };
}
const actions = () => { const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} }; return A; };
const view = (S, id = null) => textOf(X.sendPage(S, actions(), id).main);
const pressSign = (S, A = actions()) => { [...all(X.sendPage(S, A, null).main, "button")].find((b) => /Sign in MetaMask/.test(textOf(b))).click(); return A; };

// POST /transfers/draft (section 6), as the sample gives it
function draft(change = (x) => x, fee = { estimate: "284000000000000000", most: "568000000000000000" }, now = Date.now()) {
  const t = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: "BalanceTransfer",
    types: { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], BalanceTransfer: [{ name: "header", type: "TxHeader" }, { name: "body", type: "BalanceTransferBody" }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), BalanceTransferBody: C.TRANSFER_BODY.map(([name, type]) => ({ name, type })) },
    message: { header: { ruleVersion: 1, principal: Z, keyType: 1, keyId: C.addressWord(ME), authRef: Z, nonceLane: 0, nonce: "3", notBefore: String(now - 60000), expiresAt: String(now + 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "568000000000000000", maxWork: "143200", tipPerRU: "0" },
      body: { assetId: ASSET, amount: (10000n * E).toString(), recipientKind: 2, recipient: C.addressWord(TO), memo: Z } } };
  change(t);
  // tx_id is the EIP-712 digest the wallet signs (P28 7.2; API-SAMPLES section 6)
  return { draft_id: "d-01JC9R6K", typed_data: t, tx_id: C.eip712Digest(t), fee, expires: now + 3600000 };
}
let sent = [];
let reply = {};
globalThis.fetch = async (path, o = {}) => {
  sent.push([path, o.body ? JSON.parse(o.body) : null]);
  const r = reply[path.replace(/\/0x[0-9a-fA-F]+$/, "/<a>")];
  if (r && r.throws) throw new TypeError("Failed to fetch");
  const [status, body] = r ? r() : [404, {}];
  return { ok: status < 400, status, json: async () => body };
};


const realNow = Date.now;
async function withBrowserClock(skewMs, fn) {
  Date.now = () => realNow() + skewMs;
  try { return await fn(); } finally { Date.now = realNow; }
}

// From 0.31.2 (the whole draft check, as the Wallet tab since 0.31.1) the
// node's clock must also be within ten minutes of this computer's: a node
// that says it is later can't have a transfer signed now that only runs
// then. Within that, the node's clock still places the window.
test("Send drafts and signs with a browser clock 5 min slow; 15 min fast, nothing is signed", async () => {
  for (const skew of [-5 * 60000, 15 * 60000]) {
    const node = realNow();
    const d = draft(undefined, undefined, node);
    reply = { "/api/v1/transfers/draft": () => [200, d], "/api/v1/transfers": () => [200, { id: d.tx_id }], "/api/v1/address/<a>": () => [200, { own: false, last_sent: null, signed: true }] };
    const w = wallet();
    const S = state({ wallet: w, to: TO, amt: "10000" });
    // app.js S.now(): the node's time in seconds
    S.now = () => node / 1000;
    const A = await withBrowserClock(skew, async () => { const A = pressSign(S); await settle(); return A; });
    if (skew > 10 * 60000) {
      assert.deepEqual(w.calls, [], "15 min apart: the wallet is never asked");
      // the clock's own words (wallet-api.js clockWords), not the mismatch sentence
      assert.equal(S.send.msg, "This computer's clock is about 15 minutes off from your validator's. Set this computer's time, then try again.");
      continue;
    }
    assert.deepEqual(w.calls, ["eth_signTypedData_v4"], `browser ${skew / 60000} min: the wallet signs`);
    assert.equal(A.went, `/awards/send/${d.tx_id}`, `browser ${skew / 60000} min`);
    assert.equal(S.send.msg, null);
  }
});

test("a signed transfer's window and a late block read on the node's clock too", async () => {
  const node = realNow();
  const id = "0x" + "5e".repeat(32);
  // followed, its window open by the node's clock, with the browser 2 h fast
  const S = state();
  S.now = () => node / 1000;
  S.sendCheck = { [id]: { at: node - 60000, until: node + 30 * 60000 } };
  const t = await withBrowserClock(2 * 3600000, () => textOf(X.sendPage(S, { rerender() {}, go() {}, flash() {} }, id).main));
  assert.match(t, /Your transfer hasn't shown up yet\./);
  // in a block 2 min ago by the node, the browser 30 min fast: not late
  const S2 = state();
  S2.now = () => node / 1000;
  S2.sendTx = { "0xa3d90f": { id: "0xa3d90f", dir: "out", counterparty: TO, amount: (10000n * E).toString(), fee: "284000000000000000", max_fee: "568000000000000000", state: "in_block", height: 4709, time: node - 2 * 60000, final_time: null, final_eta: null, error: null, result_recorded: true } };
  const t2 = await withBrowserClock(30 * 60000, () => textOf(X.sendPage(S2, { rerender() {}, go() {}, flash() {} }, "0xa3d90f").main));
  assert.match(t2, /has it\. Final in a few minutes\./);
  assert.doesNotMatch(t2, /taking longer than usual/);
});

test("nodeNow is S.now() in ms, and the browser's clock only without it", () => {
  assert.equal(X.nodeNow({ now: () => 1797000000.5 }), 1797000000500);
  const before = Date.now(); const n = X.nodeNow({}); assert.ok(n >= before && n <= Date.now() + 1);
});
