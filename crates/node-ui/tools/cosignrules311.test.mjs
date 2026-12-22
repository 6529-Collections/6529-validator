// Release 0.31.1: Sign a request shows the rules a request SIGNS. The
// rules in words, the members, the warning when one wallet alone may
// change them and the recovery person come from the typed data's own body
// (cosign.js signedPolicy), not from the node's reading of it (effect.policy);
// a reading that differs from the signed body is shown as such and never
// signed. The check table lists each rule node in words, not their count.
//
//   node --test crates/node-ui/tools/cosignrules311.test.mjs
//
// WALLETDRAFT_ASSETS=<a folder of assets> runs it against another
// release's page: against 0.31.0's, the tests marked "must fail" fail.

import { test } from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
const { store } = installDom();
const DIR = process.env.WALLETDRAFT_ASSETS ? pathToFileURL(process.env.WALLETDRAFT_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const K = await import(DIR + "cosign.js");
const RL = await import(DIR + "rules.js");
const C = await import(DIR + "chain.js");

const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const A1 = "0x7a3f00000000000000000000000000000000c91e";
const B1 = "0x5eed00000000000000000000000000000000a1b2";
const C1 = "0x3c9e0000000000000000000000000000000071d4";
const OUT = "0x6c2a0000000000000000000000000000000019e7";
const P = "0x" + "a1c4".repeat(16);
const NOW = 1797000000000;
// this computer's clock, the test's time, which is the node's too (the
// whole draft check reads Date.now, and cosign.js requestLimits holds the
// node's time to this computer's within ten minutes)
Date.now = () => NOW;
// The request's own bytes: chain-tx Envelope::unsigned_bytes up to the
// header's expiresAt, the header request() signs (the whole draft check of a
// described request holds the reading to them), then bytes of the rest.
const hex = (v, bytes) => BigInt(v).toString(16).padStart(bytes * 2, "0");
const UNSIGNED = "0x" + "4001" + "0001" + NET.slice(2) + hex(9, 4) + P.slice(2) + hex(1, 1) + C.addressWord(A1).slice(2) + "00" + hex(0, 4) + hex(7, 8) + hex(NOW - 60000, 8) + hex(NOW + 23 * 3600000, 8) + "ab".repeat(160);
const SIG = { [A1]: "0x" + "a1".repeat(32) + "11".repeat(32) + "1b", [B1]: "0x" + "b2".repeat(32) + "12".repeat(32) + "1c" };
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };
const lc = (x) => String(x).toLowerCase();
const f = (list) => list.map(([name, type]) => ({ name, type }));
const POLICY = [["version", "uint8"], ["members", "PolicyMember[]"], ["nodes", "PolicyNode[]"]];
const STRUCTS = { PolicyMember: f([["kind", "uint8"], ["id", "bytes32"]]), PolicyNode: f([["class", "uint8"], ["op", "uint8"], ["inputs", "uint8[]"], ["arg", "bytes"]]) };
// The node's JSON of a policy as chain-api policy.rs writes it, its keys
// sorted as serde_json's map sorts them.
const m = (i) => ({ member: i, op: "member" });
const nodePolicy = (members, rules) => ({ version: 1, members: members.map((address, index) => ({ address, bound: true, index })), rules, recovery: rules.some((r) => r.class === "recovery") });
const TWO_OF_THREE = nodePolicy([A1, B1, C1], [{ class: "money", tree: { k: 2, of: [m(0), m(1), m(2)], op: "atLeast" }, alone: [] }, { class: "policy", tree: { k: 2, of: [m(0), m(1), m(2)], op: "atLeast" }, alone: [] }]);
// A POLICY_SET for identity P whose typed data signs `body`, the node
// saying its rules are `said`.
function request(body, said) {
  const header = { ruleVersion: 9, principal: P, keyType: 1, keyId: C.addressWord(A1), authRef: Z, nonceLane: 0, nonce: "7", notBefore: String(NOW - 60000), expiresAt: String(NOW + 23 * 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "640000000000000000", maxWork: "420000", tipPerRU: "0" };
  const typed = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: "PolicySet",
    types: { EIP712Domain: f([["name", "string"], ["version", "string"], ["salt", "bytes32"]]), PolicySet: f([["header", "TxHeader"], ["body", "PolicySetBody"]]), TxHeader: f(C.TX_HEADER), PolicySetBody: f(POLICY), ...STRUCTS },
    message: { header, body } };
  return {
    txId: C.eip712Digest(typed), opType: 0x0105, opName: "POLICY_SET", opVersion: 1, typedData: typed, header, admission: null,
    principal: { id: P, kind: "identity", status: "active", handle: "sample_holder" }, entry0: A1, joiner: null, class: "policy",
    rule: { kind: "rule", class: "policy", tree: { op: "atLeast", k: 2, of: [0, 1, 2].map((i) => ({ op: "member", member: i })) },
      members: [A1, B1, C1].map((a, i) => ({ index: i, address: a, signed: a === A1, helps: a !== A1, entry0: a === A1 })), entry0Member: true, meets: false, canComplete: true, fewestMore: 1, fewest: 2, most: 2 },
    signatures: [{ address: A1, role: 0, ok: true, problem: null }], complete: false, submit: [], room: 2, workOk: true,
    window: { notBefore: String(NOW - 60000), expiresAt: String(NOW + 23 * 3600000), nowMs: String(NOW), state: "open" },
    nonce: { lane: 0, nonce: "7", next: "7", state: "ready" }, fee: { maxFee: "640000000000000000", maxWork: "420000", sizeBytes: 600, payer: { kind: "identity", account: P } },
    effect: { kind: "policy_set", first: false, atOnce: true, appliesAtMs: String(NOW), delayMs: "0", replacesWaiting: false, dropsWaiting: false, policy: { ...said, body: { version: 1, members: [], nodes: [] } }, fails: null },
    ready: false,
  };
}
const honestBody = RL.policyBody([A1, B1, C1], { money: 2, policy: 2, recovery: null });
// The takeover: the typed data hands the identity to OUT alone, the node
// says it is 2 of A, B and C as before.
const takeoverBody = RL.policyBody([OUT], { money: 1, policy: 1, recovery: null });

test("must fail on 0.31.0: the rules are read from the signed body, as the chain reads them", () => {
  const sp = K.signedPolicy(RL.policyBody([A1, B1, C1], { money: 2, policy: 3, recovery: 1 }));
  assert.deepEqual(sp.members, [A1, B1, C1].map((address, index) => ({ index, address })));
  assert.deepEqual(sp.rules.map((r) => [r.class, r.tree.op, r.tree.k, r.tree.of.map((x) => x.member), r.alone]), [["money", "atLeast", 2, [0, 1, 2], []], ["policy", "all", undefined, [0, 1, 2], []], ["recovery", "any", undefined, [0, 1, 2], [0, 1, 2]]]);
  assert.equal(sp.recovery, true);
  assert.deepEqual(K.signedPolicy(takeoverBody).rules.map((r) => [r.class, r.tree, r.alone]), [["money", { op: "member", member: 0 }, [0]], ["policy", { op: "member", member: 0 }, [0]]]);
  assert.equal(K.signedPolicy({ wallet: A1 }), null);
});

test("must fail on 0.31.0: a node's reading that isn't the signed rules is caught; one that is, isn't", () => {
  assert.equal(K.rulesMismatch(request(honestBody, TWO_OF_THREE)), false, "the honest reading, keys sorted as the node's");
  assert.equal(K.rulesMismatch(request(takeoverBody, TWO_OF_THREE)), true, "the takeover read as 2 of 3");
  const moved = request(honestBody, nodePolicy([A1, B1, OUT], TWO_OF_THREE.rules));
  assert.equal(K.rulesMismatch(moved), true, "another member");
  assert.equal(K.rulesMismatch({ ...request(honestBody, TWO_OF_THREE), effect: { kind: "policy_set", policy: null } }), true, "no reading");
  assert.equal(K.rulesMismatch({ effect: { kind: "transfer" } }), false, "not a rules change");
});

test("must fail on 0.31.0: the words a co-signer reads are the signed rules, whatever the node says", () => {
  const R = K.newRules(request(takeoverBody, TWO_OF_THREE), "identity", () => null);
  assert.deepEqual(R.members.map((x) => x.address), [OUT]);
  assert.deepEqual(R.rules, [["Spending, delegations and primary address", "0x6c2a…19e7"], ["Changing wallets and rules", "0x6c2a…19e7"]]);
  assert.match(K.aloneWords(R.policy, "identity"), /^0x6c2a…19e7 alone can change these rules and add or remove wallets\./);
});

test("must fail on 0.31.0: the check table lists each rule node, in words, not a count", () => {
  const lines = K.checkLines(request(honestBody, TWO_OF_THREE), "$fake6529");
  assert.ok(!lines.some(([k]) => k === "nodes"), "no count line");
  const nodes = lines.filter(([k]) => k.startsWith("nodes["));
  assert.equal(nodes.length, honestBody.nodes.length);
  assert.deepEqual(nodes[0], ["nodes[0]", "1 · 1 · [] · 0x00", "Spending, delegations and primary address, step 1: member 1, 0x7a3f…c91e"]);
  assert.deepEqual(nodes[3], ["nodes[3]", "1 · 4 · [0,1,2] · 0x02", "Spending, delegations and primary address, step 4: any 2 of step 1, step 2 and step 3"]);
  assert.deepEqual(nodes[7], ["nodes[7]", "2 · 4 · [0,1,2] · 0x02", "Changing wallets and rules, step 4: any 2 of step 1, step 2 and step 3"]);
});

// ---------------------------------------------------------------- the page
function serve(reply) {
  const sent = [];
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const r = reply[path];
    const [status, out] = r ? r(body) : [404, {}];
    return { ok: status < 400, status, json: async () => out };
  };
  return sent;
}
function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); if (method === "eth_requestAccounts") return [w.account]; return SIG[lc(w.account)]; } };
  w.info = { name: "MetaMask", uuid: "MetaMask" };
  return w;
}
// GET /chain's rule version and base fees: a request is signed only for the
// chain's rules, and every honest fee limit here is well inside what they
// allow for its work and size (the whole draft check refuses a fee limit far
// above them, and fails closed without them)
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const CHAIN = { state: "live", network_id: NET, rule_version: 9, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true }, fees: { base: BASE_FEES } };
const OPS9 = { ruleVersion: 9, currencyAsset: "0x" + "80".repeat(32), ops: ["BALANCE_TRANSFER", "POLICY_SET", "POLICY_CANCEL", "RECOVERY_START", "SHARED_CREATE", "IDENTITY_JOIN", "IDENTITY_REMOVE"].map((name) => ({ name })) };
const state = (o = {}) => ({ path: o.path || "/transactions/sign", session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: C1 }, now: () => NOW / 1000, idv: { ops: OPS9, tx: {} }, rulesPreMs: 0, ...o });
const actions = () => ({ went: null, rerender() {}, go(p) { this.went = p; }, flash() {} });

test("must fail on 0.31.0: a request whose reading hides a takeover shows so, and no wallet signs it", async () => {
  store.clear();
  const d = request(takeoverBody, TWO_OF_THREE);
  serve({ "/api/v1/chain/id/describe": () => [200, { read: {}, data: d }] });
  const txId = lc(d.txId);
  K.keepRequest(txId, { unsigned: UNSIGNED, sigs: [SIG[A1]], until: NOW + 3600000 });
  const S = state({ path: `/transactions/sign/${txId}` });
  const A = actions();
  K.cos(S).sent[txId] = null;
  K.signPage(S, A);
  await settle();
  const t = textOf(K.signPage(S, A).main);
  assert.match(t, /This validator's reading of these rules isn't the rules your wallet would sign, so no wallet here signs it\./);
  assert.doesNotMatch(t, /The new rules:/, "the node's 2 of 3 isn't shown as the new rules");
  const wb = wallet(B1);
  Object.assign(K.cos(S), { wallet: wb, account: B1 });
  const b = all(K.signPage(S, A).main, "button").find((x) => textOf(x).includes("Sign with MetaMask") && !x.hasAttribute("disabled"));
  if (b) b.click();
  await settle();
  assert.equal(wb.calls.filter(([x]) => x === "eth_signTypedData_v4").length, 0, "the wallet was never asked");
});

test("control, 0.31.0 showed it too: the honest request shows its rules and signs", async () => {
  store.clear();
  const d = request(honestBody, TWO_OF_THREE);
  serve({ "/api/v1/chain/id/describe": () => [200, { read: {}, data: d }] });
  const txId = lc(d.txId);
  K.keepRequest(txId, { unsigned: UNSIGNED, sigs: [SIG[A1]], until: NOW + 3600000 });
  const S = state({ path: `/transactions/sign/${txId}` });
  const A = actions();
  K.cos(S).sent[txId] = null;
  K.signPage(S, A);
  await settle();
  const t = textOf(K.signPage(S, A).main);
  assert.match(t, /The new rules: Member 1 0x7a3f0+c91e Member 2 0x5eed0+a1b2 Member 3 0x3c9e0+71d4 This validator Spending, delegations and primary address Any 2 of 0x7a3f…c91e, 0x5eed…a1b2 and 0x3c9e…71d4 \(this validator\)\. Changing wallets and rules Any 2 of/);
  const wb = wallet(B1);
  Object.assign(K.cos(S), { wallet: wb, account: B1 });
  all(K.signPage(S, A).main, "button").find((x) => textOf(x).includes("Sign with MetaMask")).click();
  await settle();
  assert.equal(wb.calls.filter(([x]) => x === "eth_signTypedData_v4").length, 1);
});
