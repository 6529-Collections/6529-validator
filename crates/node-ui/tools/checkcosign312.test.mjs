// Release 0.31.2, the whole draft check on Sign a request (assets/cosign.js
// signWith). The page asked nothing: the typed data is the node's reading
// of a request's bytes. Before any wallet signs, the reading goes through
// the request's own checks (checkRequestTyped, the rules it signs) and then
// the one whole check of a described request (wallet-api.js
// checkDescribed): the chain's types, network and rule version, a line its
// kind of change uses, no Auto-approve key, sponsor, tip or Ethereum read,
// a window not ended and the node's clock near this computer's, a fee
// within the chain's, and the typed header equal to the request's own
// bytes' header. The wallet signs only the page's own checked copy. A
// reading that fails shows one sentence, the reason under Details. Every
// wallet and figure is made up.
//
//   node --test crates/node-ui/tools/checkcosign312.test.mjs
//
// CHECK_ASSETS=<an assets folder> runs these against another release's pages
// (the must-fails).

import { test } from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
const { store } = installDom();
const DIR = process.env.CHECK_ASSETS ? pathToFileURL(process.env.CHECK_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const K = await import(DIR + "cosign.js");
const RL = await import(DIR + "rules.js");
const C = await import(DIR + "chain.js");

const SENTENCE = "Your validator prepared something other than what you asked for. Nothing was signed.";
const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const A1 = "0x7a3f00000000000000000000000000000000c91e";
const B1 = "0x5eed00000000000000000000000000000000a1b2";
const C1 = "0x3c9e0000000000000000000000000000000071d4";
const P = "0x" + "a1c4".repeat(16);
const NOW = 1797000000000;
// this computer's clock (wallet-api.js reads Date.now)
Date.now = () => NOW;
const SIG = { [A1]: "0x" + "a1".repeat(32) + "11".repeat(32) + "1b", [B1]: "0x" + "b2".repeat(32) + "12".repeat(32) + "1c" };
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };
const lc = (x) => String(x).toLowerCase();
const f = (list) => list.map(([name, type]) => ({ name, type }));
const hex = (v, bytes) => BigInt(v).toString(16).padStart(bytes * 2, "0");
const POLICY = [["version", "uint8"], ["members", "PolicyMember[]"], ["nodes", "PolicyNode[]"]];
const STRUCTS = { PolicyMember: f([["kind", "uint8"], ["id", "bytes32"]]), PolicyNode: f([["class", "uint8"], ["op", "uint8"], ["inputs", "uint8[]"], ["arg", "bytes"]]) };
const m = (i) => ({ member: i, op: "member" });
const TWO_OF_THREE = { version: 1, members: [A1, B1, C1].map((address, index) => ({ address, bound: true, index })), rules: [{ class: "money", tree: { k: 2, of: [m(0), m(1), m(2)], op: "atLeast" }, alone: [] }, { class: "policy", tree: { k: 2, of: [m(0), m(1), m(2)], op: "atLeast" }, alone: [] }], recovery: false };
const BODY = RL.policyBody([A1, B1, C1], { money: 2, policy: 2, recovery: null });
// A request's bytes up to the header's expiresAt (chain-tx
// Envelope::unsigned_bytes), then bytes of the rest.
const bytesOf = (hd) => "0x" + "4001" + "0001" + NET.slice(2) + hex(hd.ruleVersion, 4) + hd.principal.slice(2) + hex(hd.keyType, 1) + hd.keyId.slice(2) + "00" + hex(hd.nonceLane, 4) + hex(hd.nonce, 8) + hex(hd.notBefore, 8) + hex(hd.expiresAt, 8) + "ab".repeat(160);
// A POLICY_SET for identity P, first signed by A1, as the node reads it;
// `o.header` changes its typed header, `o.bytes` the request's own;
// `o.op` a stop (POLICY_CANCEL) or a recovery (RECOVERY_START) in place of
// new rules, `o.entry0` its first signer.
const KINDS = {
  POLICY_SET: { code: 0x0105, primary: "PolicySet", fields: POLICY, body: () => BODY, effect: (now) => ({ kind: "policy_set", first: false, atOnce: true, appliesAtMs: String(now), delayMs: "0", replacesWaiting: false, dropsWaiting: false, policy: { ...TWO_OF_THREE, body: BODY }, fails: null }) },
  POLICY_CANCEL: { code: 0x010b, primary: "PolicyCancel", fields: [["kind", "uint8"], ["proposalId", "bytes32"]], body: () => ({ kind: 1, proposalId: Z }), effect: () => ({ kind: "policy_cancel", cancels: "weakening", fails: null }) },
  RECOVERY_START: { code: 0x0106, primary: "RecoveryStart", fields: POLICY, body: () => BODY, effect: (now) => ({ kind: "recovery_start", appliesAtMs: String(now + 2 * 86400000), policy: { ...TWO_OF_THREE, body: BODY }, fails: null }) },
};
function request(o = {}) {
  const now = o.now ?? NOW;
  const kind = KINDS[o.op || "POLICY_SET"], first = o.entry0 || A1;
  const header = { ruleVersion: 9, principal: P, keyType: 1, keyId: C.addressWord(first), authRef: Z, nonceLane: 0, nonce: "7", notBefore: String(now - 60000), expiresAt: String(now + 23 * 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: o.maxFee || "640000000000000000", maxWork: "420000", tipPerRU: "0" };
  const bytes = bytesOf({ ...header, ...(o.bytes || {}) });
  Object.assign(header, o.header || {});
  const typed = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: kind.primary,
    types: { EIP712Domain: f([["name", "string"], ["version", "string"], ["salt", "bytes32"]]), [kind.primary]: f([["header", "TxHeader"], ["body", `${kind.primary}Body`]]), TxHeader: f(C.TX_HEADER), [`${kind.primary}Body`]: f(kind.fields), ...(kind.fields === POLICY ? STRUCTS : {}) },
    message: { header, body: kind.body() } };
  return { bytes, d: {
    txId: C.eip712Digest(typed), opType: kind.code, opName: o.op || "POLICY_SET", opVersion: 1, typedData: typed, header, admission: null,
    principal: { id: P, kind: "identity", status: "active", handle: "sample_holder" }, entry0: first, joiner: null, class: "policy",
    rule: { kind: "rule", class: "policy", tree: { op: "atLeast", k: 2, of: [0, 1, 2].map((i) => ({ op: "member", member: i })) },
      members: [A1, B1, C1].map((a, i) => ({ index: i, address: a, signed: a === A1, helps: a !== A1, entry0: a === A1 })), entry0Member: true, meets: false, canComplete: true, fewestMore: 1, fewest: 2, most: 2 },
    signatures: [{ address: A1, role: 0, ok: true, problem: null }], complete: false, submit: [], room: 2, workOk: true,
    window: { notBefore: header.notBefore, expiresAt: header.expiresAt, nowMs: String(now), state: "open" },
    nonce: { lane: 0, nonce: "7", next: "7", state: "ready" }, fee: { maxFee: header.maxFee, maxWork: "420000", sizeBytes: 600, payer: { kind: "identity", account: P } },
    effect: kind.effect(now),
    ready: false,
  } };
}
function serve(reply) {
  globalThis.fetch = async (path, o = {}) => {
    const r = reply[path];
    const [status, out] = r ? r(o.body ? JSON.parse(o.body) : null) : [404, {}];
    return { ok: status < 400, status, json: async () => out };
  };
}
function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); return method === "eth_requestAccounts" ? [w.account] : SIG[lc(w.account)]; } };
  w.info = { name: "MetaMask", uuid: "MetaMask" };
  return w;
}
const signedTyped = (w) => w.calls.filter(([x]) => x === "eth_signTypedData_v4").map(([, p]) => JSON.parse(p[1]));
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const CHAIN = { state: "live", rule_version: 9, network_id: NET, fees: { base: BASE_FEES }, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true } };
const OPS9 = { ruleVersion: 9, currencyAsset: "0x" + "80".repeat(32), ops: ["BALANCE_TRANSFER", "POLICY_SET", "POLICY_CANCEL", "RECOVERY_START", "SHARED_CREATE", "IDENTITY_JOIN", "IDENTITY_REMOVE"].map((name) => ({ name })) };
const state = (o = {}) => ({ path: o.path || "/transactions/sign", session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: C1 }, now: () => (NOW + (o.nodeAhead || 0)) / 1000, idv: { ops: OPS9, tx: {} }, rulesPreMs: 0 });
const actions = () => ({ went: null, rerender() {}, go(p) { this.went = p; }, flash() {} });
// B1 opens the request A1 signed first, and presses Sign.
async function signAs(r, o = {}) {
  store.clear();
  // the node's reading of the request with the signatures it is given:
  // A1's, then B1's once B1 has signed
  // and the account's rules as this page reads them (GET policy): A1, B1
  // and C1 unless said
  const members = o.members === undefined ? [A1, B1, C1] : o.members;
  serve({ "/api/v1/chain/id/describe": (b) => [200, { read: {}, data: { ...r.d, signatures: (b.signatures || []).map((x, i) => ({ address: i ? B1 : A1, role: i ? 2 : 0, ok: true, problem: null })) } }],
    [`/api/v1/chain/id/policy/${P}?at=head`]: () => (members ? [200, { read: {}, data: { account: P, kind: "identity", policy: { version: 1, members: members.map((address, index) => ({ index, address, bound: true })), rules: TWO_OF_THREE.rules, recovery: false } } }] : [503, {}]) });
  const txId = lc(r.d.txId);
  K.keepRequest(txId, { unsigned: r.bytes, sigs: [SIG[A1]], until: NOW + 3600000 });
  const S = state({ path: `/transactions/sign/${txId}`, ...o });
  const A = actions();
  K.cos(S).sent[txId] = null;
  K.signPage(S, A);
  await settle();
  const wb = wallet(B1);
  Object.assign(K.cos(S), { wallet: wb, account: B1 });
  const b = all(K.signPage(S, A).main, "button").find((x) => textOf(x).includes("Sign with MetaMask") && !x.hasAttribute("disabled"));
  if (b) b.click();
  await settle();
  return { S, A, wb, C: K.cos(S) };
}

test("an honest request is signed over the page's own checked copy", async () => {
  const { wb, C: c } = await signAs(request());
  assert.equal(c.msg, null);
  assert.equal(signedTyped(wb).length, 1);
});

test("a reading whose header isn't the request's own bytes' header never reaches the wallet", async () => {
  // the node reads number 7 where the bytes hold 9: the signature would
  // join a request that isn't the one shown
  const { wb, C: c } = await signAs(request({ bytes: { nonce: 9 } }));
  assert.equal(signedTyped(wb).length, 0, "the wallet was never asked");
  assert.equal(c.msg, SENTENCE);
  assert.ok(c.why, "the reason, for Details");
});

test("a reading for other rules than the chain's, or in a line its kind doesn't use, never reaches the wallet", async () => {
  for (const [what, header] of [["a later rule version", { ruleVersion: 10 }], ["the money line held payments use", { nonceLane: 3 }]]) {
    const r = request({ header, bytes: header });
    const { wb, C: c } = await signAs(r);
    assert.equal(signedTyped(wb).length, 0, `${what}: the wallet was never asked`);
    assert.equal(c.msg, SENTENCE, what);
  }
});

test("a fee limit far above the chain's fees never reaches the wallet", async () => {
  const { wb, C: c } = await signAs(request({ maxFee: "50000000000000000000" }));
  assert.equal(signedTyped(wb).length, 0);
  assert.equal(c.msg, SENTENCE);
});

test("a node an hour ahead of this computer gets nothing signed, in the clock's own words", async () => {
  const { wb, C: c } = await signAs(request({ now: NOW + 3600000 }), { nodeAhead: 3600000 });
  assert.equal(signedTyped(wb).length, 0);
  assert.match(String(c.msg), /^This computer's clock is about 60 minutes off from your validator's\. Set this computer's time, then try again\.$/);
});

// ---------------------------------------------------------------- a stop's and a recovery's own lines
// A stop goes on line 9 and a recovery on line 8 (rules.js): on those lines
// the check reads the first signer's own rules, none for a member of the
// account's rules as this page reads them.
test("a member co-signs a stop on line 9 and a recovery on line 8, one wallet prompt each", async () => {
  for (const [op, lane] of [["POLICY_CANCEL", 9], ["RECOVERY_START", 8]]) {
    const { wb, C: c } = await signAs(request({ op, header: { nonceLane: lane }, bytes: { nonceLane: lane } }));
    assert.equal(c.msg, null, op);
    assert.equal(signedTyped(wb).length, 1, `${op}: the wallet asked once`);
    assert.equal(signedTyped(wb)[0].message.header.nonceLane, lane);
  }
});

test("a stop whose first signer isn't a member of the account's rules is refused before any wallet prompt", async () => {
  // the first signer outside the rules as this page reads them
  const { wb, C: c } = await signAs(request({ op: "POLICY_CANCEL", header: { nonceLane: 9 }, bytes: { nonceLane: 9 } }), { members: [B1, C1] });
  assert.equal(signedTyped(wb).length, 0, "the wallet was never asked");
  assert.equal(c.msg, SENTENCE);
  // the account's rules unread: refused too
  const r = request({ op: "RECOVERY_START", header: { nonceLane: 8 }, bytes: { nonceLane: 8 } });
  const unread = await signAs(r, { members: null });
  assert.equal(signedTyped(unread.wb).length, 0, "unread rules: never asked");
});
