// Rule version 10's proposals (assets/proposals.js, through rules.js and
// cosign.js): a shared wallet that pays by proposal offers Propose and
// Proposals in place of Send; a proposal is drafted from the page's own
// template and checked before the wallet signs; the proposal's page says
// what it pays, who approved and what a send would do, from the node's
// read; Approve and Send show exactly what they approve or send and wait
// for the holder's confirm; an approval is the page's own typed data,
// checked against the node's digest, and goes nowhere unless its
// transaction is signed too. The node's answers are chain-api's
// proposals.rs and policy.rs shapes, every wallet and figure made up.
//
//   node --test crates/node-ui/tools/proposals31.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
const { store } = installDom();
const K = await import("../assets/cosign.js");
const R = await import("../assets/rules.js");
const P = await import("../assets/proposals.js");
const C = await import("../assets/chain.js");

const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const A1 = "0x7a3f00000000000000000000000000000000c91e";
const B1 = "0x5eed00000000000000000000000000000000a1b2";
const OUT = "0x6c2a0000000000000000000000000000000019e7";
const SH = "0x" + "5e".repeat(32);
const ID1 = "0x" + "1d".repeat(32);
const PID = "0x" + "9a".repeat(32);
const CUR = "0x" + "80".repeat(32);
const NOW = 1797000000000;
// this computer's clock, the test's time (the whole draft check reads Date.now)
Date.now = () => NOW;
const API = "/api/v1/chain/id";
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };
const APPROVAL = "0x" + "e1".repeat(32) + "21".repeat(32) + "1b";
const TXSIG = "0x" + "a1".repeat(32) + "11".repeat(32) + "1c";
const UNSIGNED = "0x" + "01" + "ab".repeat(180);
const lc = (x) => String(x).toLowerCase();

// ---------------------------------------------------------------- the node's answers
const TX_TYPES = (primary, body, extra = {}) => ({
  EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }],
  [primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${primary}Body` }],
  TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })),
  [`${primary}Body`]: body.map(([name, type]) => ({ name, type })),
  ...Object.fromEntries(Object.entries(extra).map(([k, v]) => [k, v.map(([name, type]) => ({ name, type }))])),
});
const SPEC = {
  PROPOSAL_CREATE: ["ProposalCreate", [["account", "bytes32"], ["expiresAt", "uint64"], ["opType", "uint16"], ["action", "BalanceTransferBody"]], { BalanceTransferBody: C.TRANSFER_BODY }],
  PROPOSAL_APPROVE: ["ProposalApprove", [["proposalId", "bytes32"], ["approvals", "bytes[]"]], {}],
  PROPOSAL_EXECUTE: ["ProposalExecute", [["proposalId", "bytes32"], ["repReads", "RepRead[]"]], { RepRead: [["node", "uint8"], ["approver", "uint32"]] }],
};
function typedOf(op, body, o = {}) {
  const [primary, fields, extra] = SPEC[op];
  const header = { ruleVersion: 10, principal: ID1, keyType: 1, keyId: C.addressWord(A1), authRef: Z, nonceLane: 0, nonce: "3", notBefore: String(NOW - 60000), expiresAt: String(NOW + (o.validForMs || 3600000)), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: o.feeLimit || "90000000000000000", maxWork: "300000", tipPerRU: "0" };
  return { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: primary, types: TX_TYPES(primary, fields, extra), message: { header, body } };
}
// The node's reading of a proposal step signed (or not yet) by A1 for ID1:
// one wallet's transaction.
function reading(typed, op, sigs, effect) {
  const signed = sigs.length > 0;
  return {
    txId: C.eip712Digest(typed), opType: 0, opName: op, opVersion: 1, typedData: typed, header: typed.message.header, admission: null,
    principal: { id: ID1, kind: "identity", status: "active", handle: "tester" }, entry0: A1, joiner: null, class: null,
    rule: { kind: "one" }, signatures: signed ? [{ address: A1, role: 0, ok: true, problem: null }] : [], complete: signed,
    submit: signed ? [{ role: 0, keyType: 1, sig: sigs[0] }] : [], room: 0, workOk: true,
    window: { notBefore: String(NOW - 60000), expiresAt: String(NOW + 3600000), nowMs: String(NOW), state: "open" },
    nonce: { lane: 0, nonce: "3", next: "3", state: "ready" },
    fee: { maxFee: "90000000000000000", maxWork: "300000", sizeBytes: 300, payer: { kind: "identity", account: ID1 } },
    effect, ready: signed,
  };
}
const tree = { op: "all", of: [{ op: "all", of: [{ op: "member", member: 0 }, { op: "member", member: 1 }] }, { op: "delay", hours: 48 }] };
const POLICY = (direct) => ({ version: 1, members: [A1, B1].map((address, index) => ({ index, address })), recovery: false,
  rules: [{ class: "money", tree: direct ? R.thresholdTree(2, 2) : tree, direct, fewest: 2, most: 2, alone: [] }, { class: "policy", tree: R.thresholdTree(2, 2), direct: true, fewest: 2, most: 2, alone: [] }] });
const ACCT = (direct = false) => ({ account: SH, kind: "shared", status: "active", seq: "0", balance: { asset: CUR, available: "100000000000000000000" }, policy: POLICY(direct), pending: null });
// A proposal of SH, as GET /v1/proposal/{id} reads it.
function proposalRead(o = {}) {
  const p = {
    account: SH, status: "open", takesApprovals: true, closedWhy: null,
    action: { opType: "0x0901", assetId: CUR, amount: "25000000000000000000", recipientKind: 2, recipient: C.addressWord(OUT), to: { kind: "address", address: OUT }, memo: Z },
    creator: { member: true }, ruleVersion: 10, createdMs: String(NOW - 3600000), expiresMs: String(NOW + 7 * 86400000), queuedMs: "0",
    memberApprovals: 1, approvals: 1, members: [{ address: A1, approved: false }, { address: B1, approved: true }], approvers: [ID1],
    weights: [], snapshotTotal: "0", execute: "notYet", repChecked: "none", proposals: true, ...o,
  };
  const digest = C.eip712Digest(P.approveTyped(PID, p, NET));
  p.approve = { networkId: NET, proposalId: PID, account: SH, opType: 2305, expiresAt: p.expiresMs, digest, ...(o.approve || {}) };
  return p;
}

let sent = [];
let reply = {};
function serve() {
  sent = [];
  reply = {};
  reply[`${API}/identities/by-wallet/${A1}?at=head`] = () => [200, { read: {}, data: { principalId: ID1, handle: "tester" } }];
  for (const w of [A1, B1]) reply[`${API}/wallets/${w}?at=head`] = () => [404, { error: { code: "no_rules", message: "no rules" } }];
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const r = reply[path];
    const [status, out] = r ? r(body) : [404, { error: { code: "not_found", message: "none" } }];
    return { ok: status < 400, status, json: async () => out };
  };
}
// A wallet like MetaMask: each call recorded; the approval's typed data
// signed with APPROVAL, a transaction's with TXSIG.
function wallet(account, name = "MetaMask") {
  const w = { calls: [], account, refuse: null };
  w.provider = { request: async ({ method, params }) => {
    w.calls.push([method, params]);
    if (method === "eth_requestAccounts") return [w.account];
    const t = JSON.parse(params[1]);
    if (w.refuse === t.primaryType) throw Object.assign(new Error("denied"), { code: 4001 });
    return t.primaryType === "ApproveProposal" ? APPROVAL : TXSIG;
  } };
  w.info = { name, uuid: name };
  return w;
}
// The node's reading of a PROPOSAL_APPROVE draft: the page's stand-in (65
// zero bytes) recovers no wallet; any other approval reads as `real`.
const STAND_IN = "0x" + "00".repeat(65);
const approveReading = (typed, sigs, real) => {
  const standIn = (typed.message.body.approvals || [])[0] === STAND_IN;
  const effect = standIn
    ? { kind: "proposal_approve", proposal: PID, account: SH, approvers: [{ address: null, member: false, ownRules: false }], closedWhy: null, fails: { code: "0x220c", name: "PROPOSAL_APPROVAL_INVALID", detail: 131073 } }
    : { closedWhy: null, ...real };
  return reading(typed, "PROPOSAL_APPROVE", sigs, effect);
};
const signed = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4").map(([, p]) => JSON.parse(p[1]));
// GET /chain's base fees: every honest fee limit here well inside what they
// allow for its work and size (the whole draft check refuses a fee limit far
// above them, and fails closed without them)
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const CHAIN = { state: "live", network_id: NET, rule_version: 10, currency: { symbol: "$fake6529", asset_id: CUR, decimals: 18, test: true }, fees: { base: BASE_FEES } };
const OPS10 = { ruleVersion: 10, currencyAsset: CUR, maxProposalMs: String(30 * 86400000), maxApprovalsPerTx: 43, ops: ["BALANCE_TRANSFER", "POLICY_SET", "SHARED_CREATE", "PROPOSAL_CREATE", "PROPOSAL_APPROVE", "PROPOSAL_EXECUTE"].map((name) => ({ name })) };
// a fresh tab: no change an earlier test sent is still on its way in it (pending.js)
const newTab = () => { window.sessionStorage.removeItem("validator.identity.sent"); window.sessionStorage.removeItem("validator.pending.sent"); };
const state = (o = {}) => (newTab(), { session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: B1 }, now: () => NOW / 1000, idv: { ops: OPS10, tx: {} }, rulesPreMs: 0, ...o });
const actions = () => { const A = { went: null, flashed: null, rerender() {}, go(p) { A.went = p; }, flash(t) { A.flashed = t; } }; return A; };
const press = (main, text) => { const b = all(main, "button").find((x) => textOf(x).includes(text) && !x.hasAttribute("disabled")); assert.ok(b, `a button ${text}`); b.click(); };
const flow = (S, w, form = {}) => { S.rf = { wallet: w, account: A1, phase: "idle", msg: null, req: 0, form, ask: {}, pre: null, path: S.path }; };
const page = (S, A) => textOf(R.rulesPage(S, A).main);

// ---------------------------------------------------------------- the shared wallet
test("a shared wallet that pays by proposal offers Propose and Proposals, not Send; one that co-signs keeps Send", () => {
  serve();
  const S = state({ path: `/shared/${SH}`, rv: { shared: { [SH]: ACCT(false) }, wallets: {} } });
  const t = page(S, actions());
  assert.match(t, /Propose a payment/);
  assert.match(t, /Proposals/);
  assert.doesNotMatch(t, /Send \$fake6529/);
  assert.match(t, /pays by proposal: a member proposes a payment, the members approve it, and anyone of them sends it once the rule is met/);
  const S2 = state({ path: `/shared/${SH}`, rv: { shared: { [SH]: ACCT(true) }, wallets: {} } });
  const t2 = page(S2, actions());
  assert.match(t2, /Send \$fake6529/);
  assert.doesNotMatch(t2, /Propose a payment/);
  assert.equal(P.byProposal(POLICY(false)), true);
  assert.equal(P.byProposal(POLICY(true)), false);
  // the propose screen of a co-signing wallet says so and drafts nothing
  const S3 = state({ path: `/shared/${SH}/propose`, rv: { shared: { [SH]: ACCT(true) }, wallets: {} } });
  assert.match(page(S3, actions()), /This shared wallet pays by co-signing, so it takes no proposals/);
  assert.equal(sent.length, 0);
});

// ---------------------------------------------------------------- propose
test("propose: drafted from the page's own template, the wallet shown the shared wallet and the payment, then sent", async () => {
  serve();
  store.clear();
  const S = state({ path: `/shared/${SH}/propose`, rv: { shared: { [SH]: ACCT(false) }, wallets: {} } });
  const A = actions();
  const w = wallet(A1);
  flow(S, w, { to: OUT, amt: "25", days: 7 });
  let typed = null;
  reply[`${API}/draft`] = (b) => { typed = typedOf(b.opType, b.body, b); return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "90000000000000000" }, feePayer: { kind: "identity", account: ID1 } } }]; };
  const effect = (b) => ({ kind: "proposal_create", proposal: PID, account: SH, amount: b.action.amount, recipientKind: 2, recipient: b.action.recipient, expiresAt: b.expiresAt, fails: null });
  reply[`${API}/describe`] = (b) => [200, { read: {}, data: reading(typed, "PROPOSAL_CREATE", b.signatures.map((s) => s.sig), effect(typed.message.body)) }];
  reply[`${API}/submit`] = () => [200, { read: {}, data: { txId: C.eip712Digest(typed), accepted: true } }];
  R.rulesPage(S, A);
  await settle();
  R.rulesPage(S, A);
  await settle();
  const t = page(S, A);
  assert.match(t, /^Propose a payment The members approve it over the coming days/);
  assert.match(t, /Before it pays, its rule needs both .* and a wait of 2 days after the approvals\./);
  assert.match(t, /It pays only when someone sends it after the wait and before the proposal closes\. The approvals and the wait must both finish before the proposal closes\./);
  assert.match(t, /A member of this shared wallet\. Its identity pays the fee\./);
  const draft = sent.find(([p]) => p.endsWith("/draft"))[1];
  const exp = String(S.rf.form.t0 + 7 * 86400000);
  assert.deepEqual(draft, { opType: "PROPOSAL_CREATE", principal: ID1, signer: A1, body: { account: SH, expiresAt: exp, opType: 2305, action: { assetId: CUR, amount: "25000000000000000000", recipientKind: 2, recipient: C.addressWord(OUT), memo: Z } }, validForMs: R.REQUEST_VALID_MS });
  // what the wallet shows: the shared wallet, the amount, who is paid, when approvals close
  assert.match(t, /the shared wallet that pays: 0x5e5e/);
  assert.match(t, /25 \$fake6529, written with 18 decimal places/);
  assert.match(t, new RegExp(`who receives it: ${OUT}`));
  assert.match(t, /approvals close /);
  assert.ok(!sent.some(([p]) => p.endsWith("/submit")), "nothing sent before Sign");
  assert.equal(signed(w).length, 0);
  press(R.rulesPage(S, A).main, "Sign with MetaMask");
  await settle();
  assert.deepEqual(signed(w).map((x) => x.primaryType), ["ProposalCreate"]);
  const sub = sent.filter(([p]) => p.endsWith("/submit"));
  assert.equal(sub.length, 1);
  assert.deepEqual(sub[0][1].signatures, [{ role: 0, keyType: 1, sig: TXSIG }]);
  assert.equal(A.went, `/shared/${SH}/proposals`);
});

test("propose: a draft that pays someone else never reaches the wallet; a wallet in no identity can't propose", async () => {
  serve();
  store.clear();
  const S = state({ path: `/shared/${SH}/propose`, rv: { shared: { [SH]: ACCT(false) }, wallets: {} } });
  const A = actions();
  const w = wallet(A1);
  flow(S, w, { to: OUT, amt: "25" });
  let typed = null;
  reply[`${API}/draft`] = (b) => { typed = typedOf(b.opType, { ...b.body, action: { ...b.body.action, recipient: C.addressWord(B1) } }, b); return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "90000000000000000" }, feePayer: { kind: "identity", account: ID1 } } }]; };
  reply[`${API}/describe`] = (b) => [200, { read: {}, data: reading(typed, "PROPOSAL_CREATE", b.signatures.map((s) => s.sig), { kind: "proposal_create", fails: null }) }];
  R.rulesPage(S, A);
  await settle();
  R.rulesPage(S, A);
  await settle();
  press(R.rulesPage(S, A).main, "Sign with MetaMask");
  await settle();
  // one sentence, checkRulesDraft's reason for Details
  assert.equal(S.rf.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
  assert.equal(S.rf.why, "its body isn't the one you chose");
  assert.equal(signed(w).length, 0);
  assert.ok(!sent.some(([p]) => p.endsWith("/submit")));
  // a wallet the chain puts in no identity: Sign stays off, nothing drafted
  serve();
  reply[`${API}/identities/by-wallet/${A1}?at=head`] = () => [404, { error: { code: "not_found", message: "none" } }];
  const S2 = state({ path: `/shared/${SH}/propose`, rv: { shared: { [SH]: ACCT(false) }, wallets: {} } });
  flow(S2, wallet(A1), { to: OUT, amt: "25" });
  R.rulesPage(S2, A);
  await settle();
  const t = page(S2, A);
  assert.match(t, /This wallet isn't in an identity\. A proposal is made by a wallet of an identity, which pays its fee\./);
  assert.ok(!sent.some(([p]) => p.endsWith("/draft")), "no draft for a wallet that can't propose");
});

test("propose: the chain's refusal read before signing is said plainly, and nothing is signed", async () => {
  serve();
  store.clear();
  const S = state({ path: `/shared/${SH}/propose`, rv: { shared: { [SH]: ACCT(false) }, wallets: {} } });
  const A = actions();
  const w = wallet(A1);
  flow(S, w, { to: OUT, amt: "25" });
  let typed = null;
  reply[`${API}/draft`] = (b) => { typed = typedOf(b.opType, b.body, b); return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "90000000000000000" }, feePayer: { kind: "identity", account: ID1 } } }]; };
  reply[`${API}/describe`] = (b) => [200, { read: {}, data: reading(typed, "PROPOSAL_CREATE", b.signatures.map((s) => s.sig), { kind: "proposal_create", fails: { code: "0x220a", name: "NOT_PROPOSAL_MODE", detail: 16842752 } }) }];
  R.rulesPage(S, A);
  await settle();
  R.rulesPage(S, A);
  await settle();
  assert.match(page(S, A), /This shared wallet pays by co-signing, not by proposal, so the chain would refuse it\./);
  assert.equal(all(R.rulesPage(S, A).main, "button").filter((b) => textOf(b).includes("Sign with MetaMask") && !b.hasAttribute("disabled")).length, 0, "Sign is off");
  assert.equal(signed(w).length, 0);
});

// ---------------------------------------------------------------- a proposal's page
test("a proposal's page: what it pays, who approved, what a send would do, from the node's read", () => {
  serve();
  const read = proposalRead();
  reply[`${API}/wallets/${B1}?at=head`] = () => [200, { read: {}, data: {} }];
  const S = state({ path: `/proposal/${PID}`, rv: { shared: { [SH]: ACCT(false) }, wallets: {}, props: { [PID]: read } } });
  const t = page(S, actions());
  assert.match(t, /^Proposed payment 25 \$fake6529 from shared wallet 0x5e5e…5e5e to 0x6c2a/);
  assert.match(t, /Status Waiting for approvals/);
  assert.match(t, /Its rule needs both .* and a wait of 2 days after the approvals\./);
  assert.match(t, /Approved/);
  assert.match(t, /Not yet/);
  assert.match(t, /Its rule isn't met yet\./);
  // a closed one says why, and offers nothing
  const shut = proposalRead({ takesApprovals: false, closedWhy: "rulesChanged", execute: "closed" });
  const S2 = state({ path: `/proposal/${PID}`, rv: { shared: { [SH]: ACCT(false) }, wallets: {}, props: { [PID]: shut } } });
  flow(S2, wallet(A1));
  const t2 = page(S2, actions());
  assert.match(t2, /The shared wallet's signing rules changed since it was proposed, so it can't be approved or paid\./);
  assert.equal(all(R.rulesPage(S2, actions()).main, "button").filter((b) => /Approve|Send/.test(textOf(b))).length, 0);
  // what a send would do, in words
  assert.match(P.nextWords({ execute: "startsWait" }, 48), /Sending it starts the wait of 2 days; send it again once the wait is over\./);
  assert.match(P.nextWords({ execute: "carriesOut" }), /Its rule is met\. Sending it pays now\./);
  assert.match(P.nextWords({ execute: null }), /reputation/);
  assert.equal(P.proposalRuleWords({ op: "weight", code: 16 }, [], () => null), "approvers holding enough TDH");
});

test("approve: nothing goes to the node or the wallet until the confirm, which says exactly what is approved", async () => {
  serve();
  store.clear();
  const read = proposalRead();
  const S = state({ path: `/proposal/${PID}`, rv: { shared: { [SH]: ACCT(false) }, wallets: {}, props: { [PID]: read } } });
  const A = actions();
  const w = wallet(A1);
  flow(S, w);
  R.rulesPage(S, A);
  await settle();
  const before = sent.length;
  press(R.rulesPage(S, A).main, "Approve");
  await settle();
  const t = page(S, A);
  assert.match(t, new RegExp(`You approve Proposal ${PID} Shared wallet ${SH} Pays 25 \\$fake6529 To ${OUT}`));
  assert.match(t, /MetaMask asks twice: first to sign your approval of these terms, then the transaction that records it, whose fee your identity pays\. Your approval goes to this validator to build that transaction: once you sign it, anyone holding it can record it until approvals close, so sign it only if you mean to approve\./);
  assert.equal(signed(w).length, 0, "no wallet prompt before the confirm");
  assert.ok(sent.slice(before).every(([p, b]) => !p.endsWith("/submit") && !p.endsWith("/describe") && (!p.endsWith("/draft") || (b.body.approvals || [STAND_IN])[0] === STAND_IN)), "before the confirm only the fee's stand-in draft: nothing signed, nothing sent");
  // Cancel: back, still nothing
  press(R.rulesPage(S, A).main, "Cancel");
  await settle();
  assert.equal(S.rf.confirm, null);
  assert.equal(signed(w).length, 0);
  assert.ok(sent.every(([p, b]) => !p.endsWith("/submit") && !p.endsWith("/describe") && (!p.endsWith("/draft") || b.body.approvals[0] === STAND_IN)), "only the fee's stand-in draft: nothing signed or sent");
});

test("approve: the page's own approval, checked against the node's digest, then its transaction; sent only with both", async () => {
  serve();
  store.clear();
  const read = proposalRead();
  const S = state({ path: `/proposal/${PID}`, rv: { shared: { [SH]: ACCT(false) }, wallets: {}, props: { [PID]: read } } });
  const A = actions();
  const w = wallet(A1);
  flow(S, w);
  let typed = null;
  reply[`${API}/draft`] = (b) => { typed = typedOf(b.opType, b.body, b); return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "90000000000000000" }, feePayer: { kind: "identity", account: ID1 } } }]; };
  reply[`${API}/describe`] = (b) => [200, { read: {}, data: approveReading(typed, b.signatures.map((s) => s.sig), { kind: "proposal_approve", proposal: PID, account: SH, approvers: [{ address: A1, member: true, ownRules: false }], fails: null }) }];
  reply[`${API}/submit`] = () => [200, { read: {}, data: { txId: C.eip712Digest(typed), accepted: true } }];
  R.rulesPage(S, A);
  await settle();
  press(R.rulesPage(S, A).main, "Approve");
  await settle();
  R.rulesPage(S, A); await settle(); // the confirm shows its fee first: the draft is held to it
  press(R.rulesPage(S, A).main, "Approve with MetaMask");
  await settle();
  const asks = signed(w);
  assert.deepEqual(asks.map((x) => x.primaryType), ["ApproveProposal", "ProposalApprove"]);
  assert.equal(C.eip712Digest(asks[0]), read.approve.digest, "the wallet signs the digest the chain checks");
  assert.deepEqual(asks[0].message.action, { assetId: CUR, amount: "25000000000000000000", recipientKind: 2, recipient: C.addressWord(OUT), memo: Z });
  // every refusing check ran first, on a stand-in approval, before the wallet signed the real one
  const drafts = sent.filter(([p]) => p.endsWith("/draft")).map(([, b]) => b);
  assert.deepEqual(drafts.map((d) => d.body.approvals[0]), [STAND_IN, STAND_IN, APPROVAL], "the fee's and the checks' stand-in drafts, then the approval's");
  const draft = drafts[drafts.length - 1];
  assert.deepEqual(draft.body, { proposalId: PID, approvals: [APPROVAL] });
  assert.equal(draft.opType, "PROPOSAL_APPROVE");
  assert.equal(draft.principal, ID1);
  const sub = sent.filter(([p]) => p.endsWith("/submit"));
  assert.equal(sub.length, 1);
  assert.equal(A.went, `/proposal/${PID}`);
});

test("approve: a wrong digest, a cancelled transaction or another wallet's approval sends nothing", async () => {
  // the node's digest isn't the page's own: the wallet is never asked
  serve();
  store.clear();
  const bad = proposalRead({ approve: { digest: "0x" + "00".repeat(32) } });
  const S = state({ path: `/proposal/${PID}`, rv: { shared: { [SH]: ACCT(false) }, wallets: {}, props: { [PID]: bad } } });
  const A = actions();
  const w = wallet(A1);
  flow(S, w);
  R.rulesPage(S, A);
  await settle();
  press(R.rulesPage(S, A).main, "Approve");
  await settle();
  R.rulesPage(S, A); await settle(); // the confirm shows its fee first: the draft is held to it
  press(R.rulesPage(S, A).main, "Approve with MetaMask");
  await settle();
  assert.match(S.rf.msg, /isn't what MetaMask would approve, so it never reached MetaMask: its terms aren't the ones the chain holds\. Nothing was approved\./);
  assert.equal(signed(w).length, 0);
  assert.ok(sent.every(([p, b]) => !p.endsWith("/submit") && !p.endsWith("/describe") && (!p.endsWith("/draft") || (b.body.approvals || [STAND_IN])[0] === STAND_IN)), "nothing signed or sent");
  // the approval signed, its transaction cancelled: nothing sent
  serve();
  store.clear();
  const read = proposalRead();
  const S2 = state({ path: `/proposal/${PID}`, rv: { shared: { [SH]: ACCT(false) }, wallets: {}, props: { [PID]: read } } });
  const w2 = wallet(A1);
  w2.refuse = "ProposalApprove";
  flow(S2, w2);
  let typed = null;
  reply[`${API}/draft`] = (b) => { typed = typedOf(b.opType, b.body, b); return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "90000000000000000" }, feePayer: { kind: "identity", account: ID1 } } }]; };
  reply[`${API}/describe`] = (b) => [200, { read: {}, data: approveReading(typed, b.signatures.map((s) => s.sig), { kind: "proposal_approve", proposal: PID, account: SH, approvers: [{ address: A1, member: true, ownRules: false }], fails: null }) }];
  reply[`${API}/submit`] = () => [200, { read: {}, data: { txId: "0x01", accepted: true } }];
  R.rulesPage(S2, A);
  await settle();
  press(R.rulesPage(S2, A).main, "Approve");
  await settle();
  R.rulesPage(S2, A); await settle(); // the confirm shows its fee first: the draft is held to it
  press(R.rulesPage(S2, A).main, "Approve with MetaMask");
  await settle();
  assert.deepEqual(signed(w2).map((x) => x.primaryType), ["ApproveProposal", "ProposalApprove"]);
  assert.match(S2.rf.msg, /You cancelled in MetaMask\. The transaction wasn't sent, but your signed approval went to this validator to build it: anyone holding it can still record it until approvals close\./);
  assert.ok(!sent.some(([p]) => p.endsWith("/submit")), "the approval alone is never sent");
  // the node reads the approval as another wallet's: stopped before the transaction is signed
  serve();
  store.clear();
  const S3 = state({ path: `/proposal/${PID}`, rv: { shared: { [SH]: ACCT(false) }, wallets: {}, props: { [PID]: read } } });
  const w3 = wallet(A1);
  flow(S3, w3);
  reply[`${API}/draft`] = (b) => { typed = typedOf(b.opType, b.body, b); return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "90000000000000000" }, feePayer: { kind: "identity", account: ID1 } } }]; };
  reply[`${API}/describe`] = (b) => [200, { read: {}, data: approveReading(typed, b.signatures.map((s) => s.sig), { kind: "proposal_approve", proposal: PID, account: SH, approvers: [{ address: B1, member: true, ownRules: false }], fails: null }) }];
  R.rulesPage(S3, A);
  await settle();
  press(R.rulesPage(S3, A).main, "Approve");
  await settle();
  R.rulesPage(S3, A); await settle(); // the confirm shows its fee first: the draft is held to it
  press(R.rulesPage(S3, A).main, "Approve with MetaMask");
  await settle();
  assert.deepEqual(signed(w3).map((x) => x.primaryType), ["ApproveProposal"], "the transaction is never signed");
  assert.match(S3.rf.msg, /The approval was signed by 0x5eed…a1b2, not by the connected wallet\. The transaction wasn't sent, but your signed approval went to this validator to build it: anyone holding it can still record it until approvals close\./);
  assert.ok(!sent.some(([p]) => p.endsWith("/submit")));
});

test("send: offered once its rule is met, confirmed with what it pays, then PROPOSAL_EXECUTE from the page's template", async () => {
  serve();
  store.clear();
  const read = proposalRead({ execute: "carriesOut", members: [{ address: A1, approved: true }, { address: B1, approved: true }], memberApprovals: 2, approvals: 2 });
  const S = state({ path: `/proposal/${PID}`, rv: { shared: { [SH]: ACCT(false) }, wallets: {}, props: { [PID]: read } } });
  const A = actions();
  const w = wallet(A1);
  flow(S, w);
  let typed = null;
  reply[`${API}/draft`] = (b) => { typed = typedOf(b.opType, b.body, b); return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "90000000000000000" }, feePayer: { kind: "identity", account: ID1 } } }]; };
  reply[`${API}/describe`] = (b) => [200, { read: {}, data: reading(typed, "PROPOSAL_EXECUTE", b.signatures.map((s) => s.sig), { kind: "proposal_execute", proposal: PID }) }];
  reply[`${API}/submit`] = () => [200, { read: {}, data: { txId: C.eip712Digest(typed), accepted: true } }];
  R.rulesPage(S, A);
  await settle();
  const t = page(S, A);
  assert.match(t, /This validator reads this wallet as having approved it\./);
  assert.equal(all(R.rulesPage(S, A).main, "button").filter((b) => textOf(b) === "Approve").length, 0, "no second approval");
  press(R.rulesPage(S, A).main, "Send the payment");
  await settle();
  assert.match(page(S, A), new RegExp(`You send the payment Proposal ${PID} Shared wallet ${SH} Pays 25 \\$fake6529 To ${OUT}.*You sign only the proposal's ID: the chain pays exactly the terms its members approved, whatever this page shows, and it can't be undone`));
  assert.ok(sent.every(([p, b]) => !p.endsWith("/submit") && (!p.endsWith("/draft") || b.opType === "PROPOSAL_EXECUTE")), "before the confirm only the fee's draft: nothing signed, nothing sent");
  await settle();
  assert.match(page(S, A), /Fee up to 0\.09 \$fake6529, from your identity/, "the send's confirm shows its fee limit");
  assert.equal(signed(w).length, 0);
  press(R.rulesPage(S, A).main, "Sign with MetaMask");
  await settle();
  const draft = sent.filter(([p]) => p.endsWith("/draft")).pop()[1];
  assert.deepEqual([draft.opType, draft.body], ["PROPOSAL_EXECUTE", { proposalId: PID, repReads: [] }]);
  assert.equal(sent.filter(([p]) => p.endsWith("/submit")).length, 1);
  assert.equal(A.went, `/proposal/${PID}`);
});

test("members whose wallets can't approve yet are told so; a page with no wallet says which wallet approves", () => {
  serve();
  reply[`${API}/wallets/${A1}?at=head`] = () => [200, { read: {}, data: { policy: {} } }];
  const read = proposalRead();
  const S = state({ path: `/proposal/${PID}`, rv: { shared: { [SH]: ACCT(false) }, wallets: {}, props: { [PID]: read } } });
  S.rf = { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, ask: { [`pk:${A1}`]: { at: Date.now(), value: true } }, pre: null, path: S.path };
  const t = page(S, actions());
  assert.match(t, /Its wallet has signing rules of its own, which can't approve proposals yet\. For now members approve with a wallet app in their browser\./);
  assert.match(t, /Connect the wallet you approve with, from a wallet app in your browser\. A 6529 wallet with a passkey or a recovery code, or any wallet with signing rules of its own, can't approve proposals yet\./);
});

test("the list: open ones first, each with what it pays and its approvals; the reads ask the node's two routes", () => {
  serve();
  const rows = [
    { proposalId: PID, ...proposalRead() },
    { proposalId: "0x" + "9b".repeat(32), ...proposalRead({ status: "ended", takesApprovals: false, closedWhy: "ended" }) },
  ];
  const S = state({ path: `/shared/${SH}/proposals`, rv: { shared: { [SH]: ACCT(false) }, wallets: {}, plist: { [SH]: rows } } });
  const t = page(S, actions());
  assert.match(t, /Proposals Payments proposed from shared wallet 0x5e5e…5e5e, open ones first, as this validator reads them\./);
  assert.match(t, /25 \$fake6529 to 0x6c2a.* Waiting for approvals\. 1 member approved/);
  assert.match(t, /Ended: its time ran out/);
  // the reads: the list on its page; the proposal, then its shared wallet
  const asked = [];
  const get = (k, path) => asked.push(path);
  P.proposalReads({ path: `/shared/${SH}/proposals`, rv: { shared: {}, wallets: {} } }, get, () => {}, () => {});
  P.proposalReads({ path: `/proposal/${PID}`, rv: { shared: {}, wallets: {}, props: { [PID]: { account: SH } } } }, get, () => {}, () => {});
  assert.deepEqual(asked, [`${API}/shared/${SH}/proposals?at=head`, `${API}/proposal/${PID}?at=head`, `${API}/shared/${SH}?at=head`]);
});

test("the three operations' typed data pass the page's own template check; records read in plain words", () => {
  const now = NOW;
  for (const [op, body] of [
    ["PROPOSAL_CREATE", { account: SH, expiresAt: String(now + 86400000), opType: 2305, action: { assetId: CUR, amount: "1", recipientKind: 2, recipient: C.addressWord(OUT), memo: Z } }],
    ["PROPOSAL_APPROVE", { proposalId: PID, approvals: [APPROVAL] }],
    ["PROPOSAL_EXECUTE", { proposalId: PID, repReads: [] }],
  ]) {
    const typed = typedOf(op, body);
    assert.deepEqual(K.checkRequestTyped(typed, { opName: op, txId: C.eip712Digest(typed), networkId: NET, mainnet: false }), [], op);
  }
  assert.deepEqual(R.ruleRecordLines("0x0108", { body: { proposal: PID, account: SH, action: { amount: "25000000000000000000" } } }, { cur: "$fake6529" }), [`Pays 25 $fake6529 from shared wallet 0x5e5e…5e5e once it's approved.`, `Proposal 0x9a9a…9a9a.`]);
  assert.deepEqual(R.ruleRecordLines("0x0109", { body: { proposal: PID, approvals: 1 } }, {}), ["Approves proposal 0x9a9a…9a9a."]);
  assert.deepEqual(R.ruleRecordLines("0x010c", { body: { proposalId: PID } }, {}), ["Sends proposal 0x9a9a…9a9a, once its rule is met."]);
  assert.equal(K.failWords({ name: "PROPOSAL_CLOSED" }, "proposal_approve"), "This proposal no longer takes approvals: it was paid or cancelled, or its time ran out.");
  assert.equal(K.failWords({ name: "NOT_FOUND" }, "policy_cancel"), "Nothing of that kind is waiting, so there is nothing to cancel.");
});

test("an approval from a wallet with signing rules of its own is left out before anyone pays for a failed batch", async () => {
  // the node's reading of PROPOSAL_APPROVE says the approval's wallet has
  // rules of its own: the chain would fail the batch 0x220C, so the
  // transaction is never signed or sent
  serve();
  store.clear();
  const read = proposalRead();
  const S = state({ path: `/proposal/${PID}`, rv: { shared: { [SH]: ACCT(false) }, wallets: {}, props: { [PID]: read } } });
  const A = actions();
  const w = wallet(A1);
  flow(S, w);
  let typed = null;
  reply[`${API}/draft`] = (b) => { typed = typedOf(b.opType, b.body, b); return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "90000000000000000" }, feePayer: { kind: "identity", account: ID1 } } }]; };
  reply[`${API}/describe`] = (b) => [200, { read: {}, data: approveReading(typed, b.signatures.map((s) => s.sig), { kind: "proposal_approve", proposal: PID, account: SH, approvers: [{ address: A1, member: true, ownRules: true }], fails: { code: "0x220c", name: "PROPOSAL_APPROVAL_INVALID", detail: 131073 } }) }];
  R.rulesPage(S, A);
  await settle();
  press(R.rulesPage(S, A).main, "Approve");
  await settle();
  R.rulesPage(S, A); await settle(); // the confirm shows its fee first: the draft is held to it
  press(R.rulesPage(S, A).main, "Approve with MetaMask");
  await settle();
  assert.deepEqual(signed(w).map((x) => x.primaryType), ["ApproveProposal"], "the transaction is never signed");
  assert.match(S.rf.msg, /This wallet has signing rules of its own, so it can't approve proposals yet\. Connect a wallet without rules of its own, such as one a wallet app in your browser holds alone\. The transaction wasn't sent, but your signed approval went to this validator/);
  assert.ok(!sent.some(([p]) => p.endsWith("/submit")));
  // a connected wallet the chain shows with rules of its own isn't offered Approve
  serve();
  const S2 = state({ path: `/proposal/${PID}`, rv: { shared: { [SH]: ACCT(false) }, wallets: {}, props: { [PID]: read } } });
  flow(S2, wallet(A1));
  S2.rf.ask[`pk:${A1}`] = { at: Date.now(), value: true };
  S2.rf.ask[`i:${A1}`] = { at: Date.now(), value: { principalId: ID1 } };
  const t = page(S2, actions());
  assert.match(t, /This wallet has signing rules of its own, so it can't approve proposals yet\. Connect a wallet without rules of its own, such as one a wallet app in your browser holds alone\. Members and other holders approve the same way\./);
  assert.equal(all(R.rulesPage(S2, actions()).main, "button").filter((b) => textOf(b) === "Approve").length, 0);
});

// The most approvals one PROPOSAL_APPROVE carries is the chain's own figure,
// read from the node's ops (chain-api's maxApprovalsPerTx, which chain-api's
// policy test pins to chain-tx's proposals::MAX_APPROVALS_PER_TX_WALLET_RULES,
// 43 under the wallet rules); the page holds no figure of its own. The page
// sends one approval a transaction today, so this guards a later batch: a
// batch never passes the node's figure, and with no figure nothing is sent.
test("the approvals a transaction carries are the node's figure, never the page's", async () => {
  assert.equal(P.approvalsCap(state()), 43);
  assert.equal(P.approvalsCap(state({ idv: { ops: { ...OPS10, maxApprovalsPerTx: 44 } } })), 44);
  assert.equal(P.approvalsCap(state({ idv: { ops: { ...OPS10, maxApprovalsPerTx: undefined } } })), 0);
  const src = (await import("node:fs")).readFileSync(new URL("../assets/proposals.js", import.meta.url), "utf8");
  assert.doesNotMatch(src.replace(/\/\/.*$/gm, ""), /\b4[34]\b/, "no cap written into the page");
  // with no figure from the node, Approve stops before the wallet is asked
  serve();
  store.clear();
  const read = proposalRead();
  const S = state({ path: `/proposal/${PID}`, idv: { ops: { ...OPS10, maxApprovalsPerTx: undefined }, tx: {} }, rv: { shared: { [SH]: ACCT(false) }, wallets: {}, props: { [PID]: read } } });
  const A = actions();
  const w = wallet(A1);
  flow(S, w);
  R.rulesPage(S, A);
  await settle();
  press(R.rulesPage(S, A).main, "Approve");
  await settle();
  R.rulesPage(S, A); await settle(); // the confirm shows its fee first: the draft is held to it
  press(R.rulesPage(S, A).main, "Approve with MetaMask");
  await settle();
  assert.match(S.rf.msg, /didn't say how many approvals a transaction takes/);
  assert.equal(signed(w).length, 0);
  assert.ok(sent.every(([p, b]) => !p.endsWith("/submit") && !p.endsWith("/describe") && (!p.endsWith("/draft") || (b.body.approvals || [STAND_IN])[0] === STAND_IN)), "nothing signed or sent");
});

// ---------------------------------------------------------------- the security review's cases, fixed
// Each of these was a hole at 92a28e0cf (the review's PoCs, which now fail);
// here each is held shut.
const EVIL = "0xbad0000000000000000000000000000000000bad";
const pageOf = (read, o = {}) => state({ path: `/proposal/${PID}`, rv: { shared: { [SH]: ACCT(false) }, wallets: {}, props: { [PID]: read } }, ...o });
const draftOk = () => { let typed = null; reply[`${API}/draft`] = (b) => { typed = typedOf(b.opType, b.body, b); return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "90000000000000000" }, feePayer: { kind: "identity", account: ID1 } } }]; }; return () => typed; };

test("M1: who is paid comes from the signed recipient; a read whose words disagree takes no approval", async () => {
  serve();
  store.clear();
  // the real proposal pays EVIL; the read's display field says OUT
  const read = proposalRead({ action: { opType: "0x0901", assetId: CUR, amount: "25000000000000000000", recipientKind: 2, recipient: C.addressWord(EVIL), to: { kind: "address", address: OUT }, memo: Z } });
  const S = pageOf(read);
  const A = actions();
  const w = wallet(A1);
  flow(S, w);
  R.rulesPage(S, A);
  await settle();
  const t = page(S, A);
  assert.match(t, new RegExp(`from shared wallet 0x5e5e…5e5e to ${EVIL}`), "the header names the signed payee");
  assert.doesNotMatch(t, new RegExp(OUT), "the node's word for the payee is shown nowhere");
  assert.match(t, /This validator's words for who is paid don't match the recipient the proposal signs, so it can't be approved or sent from here\./);
  assert.equal(all(R.rulesPage(S, A).main, "button").filter((b) => /^(Approve|Send the payment)$/.test(textOf(b))).length, 0);
  assert.equal(signed(w).length, 0);
  // and the approval's own check refuses it too
  assert.deepEqual(P.checkApprove(P.approveTyped(PID, read, NET), PID, read, NET), ["its words for who is paid aren't the recipient it signs"]);
  assert.equal(P.toWords(read.action), EVIL);
});

test("M2: every refusing check runs before the approval is signed, and the words after it say it went out", async () => {
  // a lying node's draft of the stand-in: refused, and the wallet is never asked to approve
  serve();
  store.clear();
  const read = proposalRead();
  const S = pageOf(read);
  const A = actions();
  const w = wallet(A1);
  flow(S, w);
  reply[`${API}/draft`] = (b) => { const t2 = typedOf(b.opType, { ...b.body, approvals: [] }, b); return [200, { read: {}, data: { txId: C.eip712Digest(t2), opName: b.opType, typedData: t2, unsigned: UNSIGNED, fee: { maxFee: "1" } } }]; };
  R.rulesPage(S, A);
  await settle();
  press(R.rulesPage(S, A).main, "Approve");
  await settle();
  R.rulesPage(S, A); await settle(); // the confirm shows its fee first: the draft is held to it
  press(R.rulesPage(S, A).main, "Approve with MetaMask");
  await settle();
  assert.equal(signed(w).length, 0, "no approval signed");
  assert.ok(sent.filter(([p]) => p.endsWith("/draft")).every(([, b]) => b.body.approvals.length === 1 && b.body.approvals[0] === STAND_IN), "only the stand-in reached the node");
  assert.match(S.rf.msg, /prepared a different change from the one you asked for: its body isn't the one you chose\. So MetaMask wasn't asked to sign anything, and nothing was approved\./);
  // a proposal the node reads as closed: refused before the approval is signed
  serve();
  store.clear();
  const S2 = pageOf(read);
  const w2 = wallet(A1);
  flow(S2, w2);
  const typed = draftOk();
  reply[`${API}/describe`] = (b) => [200, { read: {}, data: reading(typed(), "PROPOSAL_APPROVE", b.signatures.map((s) => s.sig), { kind: "proposal_approve", proposal: PID, account: SH, approvers: [{ address: null, member: false, ownRules: false }], closedWhy: "rulesChanged", fails: { code: "0x2208", name: "PROPOSAL_CLOSED", detail: 65536 } }) }];
  R.rulesPage(S2, A);
  await settle();
  press(R.rulesPage(S2, A).main, "Approve");
  await settle();
  R.rulesPage(S2, A); await settle(); // the confirm shows its fee first: the draft is held to it
  press(R.rulesPage(S2, A).main, "Approve with MetaMask");
  await settle();
  assert.equal(signed(w2).length, 0);
  assert.match(S2.rf.msg, /The shared wallet's signing rules changed since it was proposed, so it can't be approved or paid\. Propose it again under the new rules\. So MetaMask wasn't asked to sign anything, and nothing was approved\./);
});

test("M3: Sign a request signs no proposal step; it points to the proposal's own page", async () => {
  serve();
  store.clear();
  const body = { account: SH, expiresAt: String(NOW + 86400000), opType: 2305, action: { assetId: CUR, amount: "900000000000000000000", recipientKind: 2, recipient: C.addressWord(EVIL), memo: Z } };
  const typed = typedOf("PROPOSAL_CREATE", body);
  const txId = C.eip712Digest(typed);
  K.keepRequest(txId, { unsigned: UNSIGNED, sigs: [TXSIG], until: NOW + 3600000, at: Date.now() });
  const d = {
    ...reading(typed, "PROPOSAL_CREATE", [TXSIG], { kind: "proposal_create", proposal: PID, account: SH, amount: body.action.amount, recipientKind: 2, recipient: body.action.recipient, expiresAt: body.expiresAt, fails: null }),
    rule: { kind: "rule", tree: { op: "all", of: [{ op: "member", member: 0 }, { op: "member", member: 1 }] }, members: [{ index: 0, address: A1, signed: true, helps: false, bound: true }, { index: 1, address: B1, signed: false, helps: true, bound: true }], fewestMore: 1, entry0Member: true, canComplete: true },
    complete: false, ready: false, room: 1,
  };
  reply[`${API}/describe`] = () => [200, { read: {}, data: d }];
  const S = state({ path: `${K.SIGN_PATH}/${txId}` });
  const A = actions();
  const w = wallet(B1);
  Object.assign(K.cos(S), { wallet: w, account: B1 });
  K.signPage(S, A);
  await settle();
  const main = K.signPage(S, A).main;
  assert.match(textOf(main), /A proposal's step is signed on the proposal's own page, which shows what it pays\. Open the proposal from its shared wallet's page\./);
  assert.equal(all(main, "button").filter((x) => /Sign with|Send it/.test(textOf(x))).length, 0, "no Sign on this page");
  assert.equal(signed(w).length, 0);
  assert.ok(K.SIGN_FIRST_ONLY.includes("PROPOSAL_APPROVE") && K.REQUEST_OPS.PROPOSAL_APPROVE, "signFirst still checks them");
});

test("S1: Approve only once the chain says the wallet has no rules of its own; a failed or pending read keeps it off", async () => {
  serve();
  store.clear();
  reply[`${API}/wallets/${A1}?at=head`] = () => [500, { error: { code: "unavailable", message: "busy" } }];
  const S = pageOf(proposalRead());
  const A = actions();
  flow(S, wallet(A1));
  R.rulesPage(S, A);
  await settle();
  assert.match(page(S, A), /This validator didn't say whether this wallet has signing rules of its own, so Approve stays off\./);
  assert.equal(all(R.rulesPage(S, A).main, "button").filter((b) => textOf(b) === "Approve").length, 0);
  // the describe's own check fails closed too: an approver with no word on its rules stops it
  assert.equal(P.approvalCounts({ effect: { kind: "proposal_approve", approvers: [{ address: A1, member: true }] } }, A1), P.OWN_RULES);
  assert.equal(P.approvalCounts({ effect: { kind: "proposal_approve", approvers: [{ address: A1, member: true, ownRules: false }] } }, A1), null);
});

test("S2: a payee kind the app can't name takes no approval or send; a memo is shown", async () => {
  serve();
  store.clear();
  const odd = proposalRead({ action: { opType: "0x0901", assetId: CUR, amount: "25000000000000000000", recipientKind: 3, recipient: "0x" + "77".repeat(32), to: { kind: "other", code: 3, word: "0x" + "77".repeat(32) }, memo: Z } });
  const S = pageOf(odd);
  const A = actions();
  flow(S, wallet(A1));
  R.rulesPage(S, A);
  await settle();
  assert.match(page(S, A), /It pays an account this app can't name, so it can't be approved or sent from here\./);
  assert.equal(all(R.rulesPage(S, A).main, "button").filter((b) => /^(Approve|Send the payment)$/.test(textOf(b))).length, 0);
  const memo = "0x" + "ab".repeat(32);
  const S2 = pageOf(proposalRead({ action: { opType: "0x0901", assetId: CUR, amount: "25000000000000000000", recipientKind: 2, recipient: C.addressWord(OUT), to: { kind: "address", address: OUT }, memo } }));
  assert.match(page(S2, actions()), new RegExp(`Memo ${memo}`));
});

test("S3: the confirm holds the terms it showed; a read that changes under it stops the signature", async () => {
  serve();
  store.clear();
  const read = proposalRead();
  const S = pageOf(read);
  const A = actions();
  const w = wallet(A1);
  flow(S, w);
  R.rulesPage(S, A);
  await settle();
  press(R.rulesPage(S, A).main, "Approve");
  await settle();
  // the 10-second refresh brings other terms
  S.rv.props[PID] = proposalRead({ action: { ...read.action, amount: "99000000000000000000" } });
  const t = page(S, A);
  assert.match(t, /You approve .*Pays 25 \$fake6529/, "the confirm keeps the terms it showed");
  assert.match(t, /The proposal changed while you were confirming, so nothing was signed\. Check it again, then confirm\./);
  assert.equal(all(R.rulesPage(S, A).main, "button").filter((b) => textOf(b).includes("Approve with")).length, 0);
  assert.equal(signed(w).length, 0);
});

test("S5: the page's approval template gives the chain's own vector digest", () => {
  const v = JSON.parse(readFileSync(new URL("../../chain-tx/vectors/spec/chain-spec-vectors.json", import.meta.url), "utf8"));
  let tx = null;
  const walk = (x) => { if (!x || typeof x !== "object" || tx) return; if (x.PROPOSAL_CREATE && x.PROPOSAL_APPROVE && x.PROPOSAL_APPROVE.approvalDigest) { tx = x; return; } for (const k of Object.keys(x)) walk(x[k]); };
  walk(v);
  assert.ok(tx, "the vectors hold a PROPOSAL_APPROVE");
  const b = tx.PROPOSAL_CREATE.body;
  // the vectors' network and amount, as the chain's own test reads them
  const net = "0x25e6b17a932ef0ac9ee3d4931c7fa43f6a90758493f8939617d28dbfe043a070";
  const p = { account: b.account, expiresMs: String(b.expiresAt), action: { ...b.action, amount: "10000000000000000000" } };
  assert.equal(C.eip712Digest(P.approveTyped(tx.PROPOSAL_APPROVE.body.proposalId, p, net)), tx.PROPOSAL_APPROVE.approvalDigest);
});

test("S6: a proposal's record names who it pays, from the signed body", () => {
  const typedBody = { account: SH, action: { amount: "25000000000000000000", recipientKind: 2, recipient: C.addressWord(OUT) } };
  assert.deepEqual(R.ruleRecordLines("0x0108", { body: typedBody }, { cur: "$fake6529" }), [`Pays 25 $fake6529 from shared wallet 0x5e5e…5e5e to ${OUT} once it's approved.`]);
  const decoded = { proposal: PID, account: SH, action: { type: "balance_transfer", amount: "25000000000000000000", recipient_kind: "address", recipient: OUT } };
  assert.deepEqual(R.ruleRecordLines("0x0108", { body: decoded }, { cur: "$fake6529" }), [`Pays 25 $fake6529 from shared wallet 0x5e5e…5e5e to ${OUT} once it's approved.`, "Proposal 0x9a9a…9a9a."]);
});

test("the confirms show the fee limit from a draft of the step itself; nothing is signed for it", async () => {
  serve();
  store.clear();
  const S = pageOf(proposalRead());
  const A = actions();
  const w = wallet(A1);
  flow(S, w);
  draftOk();
  R.rulesPage(S, A);
  await settle();
  press(R.rulesPage(S, A).main, "Approve");
  await settle();
  R.rulesPage(S, A);
  await settle();
  assert.match(page(S, A), /Fee up to 0\.09 \$fake6529, from your identity/);
  assert.equal(signed(w).length, 0);
  assert.ok(!sent.some(([p]) => p.endsWith("/submit")));
});

test("after the approval is signed, a failed draft of its transaction says the approval went out", async () => {
  serve();
  store.clear();
  const S = pageOf(proposalRead());
  const A = actions();
  const w = wallet(A1);
  flow(S, w);
  let typed = null;
  // the stand-in drafts answer; the draft carrying the real approval fails
  reply[`${API}/draft`] = (b) => {
    if (b.body.approvals[0] !== STAND_IN) return [503, { error: { code: "unavailable", message: "busy" } }];
    typed = typedOf(b.opType, b.body, b);
    return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "90000000000000000" }, feePayer: { kind: "identity", account: ID1 } } }];
  };
  reply[`${API}/describe`] = (b) => [200, { read: {}, data: approveReading(typed, b.signatures.map((s) => s.sig), { kind: "proposal_approve", proposal: PID, account: SH, approvers: [{ address: A1, member: true, ownRules: false }], fails: null }) }];
  R.rulesPage(S, A);
  await settle();
  press(R.rulesPage(S, A).main, "Approve");
  await settle();
  R.rulesPage(S, A); await settle(); // the confirm shows its fee first: the draft is held to it
  press(R.rulesPage(S, A).main, "Approve with MetaMask");
  await settle();
  assert.deepEqual(signed(w).map((x) => x.primaryType), ["ApproveProposal"]);
  assert.match(S.rf.msg, /anyone holding it can still record it until approvals close\./);
  assert.ok(!sent.some(([p]) => p.endsWith("/submit")));
});

test("a proposal's page drops the background draft another screen left, so its fee is never read as this step's", () => {
  serve();
  const S = pageOf(proposalRead());
  S.rf = { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: { key: "x", state: "ok", draft: { fee: { maxFee: "1" } } }, path: `/shared/${SH}/propose` };
  R.rulesPage(S, actions());
  assert.equal(S.rf.pre, null);
});

test("after the approval is signed, a refused send says the approval went out", async () => {
  serve();
  store.clear();
  const S = pageOf(proposalRead());
  const A = actions();
  const w = wallet(A1);
  flow(S, w);
  let typed = null;
  reply[`${API}/draft`] = (b) => { typed = typedOf(b.opType, b.body, b); return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "90000000000000000" }, feePayer: { kind: "identity", account: ID1 } } }]; };
  reply[`${API}/describe`] = (b) => [200, { read: {}, data: approveReading(typed, b.signatures.map((s) => s.sig), { kind: "proposal_approve", proposal: PID, account: SH, approvers: [{ address: A1, member: true, ownRules: false }], fails: null }) }];
  reply[`${API}/submit`] = () => [400, { error: { code: "rejected", message: "0x0305 FEE_UNCOVERED, detail 0" } }];
  R.rulesPage(S, A);
  await settle();
  press(R.rulesPage(S, A).main, "Approve");
  await settle();
  R.rulesPage(S, A); await settle(); // the confirm shows its fee first: the draft is held to it
  press(R.rulesPage(S, A).main, "Approve with MetaMask");
  await settle();
  assert.deepEqual(signed(w).map((x) => x.primaryType), ["ApproveProposal", "ProposalApprove"]);
  assert.equal(sent.filter(([p]) => p.endsWith("/submit")).length, 1);
  assert.equal(S.rf.msg, "The account that pays can't cover the fee. The chain didn't take the transaction, but your signed approval went to this validator to build it: anyone holding it can still record it until approvals close.");
  assert.doesNotMatch(S.rf.msg, /Nothing was changed/);
});


test("a fee draft the page can't check, or none, shows no figure; the approval's confirm says it asks again", async () => {
  // a draft as the node makes it, but its fee isn't the 0.09 its signature
  // would hold (with the same fee it shows 0.09: the confirm tests above)
  const other = (b) => { const typed = typedOf(b.opType, b.body, b); return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "10000000000000000" }, feePayer: { kind: "identity", account: ID1 } } }]; };
  for (const out of [[200, { read: {}, data: null }], [200, { read: {}, data: { opName: "PROPOSAL_APPROVE", fee: { maxFee: "1" } } }], [503, { error: { code: "unavailable", message: "busy" } }], other]) {
    serve();
    store.clear();
    const S = pageOf(proposalRead());
    const A = actions();
    const w = wallet(A1);
    flow(S, w);
    reply[`${API}/draft`] = typeof out === "function" ? out : () => out;
    R.rulesPage(S, A);
    await settle();
    press(R.rulesPage(S, A).main, "Approve");
    await settle();
    R.rulesPage(S, A);
    await settle();
    const t = page(S, A);
    assert.match(t, /Fee this validator couldn't work it out yet; it asks again when you approve/, JSON.stringify(out));
    assert.doesNotMatch(t, /Fee up to/);
    assert.equal(signed(w).length, 0);
  }
});

test("a fee draft the page can't check, or none, shows no figure; the send's confirm says it asks again when you send", async () => {
  const other = (b) => { const typed = typedOf(b.opType, b.body, b); return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "10000000000000000" }, feePayer: { kind: "identity", account: ID1 } } }]; };
  for (const out of [[200, { read: {}, data: null }], [200, { read: {}, data: { opName: "PROPOSAL_EXECUTE", fee: { maxFee: "1" } } }], [503, { error: { code: "unavailable", message: "busy" } }], other]) {
    serve();
    store.clear();
    const read = proposalRead({ execute: "carriesOut", members: [{ address: A1, approved: true }, { address: B1, approved: true }], memberApprovals: 2, approvals: 2 });
    const S = state({ path: `/proposal/${PID}`, rv: { shared: { [SH]: ACCT(false) }, wallets: {}, props: { [PID]: read } } });
    const A = actions();
    const w = wallet(A1);
    flow(S, w);
    reply[`${API}/draft`] = typeof out === "function" ? out : () => out;
    R.rulesPage(S, A);
    await settle();
    press(R.rulesPage(S, A).main, "Send the payment");
    await settle();
    R.rulesPage(S, A);
    await settle();
    const t = page(S, A);
    assert.match(t, /Fee this validator couldn't work it out yet; it asks again when you send/, JSON.stringify(out));
    assert.doesNotMatch(t, /when you approve|your wallet shows the limit/);
    assert.doesNotMatch(t, /Fee up to/);
    assert.equal(signed(w).length, 0);
  }
});

// A node whose fee limit is `limit.v` when a draft is asked, for both steps.
function feeNode(limit) {
  let typed = null;
  reply[`${API}/draft`] = (b) => { typed = typedOf(b.opType, b.body, { ...b, feeLimit: limit.v }); return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: limit.v }, feePayer: { kind: "identity", account: ID1 } } }]; };
  reply[`${API}/describe`] = (b) => [200, { read: {}, data: typed.primaryType === "ProposalApprove"
    ? approveReading(typed, b.signatures.map((s) => s.sig), { kind: "proposal_approve", proposal: PID, account: SH, approvers: [{ address: A1, member: true, ownRules: false }], fails: null })
    : reading(typed, "PROPOSAL_EXECUTE", b.signatures.map((s) => s.sig), { kind: "proposal_execute", proposal: PID }) }];
  reply[`${API}/submit`] = () => [200, { read: {}, data: { txId: C.eip712Digest(typed), accepted: true } }];
}

test("approve: a fee limit above the confirm's stops before the wallet signs; the confirm shows the new one, and it signs at that", async () => {
  serve();
  store.clear();
  const S = pageOf(proposalRead());
  const A = actions();
  const w = wallet(A1);
  flow(S, w);
  const limit = { v: "90000000000000000" };
  feeNode(limit);
  R.rulesPage(S, A);
  await settle();
  press(R.rulesPage(S, A).main, "Approve");
  await settle();
  R.rulesPage(S, A);
  await settle();
  assert.match(page(S, A), /Fee up to 0\.09 \$fake6529, from your identity/);
  limit.v = "120000000000000000";
  R.rulesPage(S, A); await settle(); // the confirm shows its fee first: the draft is held to it
  press(R.rulesPage(S, A).main, "Approve with MetaMask");
  await settle();
  assert.equal(signed(w).length, 0, "the wallet is never asked");
  assert.equal(S.rf.msg, "Fees went up while you filled this in. The fee can now be as much as 0.12 $fake6529. Check it, then sign again. Nothing was approved.");
  assert.ok(sent.every(([p, b]) => !p.endsWith("/submit") && (!p.endsWith("/draft") || b.body.approvals[0] === STAND_IN)), "only stand-ins reached the node");
  R.rulesPage(S, A);
  await settle();
  assert.match(page(S, A), /Fee up to 0\.12 \$fake6529, from your identity/, "the confirm drafts its figure again");
  R.rulesPage(S, A); await settle(); // the confirm shows its fee first: the draft is held to it
  press(R.rulesPage(S, A).main, "Approve with MetaMask");
  await settle();
  assert.deepEqual(signed(w).map((x) => x.primaryType), ["ApproveProposal", "ProposalApprove"]);
  assert.equal(signed(w)[1].message.header.maxFee, "120000000000000000");
  assert.equal(sent.filter(([p]) => p.endsWith("/submit")).length, 1);
});

test("send: a fee limit above the confirm's stops before the wallet signs, and the confirm shows the new one", async () => {
  serve();
  store.clear();
  const read = proposalRead({ execute: "carriesOut", members: [{ address: A1, approved: true }, { address: B1, approved: true }], memberApprovals: 2, approvals: 2 });
  const S = state({ path: `/proposal/${PID}`, rv: { shared: { [SH]: ACCT(false) }, wallets: {}, props: { [PID]: read } } });
  const A = actions();
  const w = wallet(A1);
  flow(S, w);
  const limit = { v: "90000000000000000" };
  feeNode(limit);
  R.rulesPage(S, A);
  await settle();
  press(R.rulesPage(S, A).main, "Send the payment");
  await settle();
  R.rulesPage(S, A);
  await settle();
  assert.match(page(S, A), /Fee up to 0\.09 \$fake6529, from your identity/);
  limit.v = "120000000000000000";
  press(R.rulesPage(S, A).main, "Sign with MetaMask");
  await settle();
  assert.equal(signed(w).length, 0, "the wallet is never asked");
  assert.equal(S.rf.msg, "Fees went up while you filled this in. The fee can now be as much as 0.12 $fake6529. Check it, then sign again.");
  assert.ok(!sent.some(([p]) => p.endsWith("/submit")));
  R.rulesPage(S, A);
  await settle();
  assert.match(page(S, A), /Fee up to 0\.12 \$fake6529, from your identity/, "the confirm drafts its figure again");
});


test("approve: a payment's Approve pressed before the confirm's fee shows signs nothing and sends nothing; once it shows, it goes through", async () => {
  serve();
  store.clear();
  const S = pageOf(proposalRead());
  const A = actions();
  const w = wallet(A1);
  flow(S, w);
  feeNode({ v: "90000000000000000" });
  R.rulesPage(S, A);
  await settle();
  press(R.rulesPage(S, A).main, "Approve");
  await settle();
  // the confirm drawn once: its fee is still being worked out
  const shown = R.rulesPage(S, A).main;
  assert.match(textOf(shown), /Fee working it out…/);
  press(shown, "Approve with MetaMask");
  await settle();
  assert.equal(signed(w).length, 0, "the wallet is asked for nothing");
  assert.ok(sent.every(([p, b]) => !p.endsWith("/submit") && (!p.endsWith("/draft") || b.body.approvals[0] === STAND_IN)), "only stand-ins reached the node");
  assert.equal(S.rf.msg, "This page hasn't shown the fee yet. Sign again in a moment. Nothing was approved.");
  // once the fee shows, Approve goes through as before
  R.rulesPage(S, A);
  await settle();
  assert.match(page(S, A), /Fee up to 0\.09 \$fake6529, from your identity/);
  press(R.rulesPage(S, A).main, "Approve with MetaMask");
  await settle();
  assert.deepEqual(signed(w).map((x) => x.primaryType), ["ApproveProposal", "ProposalApprove"]);
  assert.equal(sent.filter(([p]) => p.endsWith("/submit")).length, 1);
});

test("a fee draft that failed is asked again when Approve is pressed, and the approval then goes through", async () => {
  serve();
  store.clear();
  const S = pageOf(proposalRead());
  const A = actions();
  const w = wallet(A1);
  flow(S, w);
  feeNode({ v: "90000000000000000" });
  const good = reply[`${API}/draft`];
  let down = true;
  reply[`${API}/draft`] = (b) => (down ? [503, { error: { code: "unavailable", message: "busy" } }] : good(b));
  R.rulesPage(S, A);
  await settle();
  press(R.rulesPage(S, A).main, "Approve");
  await settle();
  R.rulesPage(S, A);
  await settle();
  assert.match(page(S, A), /Fee this validator couldn't work it out yet; it asks again when you approve/);
  down = false;
  press(R.rulesPage(S, A).main, "Approve with MetaMask");
  await settle();
  assert.equal(signed(w).length, 0, "nothing signed on the press that asks again");
  assert.equal(S.rf.msg, "This page hasn't shown the fee yet. Sign again in a moment. Nothing was approved.");
  R.rulesPage(S, A);
  await settle();
  assert.ok(page(S, A).includes("Fee up to 0.09 $fake6529, from your identity"), "the fee is asked again and shows");
  press(R.rulesPage(S, A).main, "Approve with MetaMask");
  await settle();
  assert.deepEqual(signed(w).map((x) => x.primaryType), ["ApproveProposal", "ProposalApprove"]);
  assert.equal(sent.filter(([p]) => p.endsWith("/submit")).length, 1);
});

test("approve: a stand-in draft whose fee isn't the limit its signature holds, or has none, stops before the wallet signs", async () => {
  for (const fee of ["10000000000000000", undefined]) {
    serve();
    store.clear();
    const S = pageOf(proposalRead());
    const A = actions();
    const w = wallet(A1);
    flow(S, w);
    reply[`${API}/draft`] = (b) => { const typed = typedOf(b.opType, b.body, b); return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: fee ? { maxFee: fee } : null, feePayer: { kind: "identity", account: ID1 } } }]; };
    R.rulesPage(S, A);
    await settle();
    press(R.rulesPage(S, A).main, "Approve");
    await settle();
    R.rulesPage(S, A); await settle(); // the confirm shows its fee first: the draft is held to it
    press(R.rulesPage(S, A).main, "Approve with MetaMask");
    await settle();
    assert.equal(signed(w).length, 0, "the wallet is never asked");
    assert.match(S.rf.msg, fee ? /its fee limit isn't the one shown\. So MetaMask wasn't asked to sign anything, and nothing was approved\.$/ : /^This validator's draft gave no fee limit\. So MetaMask wasn't asked to sign anything, and nothing was approved\.$/);
    assert.ok(!sent.some(([p]) => p.endsWith("/describe") || p.endsWith("/submit")));
  }
});

test("a real draft whose signed fee limit is above the node's reported fee stops before the wallet signs its transaction", async () => {
  for (const step of ["approve", "send"]) {
    serve();
    store.clear();
    const read = step === "approve" ? proposalRead() : proposalRead({ execute: "carriesOut", members: [{ address: A1, approved: true }, { address: B1, approved: true }], memberApprovals: 2, approvals: 2 });
    const S = state({ path: `/proposal/${PID}`, rv: { shared: { [SH]: ACCT(false) }, wallets: {}, props: { [PID]: read } } });
    const A = actions();
    const w = wallet(A1);
    flow(S, w);
    const limit = { v: "90000000000000000" };
    feeNode(limit);
    const honest = reply[`${API}/draft`];
    let n = 0;
    // the confirm's draft is honest; the step's own draft signs 100x the fee it reports
    reply[`${API}/draft`] = (b) => {
      const [st, out] = honest(b);
      if (++n === 1 || (b.body.approvals && b.body.approvals[0] === STAND_IN)) return [st, out];
      const t = typedOf(b.opType, b.body, { ...b, feeLimit: "9000000000000000000" });
      return [200, { read: {}, data: { ...out.data, typedData: t, txId: C.eip712Digest(t) } }];
    };
    R.rulesPage(S, A);
    await settle();
    press(R.rulesPage(S, A).main, step === "approve" ? "Approve" : "Send the payment");
    await settle();
    R.rulesPage(S, A);
    await settle();
    assert.match(page(S, A), /Fee up to 0\.09 \$fake6529, from your identity/);
    press(R.rulesPage(S, A).main, step === "approve" ? "Approve with MetaMask" : "Sign with MetaMask");
    await settle();
    assert.deepEqual(signed(w).map((x) => x.primaryType), step === "approve" ? ["ApproveProposal"] : [], "the transaction is never signed");
    // one sentence, then what a step already sent; the reason for Details
    assert.match(S.rf.msg, new RegExp(`^Your validator prepared something other than what you asked for\\. Nothing was signed\\.${step === "approve" ? " The transaction wasn't sent, but your signed approval went" : "$"}`));
    assert.equal(S.rf.why, "its fee limit isn't the one shown");
    assert.ok(!sent.some(([p]) => p.endsWith("/submit")));
  }
});

// ---------------------------------------------------------------- words by kind
// A change of a shared wallet's rules, a recovery or a stop by proposal
// (rule version 15): the node reads its refusals by kind (chain-api
// policy.rs proposal_create2_effect, proposal_execute3_effect,
// proposal_approve3_effect), and a send runs the change it carries out in
// `does`, its own kind and refusal (rule_change_effect, members_fault).
const POLICY_RS = readFileSync(new URL("../../chain-api/src/api_mode/policy.rs", import.meta.url), "utf8").replace(/\r\n/g, "\n");
const fnBody = (name) => {
  const a = POLICY_RS.indexOf(`fn ${name}(`);
  assert.ok(a >= 0, name);
  return POLICY_RS.slice(a, POLICY_RS.indexOf("\n}\n", a));
};
const codesIn = (...names) => [...new Set(names.flatMap((n) => [...fnBody(n).matchAll(/codes::([A-Z][A-Z0-9_]+)/g)].map((m) => m[1])))].sort();
const PLAIN = "The chain would refuse it as it stands.";
const KIND_WORDS = {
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

test("a rule change's, a recovery's or a stop's proposal, send or approval the chain would refuse is said in words by its kind, never by a code's name", () => {
  for (const [kind, lines] of Object.entries(KIND_WORDS)) {
    for (const [name, words] of Object.entries(lines)) assert.equal(K.failWords({ code: "0x0000", name, detail: 0 }, kind), words, `${kind} ${name}`);
  }
  // every code the node gives for each kind, and for the change a send
  // carries out, has words of its own: none falls back, none names a code
  const of = {
    proposal_create2: codesIn("proposal_create2_effect"),
    proposal_execute3: codesIn("proposal_execute3_effect"),
    proposal_approve3: codesIn("proposal_approve3_effect"),
    policy_set: codesIn("rule_change_effect", "members_fault"),
  };
  for (const k of ["CREATOR_NOT_ELIGIBLE", "TOO_MANY_PROPOSALS", "EXPIRED_AT_EXECUTION", "LIMIT"]) assert.ok(of.proposal_create2.includes(k), k);
  assert.ok(of.proposal_execute3.includes("APPROVAL_FORM") && of.proposal_execute3.includes("RULE_NOT_MET"));
  assert.ok(of.policy_set.includes("NOT_FOUND") && of.policy_set.includes("RECOVERY_PENDING"));
  of.policy_cancel = of.policy_set;
  of.recovery_start = of.policy_set;
  for (const [kind, names] of Object.entries(of)) {
    for (const name of names) {
      const w = K.failWords({ code: "0x0000", name, detail: 0 }, kind);
      assert.notEqual(w, PLAIN, `${kind} ${name} has words of its own`);
      assert.doesNotMatch(w, /\(|[A-Z]{2,}_[A-Z]/, `${kind} ${name}`);
    }
  }
  // a code the page has no words for: one plain line, no name
  for (const kind of ["proposal_create2", "proposal_execute3", "policy_set", undefined]) {
    assert.equal(K.failWords({ code: "0x9999", name: "SOME_NEW_CODE", detail: 0 }, kind), PLAIN, String(kind));
  }
  for (const name of ["constructor", "__proto__", "toString"]) assert.equal(K.failWords({ name }, "proposal_create2"), PLAIN, name);
  // the payment's own words stay
  assert.equal(K.failWords({ name: "NOT_PROPOSAL_MODE" }, "proposal_create2"), "This shared wallet pays by co-signing, not by proposal, so the chain would refuse it.");
  assert.equal(K.failWords({ name: "PROPOSAL_CLOSED" }, "proposal_execute3"), "This proposal no longer takes approvals: it was paid or cancelled, or its time ran out.");
});

// A send of a stop (PROPOSAL_EXECUTE at opVersion 3) whose change the chain
// would refuse: nothing of that kind waits, so the change's own NOT_FOUND
// is lifted into the send's `fails`, and `does` says what it is.
const NOT_FOUND = { code: "0x1002", name: "NOT_FOUND", detail: null };
const stopSend = (fails, does) => ({ kind: "proposal_execute3", proposal: PID, account: SH, pair: { opType: "0x010b", opVersion: 1, kind: "stopChange" }, action: { kind: 2, proposalId: Z }, execute: "carriesOut", closedWhy: null, does, fails });
const NOTHING_WAITS = "Nothing of that kind is waiting, so there is nothing to cancel.";

test("a send's refusal is said in the words of the change it carries out, when the node gives one", () => {
  const nothing = stopSend(NOT_FOUND, { kind: "policy_cancel", cancels: "recovery", fails: NOT_FOUND });
  assert.equal(K.doesFailWords(nothing), NOTHING_WAITS);
  assert.equal(K.effectFailWords(nothing), NOTHING_WAITS);
  const looser = stopSend({ code: "0x2203", name: "RECOVERY_PENDING", detail: null }, { kind: "policy_set", fails: { code: "0x2203", name: "RECOVERY_PENDING", detail: null } });
  assert.equal(K.effectFailWords(looser), "A recovery is waiting, so looser rules can't be set. Cancel the recovery first.");
  // no `does`, or one with no refusal: the send's own code, by its kind
  assert.equal(K.doesFailWords(stopSend(NOT_FOUND, null)), null);
  assert.equal(K.effectFailWords(stopSend(NOT_FOUND, null)), "No shared wallet or proposal has that ID on the chain, so the chain would refuse it.");
  const notMet = stopSend({ code: "0x220d", name: "RULE_NOT_MET", detail: null }, { kind: "policy_cancel", cancels: "recovery", fails: null });
  assert.equal(K.doesFailWords(notMet), null);
  assert.equal(K.effectFailWords(notMet), KIND_WORDS.proposal_execute3.RULE_NOT_MET);
  const mismatch = stopSend(notMet.fails, { kind: "policy_cancel", cancels: "recovery", fails: NOT_FOUND });
  for (const [effect, words] of [[nothing, NOTHING_WAITS], [mismatch, KIND_WORDS.proposal_execute3.RULE_NOT_MET]]) {
    assert.equal(R.signWords({ effect }, B1), words);
    assert.deepEqual(K.maySign({ effect }, B1, NOW), { ok: false, words });
  }
  assert.equal(K.effectFailWords({ kind: "proposal_execute3", fails: null }), null);
  assert.equal(K.effectFailWords(null), null);
});

test("Sign a request: a pasted send of a proposal says why the chain would refuse it in plain words, the change's own first, and signs nothing", async () => {
  const typed = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: C.EXECUTE3.primary, types: TX_TYPES(C.EXECUTE3.primary, C.EXECUTE3.body),
    message: { header: typedOf("PROPOSAL_EXECUTE", { proposalId: PID, repReads: [] }).message.header, body: { proposalId: PID, opType: 0x010b, opVersion: 1 } } };
  const txId = C.eip712Digest(typed);
  for (const [effect, words] of [
    [stopSend(NOT_FOUND, { kind: "policy_cancel", cancels: "recovery", fails: NOT_FOUND }), NOTHING_WAITS],
    [stopSend({ code: "0x220d", name: "RULE_NOT_MET", detail: null }, { kind: "policy_cancel", cancels: "recovery", fails: null }), KIND_WORDS.proposal_execute3.RULE_NOT_MET],
    [stopSend({ code: "0x220d", name: "RULE_NOT_MET", detail: null }, { kind: "policy_cancel", cancels: "recovery", fails: NOT_FOUND }), KIND_WORDS.proposal_execute3.RULE_NOT_MET],
    [stopSend({ code: "0x2215", name: "APPROVAL_FORM", detail: 2 }, null), KIND_WORDS.proposal_execute3.APPROVAL_FORM],
    [stopSend(NOT_FOUND, null), "No shared wallet or proposal has that ID on the chain, so the chain would refuse it."],
  ]) {
    serve();
    store.clear();
    K.keepRequest(txId, { unsigned: UNSIGNED, sigs: [TXSIG], until: NOW + 3600000, at: Date.now() });
    const d = { ...reading(typed, "PROPOSAL_EXECUTE", [TXSIG], effect), opVersion: 3 };
    reply[`${API}/describe`] = () => [200, { read: {}, data: d }];
    const S = state({ path: `${K.SIGN_PATH}/${txId}` });
    const A = actions();
    const w = wallet(B1);
    Object.assign(K.cos(S), { wallet: w, account: B1 });
    K.signPage(S, A);
    await settle();
    const main = K.signPage(S, A).main;
    const t = textOf(main);
    assert.ok(t.includes(words), `${words} in: ${t}`);
    if (effect.does && effect.does.fails) assert.doesNotMatch(t, /No shared wallet or proposal has that ID/);
    assert.doesNotMatch(t, /\((approval form|rule not met|not found)\)|APPROVAL_FORM|RULE_NOT_MET/);
    assert.match(t, /A proposal's step is signed on the proposal's own page/);
    assert.equal(all(main, "button").filter((x) => /Sign with|Send it/.test(textOf(x))).length, 0, "no Sign on this page");
    assert.equal(signed(w).length, 0);
  }
});

test("unknown refusals use plain words during a draft, on sending and in a block", () => {
  const e = { data: { error: { message: "0x7777 SOMETHING_NEW, detail 0" } } };
  assert.equal(R.draftWords(e), "The chain would refuse it as it stands.");
  assert.equal(K.submitWords(e), "The chain refused it. Nothing was changed.");
  assert.equal(K.submitWords(e, ""), "The chain refused it.");
  serve();
  store.clear();
  const S = state({ path: K.SIGN_PATH + "/" + PID });
  K.cos(S).sent[PID] = { status: "failed", result: { name: "SOMETHING_NEW" } };
  const t = textOf(K.signPage(S, actions()).main);
  assert.match(t, /The chain refused it in its block\. Only its fee was paid\./);
  assert.doesNotMatch(t, /something[ _]new/i);
});
