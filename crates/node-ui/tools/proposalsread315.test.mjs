// Rule version 15's proposals are schemaVersion 2 records (P61 N3.9, as
// amended; chain-api api_mode/proposals.rs `proposal_v2`, `summary_v2`,
// `action_json_v2`): the action named by its pair, the
// members with whether each approval still counts (`counts`, its mark).
// A payment's (the pair BALANCE_TRANSFER version 1) reads, approves and
// sends as v1's does: who is paid from the signed recipient, the node's
// words for it (`to`) checked against it, its memo signed with it (zero
// from rule version 15, whose rules take no memo: chain-api reads a
// payment with one as closed, `actionNotRun`), a
// plain wallet's approval 1.12's ApproveProposal (the node gives its
// digest, `approve.digest`, as for v1), the send PROPOSAL_EXECUTE as
// before. Another pair's is named in plain words and not approved here.
// Every wallet and figure is made up.
//
//   node --test crates/node-ui/tools/proposalsread315.test.mjs
//
// PROPOSALSREAD_ASSETS=<an assets folder> runs these against another
// release's pages: on 0.31.3's (release/0.31.3), which takes a
// schemaVersion 2 payment for no payment, the test marked "must fail"
// fails.

import { test } from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
const { store } = installDom();
const DIR = process.env.PROPOSALSREAD_ASSETS ? pathToFileURL(process.env.PROPOSALSREAD_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const R = await import(DIR + "rules.js");
const P = await import(DIR + "proposals.js");
const C = await import(DIR + "chain.js");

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
const APPROVAL = "0x" + "e1".repeat(32) + "21".repeat(32) + "1b";
const TXSIG = "0x" + "a1".repeat(32) + "11".repeat(32) + "1c";
const UNSIGNED = "0x" + "01" + "ab".repeat(180);
const STAND_IN = "0x" + "00".repeat(65);
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };

// ---------------------------------------------------------------- the node
const SPEC = {
  PROPOSAL_APPROVE: ["ProposalApprove", [["proposalId", "bytes32"], ["approvals", "bytes[]"]], {}],
  PROPOSAL_EXECUTE: ["ProposalExecute", [["proposalId", "bytes32"], ["repReads", "RepRead[]"]], { RepRead: [["node", "uint8"], ["approver", "uint32"]] }],
};
const TYPES = (primary, body, extra = {}) => ({
  EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }],
  [primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${primary}Body` }],
  TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })),
  [`${primary}Body`]: body.map(([name, type]) => ({ name, type })),
  ...Object.fromEntries(Object.entries(extra).map(([k, v]) => [k, v.map(([name, type]) => ({ name, type }))])),
});
function typedOf(op, body, o = {}) {
  const [primary, fields, extra] = SPEC[op];
  const header = { ruleVersion: 15, principal: ID1, keyType: 1, keyId: C.addressWord(A1), authRef: Z, nonceLane: 0, nonce: "3", notBefore: String(NOW - 60000), expiresAt: String(NOW + (o.validForMs || 3600000)), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "90000000000000000", maxWork: "300000", tipPerRU: "0" };
  return { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: primary, types: TYPES(primary, fields, extra), message: { header, body } };
}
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
const approveReading = (typed, sigs) => {
  const standIn = (typed.message.body.approvals || [])[0] === STAND_IN;
  const effect = standIn
    ? { kind: "proposal_approve", proposal: PID, account: SH, approvers: [{ address: null, member: false, ownRules: false }], closedWhy: null, fails: { code: "0x220c", name: "PROPOSAL_APPROVAL_INVALID", detail: 131073 } }
    : { kind: "proposal_approve", proposal: PID, account: SH, approvers: [{ address: A1, member: true, ownRules: false }], closedWhy: null, fails: null };
  return reading(typed, "PROPOSAL_APPROVE", sigs, effect);
};
let sent = [];
let reply = {};
function serve() {
  sent = [];
  reply = {};
  reply[`${API}/identities/by-wallet/${A1}?at=head`] = () => [200, { read: {}, data: { principalId: ID1, handle: "tester" } }];
  for (const w of [A1, B1]) reply[`${API}/wallets/${w}?at=head`] = () => [404, { error: { code: "no_rules", message: "no rules" } }];
  let typed = null;
  reply[`${API}/draft`] = (b) => { typed = typedOf(b.opType, b.body, b); return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, opVersion: 1, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "90000000000000000" }, feePayer: { kind: "identity", account: ID1 } } }]; };
  reply[`${API}/describe`] = (b) => {
    const sigs = b.signatures.map((s) => s.sig);
    return [200, { read: {}, data: typed.primaryType === "ProposalApprove" ? approveReading(typed, sigs) : reading(typed, "PROPOSAL_EXECUTE", sigs, { kind: "proposal_execute", proposal: PID }) }];
  };
  reply[`${API}/submit`] = () => [200, { read: {}, data: { txId: C.eip712Digest(typed), accepted: true } }];
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const r = reply[path];
    const [status, out] = r ? r(body) : [404, { error: { code: "not_found", message: "none" } }];
    return { ok: status < 400, status, json: async () => out };
  };
}
function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => {
    w.calls.push([method, params]);
    if (method === "eth_requestAccounts") return [w.account];
    return JSON.parse(params[1]).primaryType === "ApproveProposal" ? APPROVAL : TXSIG;
  } };
  w.info = { name: "MetaMask", uuid: "MetaMask" };
  return w;
}
const signed = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4").map(([, p]) => JSON.parse(p[1]));
const drafts = () => sent.filter(([p]) => p.endsWith("/draft")).map(([, b]) => b);
const submits = () => sent.filter(([p]) => p.endsWith("/submit"));

// ---------------------------------------------------------------- the records
const MEMO = "0x" + "4d".repeat(32);
const action = { assetId: CUR, amount: "25000000000000000000", recipientKind: 2, recipient: C.addressWord(OUT), to: { kind: "address", address: OUT }, memo: Z };
// A schemaVersion 2 payment of SH, as GET /v1/proposal/{id} reads it.
function v2Read(o = {}) {
  const p = {
    schemaVersion: 2, account: SH, status: "open", takesApprovals: true, closedWhy: null,
    pair: { opType: 2305, opVersion: 1, kind: "payment" }, class: 1, actionHash: "0x" + "ac".repeat(32),
    creator: { member: true }, ruleVersion: 15, createdMs: String(NOW - 3600000), expiresMs: String(NOW + 7 * 86400000), queuedMs: "0",
    memberApprovals: 1, approvals: 1, action,
    members: [{ address: A1, approved: false, mark: null, counts: false }, { address: B1, approved: true, mark: "7", counts: true }],
    execute: "notYet", proposalActions: true, ...o,
  };
  // the node's bearer digest: 1.12's ApproveProposal over the payment, its
  // memo with it
  const digest = p.action && p.action.recipient ? C.eip712Digest(P.approveTyped(PID, p, NET)) : null;
  p.approve = { networkId: NET, proposalId: PID, account: SH, opType: p.pair.opType, opVersion: p.pair.opVersion, expiresAt: p.expiresMs, actionHash: p.actionHash, memberApprovalOpVersion: 3, digest, ...(o.approve || {}) };
  return p;
}
// A list row (GET /v1/shared/{account}/proposals): the record's own
// action, a payment's as its page gives it; a rule change's null.
const v2Row = (o = {}) => { const { members, execute, approve, proposalActions, ...row } = v2Read(o); return { ...row, proposalId: PID, ...o }; };

// GET /chain's base fees: every honest fee limit here well inside what they
// allow for its work and size (the whole draft check refuses a fee limit far
// above them, and fails closed without them)
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const CHAIN = { state: "live", network_id: NET, rule_version: 15, currency: { symbol: "$fake6529", asset_id: CUR, decimals: 18, test: true }, fees: { base: BASE_FEES } };
const OPS15 = { ruleVersion: 15, currencyAsset: CUR, maxProposalMs: String(30 * 86400000), maxApprovalsPerTx: 43, ops: ["BALANCE_TRANSFER", "POLICY_SET", "SHARED_CREATE", "PROPOSAL_APPROVE", "PROPOSAL_EXECUTE"].map((name) => ({ name, opVersion: 1 })).concat([{ name: "PROPOSAL_CREATE", opType: 264, opVersion: 2 }]) };
const tree = { op: "all", of: [{ op: "all", of: [{ op: "member", member: 0 }, { op: "member", member: 1 }] }, { op: "delay", hours: 48 }] };
const POLICY = { version: 1, members: [A1, B1].map((address, index) => ({ index, address })), recovery: false,
  rules: [{ class: "money", tree, direct: false, fewest: 2, most: 2, alone: [] }, { class: "policy", tree: R.thresholdTree(2, 2), direct: true, fewest: 2, most: 2, alone: [] }] };
const ACCT = { account: SH, kind: "shared", status: "active", seq: "0", balance: { asset: CUR, available: "100000000000000000000" }, policy: POLICY, pending: null };
const newTab = () => { window.sessionStorage.removeItem("validator.identity.sent"); window.sessionStorage.removeItem("validator.pending.sent"); };
function at(path, rv) {
  newTab();
  store.clear();
  const S = { session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: B1 }, now: () => NOW / 1000, idv: { ops: OPS15, tx: {} }, rulesPreMs: 0, path, rv: { shared: { [SH]: ACCT }, wallets: {}, ...rv } };
  const w = wallet(A1);
  S.rf = { wallet: w, account: A1, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, path };
  const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} };
  return { S, A, w };
}
const page = (S, A) => textOf(R.rulesPage(S, A).main);
const press = (main, text) => { const b = all(main, "button").find((x) => textOf(x).includes(text) && !x.hasAttribute("disabled")); assert.ok(b, `a button ${text}`); b.click(); };

// ---------------------------------------------------------------- a payment
test("a schemaVersion 2 payment's page: what it pays and to whom from the signed fields, and whose approval still counts", async () => {
  serve();
  const { S, A } = at(`/proposal/${PID}`, { props: { [PID]: v2Read({ members: [{ address: A1, approved: true, mark: "3", counts: false }, { address: B1, approved: true, mark: "7", counts: true }], memberApprovals: 2, approvals: 2 }) } });
  R.rulesPage(S, A);
  await settle();
  const t = page(S, A);
  assert.match(t, new RegExp(`Proposed payment 25 \\$fake6529 from shared wallet 0x5e5e…5e5e to ${OUT}\\.`));
  assert.doesNotMatch(t, /Memo/, "a zero memo isn't shown");
  assert.match(t, /0x7a3f…c91e \(connected\) Approved, but it no longer counts/, "an approval whose mark no longer holds");
  assert.match(t, /0x5eed…a1b2 \(this validator\) Approved(?!, but)/);
  assert.match(t, /This validator reads this wallet as having approved it, but that approval no longer counts\./);
  assert.doesNotMatch(t, /words for who is paid don't match/);
  assert.equal(P.payable(v2Read()), true);
  assert.equal(P.isPayment(v2Read()), true);
});

test("a schemaVersion 2 payment whose node's words for who is paid aren't the recipient it signs takes no approval or send here", async () => {
  serve();
  const read = v2Read({ execute: "carriesOut", action: { ...action, to: { kind: "address", address: B1 } } });
  const { S, A } = at(`/proposal/${PID}`, { props: { [PID]: read } });
  R.rulesPage(S, A);
  await settle();
  assert.match(page(S, A), /This validator's words for who is paid don't match the recipient the proposal signs/);
  assert.equal(all(R.rulesPage(S, A).main, "button").filter((b) => /Approve|Send/.test(textOf(b))).length, 0);
  assert.equal(P.payable(read), false);
});

test("must fail on 0.31.3: a plain wallet approves a schemaVersion 2 payment end to end: the bearer approval the node's digest names, then its transaction", async () => {
  serve();
  const read = v2Read();
  const { S, A, w } = at(`/proposal/${PID}`, { props: { [PID]: read } });
  R.rulesPage(S, A);
  await settle();
  press(R.rulesPage(S, A).main, "Approve");
  await settle();
  R.rulesPage(S, A); await settle(); // the confirm shows its fee first: the draft is held to it
  press(R.rulesPage(S, A).main, "Approve with MetaMask");
  await settle();
  assert.equal(S.rf.msg, null, S.rf.msg);
  const asks = signed(w);
  assert.deepEqual(asks.map((x) => x.primaryType), ["ApproveProposal", "ProposalApprove"]);
  assert.equal(C.eip712Digest(asks[0]), read.approve.digest, "the wallet signs the digest the chain checks");
  const real = drafts().filter((b) => b.opType === "PROPOSAL_APPROVE" && b.body.approvals[0] === APPROVAL);
  assert.equal(real.length, 1);
  assert.equal(real[0].opVersion, undefined, "a bearer approval: PROPOSAL_APPROVE at opVersion 1");
  assert.equal(submits().length, 1);
  assert.equal(A.went, `/proposal/${PID}`);
});

test("a schemaVersion 2 payment whose rule is met is sent with PROPOSAL_EXECUTE as before", async () => {
  serve();
  const read = v2Read({ execute: "carriesOut", members: [{ address: A1, approved: true, mark: "3", counts: true }, { address: B1, approved: true, mark: "7", counts: true }], memberApprovals: 2, approvals: 2 });
  const { S, A, w } = at(`/proposal/${PID}`, { props: { [PID]: read } });
  R.rulesPage(S, A);
  await settle();
  press(R.rulesPage(S, A).main, "Send the payment");
  await settle();
  await settle();
  R.rulesPage(S, A); await settle(); // the confirm shows its fee first: the draft is held to it
  press(R.rulesPage(S, A).main, "Sign with MetaMask");
  await settle();
  assert.equal(S.rf.msg, null, S.rf.msg);
  const draft = drafts().pop();
  assert.deepEqual([draft.opType, draft.opVersion, draft.body], ["PROPOSAL_EXECUTE", undefined, { proposalId: PID, repReads: [] }]);
  assert.deepEqual(signed(w).map((x) => x.primaryType), ["ProposalExecute"]);
  assert.equal(submits().length, 1);
});

test("a schemaVersion 2 approval digest for other terms, or another pair, takes no approval", () => {
  const read = v2Read();
  const typed = P.approveTyped(PID, read, NET);
  assert.deepEqual(P.checkApprove(typed, PID, read, NET), []);
  assert.deepEqual(P.checkApprove(typed, PID, v2Read({ approve: { digest: "0x" + "11".repeat(32) } }), NET), ["its terms aren't the ones the chain holds"]);
  assert.ok(P.checkApprove(typed, PID, v2Read({ approve: { opVersion: 2 } }), NET).includes("it isn't a payment"));
  assert.ok(P.checkApprove(typed, PID, v2Read({ pair: { opType: 0x0105, opVersion: 1, kind: "changeRules" } }), NET).includes("it isn't a payment"));
  assert.ok(P.checkApprove(typed, PID, v2Read({ action: { ...action, to: { kind: "address", address: B1 } } }), NET).includes("its words for who is paid aren't the recipient it signs"));
  // the memo is signed: the same terms with a memo are another digest
  assert.notEqual(C.eip712Digest(P.approveTyped(PID, v2Read({ action: { ...action, memo: MEMO } }), NET)), read.approve.digest);
});

// ---------------------------------------------------------------- another pair
test("a schemaVersion 2 proposal that isn't a payment is named in plain words, and not approved here", async () => {
  serve();
  const read = v2Read({ pair: { opType: 0x0105, opVersion: 1, kind: "changeRules" }, class: 2, action: { version: 1, members: [{ index: 0, address: A1 }], recovery: false, rules: [] } });
  const { S, A } = at(`/proposal/${PID}`, { props: { [PID]: read } });
  R.rulesPage(S, A);
  await settle();
  const t = page(S, A);
  assert.match(t, /A change to the shared wallet's signing rules, proposed for shared wallet 0x5e5e…5e5e\./);
  assert.match(t, /This app can't show, approve or send this kind of proposal yet\./);
  assert.equal(all(R.rulesPage(S, A).main, "button").filter((b) => /Approve|Send/.test(textOf(b))).length, 0);
});

test("while the proposal is read, the page's title names no kind", () => {
  serve();
  const { S, A } = at(`/proposal/${PID}`, {});
  assert.match(page(S, A), /^Proposal Reading the proposal…/);
});

// ---------------------------------------------------------------- the list
test("the list reads both forms: a v1 payment, a v2 payment, a v2 change of rules and recovery (no action on the row)", async () => {
  serve();
  const v1 = { proposalId: "0x" + "91".repeat(32), account: SH, status: "open", takesApprovals: true, closedWhy: null, action: { ...action, opType: "0x0901", amount: "3000000000000000000", memo: Z }, expiresMs: String(NOW + 86400000), memberApprovals: 0, approvals: 0, createdMs: String(NOW) };
  const rows = [v1, v2Row({ proposalId: "0x" + "92".repeat(32) }),
    v2Row({ proposalId: "0x" + "93".repeat(32), pair: { opType: 0x0105, opVersion: 1, kind: "changeRules" }, class: 2, action: null }),
    v2Row({ proposalId: "0x" + "94".repeat(32), pair: { opType: 0x0106, opVersion: 1, kind: "recovery" }, class: 3, action: null }),
    v2Row({ proposalId: "0x" + "95".repeat(32), action: null }),
    v2Row({ proposalId: "0x" + "96".repeat(32), pair: { opType: 0x010b, opVersion: 1, kind: "stopChange" }, class: 2, action: { kind: 2, proposalId: Z } }),
    v2Row({ proposalId: "0x" + "97".repeat(32), pair: { opType: 0x010b, opVersion: 1, kind: "stopChange" }, class: 2, action: { kind: 1, proposalId: Z } })];
  const { S, A } = at(`/shared/${SH}/proposals`, { plist: { [SH]: rows } });
  R.rulesPage(S, A);
  await settle();
  const t = page(S, A);
  assert.match(t, new RegExp(`3 \\$fake6529 to ${OUT}`), "the v1 row");
  assert.match(t, new RegExp(`25 \\$fake6529 to ${OUT}`), "the v2 payment's row, from its action");
  assert.match(t, /A change to the shared wallet's signing rules Waiting for approvals/);
  assert.match(t, /A recovery of the shared wallet Waiting for approvals/);
  assert.match(t, /A payment Waiting for approvals/, "a payment row the node gave no action for: its kind");
  assert.match(t, /^Proposals Proposals of shared wallet 0x5e5e…5e5e, open ones first/, "not payments only");
  assert.match(t, /A stop of a recovery Waiting for approvals/, "a stop by its kind, from the row's action");
  assert.match(t, /A stop of a change to its rules Waiting for approvals/);
  assert.match(t, /25 \$fake6529 to 0x6c2a0000000000000000000000000000000019e7 Waiting for approvals\. 1 member approved \(its page says whose approval still counts\); open until /, "a v2 row's count includes approvals that no longer count: said so");
  assert.match(t, /3 \$fake6529 to 0x6c2a0000000000000000000000000000000019e7 Waiting for approvals\. 0 members approved; open until /, "a v1 row's as before");
  const links = all(R.rulesPage(S, A).main, "a").map((a) => a.getAttribute("href")).filter((x) => x && x.startsWith("/proposal/"));
  assert.equal(links.length, 7);
});
