// Release 0.31.2: before the wallet signs a proposal's approval, the page
// asks whether its transaction could take a number (nonce) now (rules.js
// numberFor, from the stand-in draft's header). A request this browser
// keeps unsent that holds it, in the approver identity's namespace, stops
// the approval there: the wallet is asked for nothing, so no signed
// approval goes out for a transaction that would only wait. Otherwise the
// number is shown while the wallet signs the approval, and the
// transaction goes through signFirst as any change does: no number is
// passed to it, so it drafts, takes the number and holds it itself, and a
// number something else took in between is never signed twice.
//
// The fake node drafts at the number asked for, else at its head's next
// (`head`), as chain-api's draft does. Every wallet and figure is made up.
//
//   node --test crates/node-ui/tools/proposalsnonce312.test.mjs
//
// PROPOSALSNONCE_ASSETS=<an assets folder> runs these against another
// release's pages: the first test, the must-fail, fails on 53453e1b0's
// (the wallet signs the approval there).

import { test } from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
const { store, tab } = installDom();
const DIR = process.env.PROPOSALSNONCE_ASSETS ? pathToFileURL(process.env.PROPOSALSNONCE_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const K = await import(DIR + "cosign.js");
// the gate's records (an older release's pages have no pending.js: this one's then)
const G = await import(DIR + "pending.js").catch(() => import(new URL("../assets/pending.js", import.meta.url).href));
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
const ID2 = "0x" + "2e".repeat(32);
const PID = "0x" + "9a".repeat(32);
const CUR = "0x" + "80".repeat(32);
const NOW = 1797000000000;
// this computer's clock, the test's time (the whole draft check reads Date.now)
Date.now = () => NOW;
const API = "/api/v1/chain/id";
const APPROVAL = "0x" + "e1".repeat(32) + "21".repeat(32) + "1b";
const TXSIG = "0x" + "a1".repeat(32) + "11".repeat(32) + "1c";
const STAND_IN = "0x" + "00".repeat(65);
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };

// ---------------------------------------------------------------- the node
const hex = (v, bytes) => BigInt(v).toString(16).padStart(bytes * 2, "0");
// chain-tx Envelope::unsigned_bytes up to the header's window (schema
// 0x4001 version 1, the network, ruleVersion, principal, keyType, keyId, a
// zero authRef, nonceLane, nonce, notBefore, expiresAt: a minute ago and
// an hour on unless given), then bytes of the rest
const unsignedOf = (hd, rest) => "0x" + "4001" + "0001" + NET.slice(2) + hex(hd.ruleVersion, 4) + hd.principal.slice(2) + hex(1, 1) + hd.keyId.slice(2) + "00" + hex(hd.nonceLane, 4) + hex(hd.nonce, 8) + hex(hd.notBefore ?? NOW - 60000, 8) + hex(hd.expiresAt ?? NOW + 3600000, 8) + rest;
const SPEC = {
  PROPOSAL_APPROVE: ["ProposalApprove", [["proposalId", "bytes32"], ["approvals", "bytes[]"]]],
};
function typedOf(b, nonce) {
  const [primary, fields] = SPEC[b.opType];
  const types = {
    EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }],
    [primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${primary}Body` }],
    TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })),
    [`${primary}Body`]: fields.map(([name, type]) => ({ name, type })),
  };
  const header = { ruleVersion: 10, principal: b.principal, keyType: 1, keyId: C.addressWord(b.signer), authRef: Z, nonceLane: Number(b.nonceLane || 0), nonce: String(nonce), notBefore: String(NOW - 60000), expiresAt: String(NOW + Number(b.validForMs || 3600000)), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "90000000000000000", maxWork: "300000", tipPerRU: "0" };
  return { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: primary, types, message: { header, body: b.body } };
}
// A proposal of SH, as GET /v1/proposal/{id} reads it: open, B1 approved.
function proposalRead() {
  const p = {
    account: SH, status: "open", takesApprovals: true, closedWhy: null,
    action: { opType: "0x0901", assetId: CUR, amount: "25000000000000000000", recipientKind: 2, recipient: C.addressWord(OUT), to: { kind: "address", address: OUT }, memo: Z },
    creator: { member: true }, ruleVersion: 10, createdMs: String(NOW - 3600000), expiresMs: String(NOW + 7 * 86400000), queuedMs: "0",
    memberApprovals: 1, approvals: 1, members: [{ address: A1, approved: false }, { address: B1, approved: true }], approvers: [ID1],
    weights: [], snapshotTotal: "0", execute: "notYet", repChecked: "none", proposals: true,
  };
  p.approve = { networkId: NET, proposalId: PID, account: SH, opType: 2305, expiresAt: p.expiresMs, digest: C.eip712Digest(P.approveTyped(PID, p, NET)) };
  return p;
}
let sent = [];
let node = null;
function serve(o = {}) {
  sent = [];
  node = { head: 3, n: 0, drafted: new Map(), ...o };
  globalThis.fetch = async (path, opts = {}) => {
    const body = opts.body ? JSON.parse(opts.body) : null;
    sent.push([path, body]);
    const ok = (data) => ({ ok: true, status: 200, json: async () => ({ read: {}, data }) });
    if (path === `${API}/identities/by-wallet/${A1}?at=head`) return ok({ principalId: ID1, handle: "tester" });
    if (path === `${API}/draft`) {
      const typed = typedOf(body, body.nonce != null ? Number(body.nonce) : node.head);
      const unsigned = unsignedOf(typed.message.header, hex(++node.n, 2) + "ab".repeat(40));
      node.drafted.set(unsigned, typed);
      return ok({ txId: C.eip712Digest(typed), opName: body.opType, typedData: typed, unsigned, fee: { maxFee: "90000000000000000" }, feePayer: { kind: "identity", account: ID1 } });
    }
    if (path === `${API}/describe`) {
      const typed = node.drafted.get(body.unsigned);
      const sigs = body.signatures.map((s) => s.sig);
      const signed = sigs.length > 0;
      const standIn = typed.message.body.approvals[0] === STAND_IN;
      const effect = standIn
        ? { kind: "proposal_approve", proposal: PID, account: SH, approvers: [{ address: null, member: false, ownRules: false }], closedWhy: null, fails: { code: "0x220c", name: "PROPOSAL_APPROVAL_INVALID", detail: 131073 } }
        : { kind: "proposal_approve", proposal: PID, account: SH, approvers: [{ address: A1, member: true, ownRules: false }], closedWhy: null, fails: null };
      return ok({
        txId: C.eip712Digest(typed), opType: 0, opName: "PROPOSAL_APPROVE", opVersion: 1, typedData: typed, header: typed.message.header, admission: null,
        principal: { id: ID1, kind: "identity", status: "active", handle: "tester" }, entry0: A1, joiner: null, class: null,
        rule: { kind: "one" }, signatures: signed ? [{ address: A1, role: 0, ok: true, problem: null }] : [], complete: signed,
        submit: signed ? [{ role: 0, keyType: 1, sig: sigs[0] }] : [], room: 0, workOk: true,
        window: { notBefore: String(NOW - 60000), expiresAt: String(NOW + 3600000), nowMs: String(NOW), state: "open" },
        nonce: { lane: 0, nonce: typed.message.header.nonce, next: String(node.head), state: "ready" },
        fee: { maxFee: "90000000000000000", maxWork: "300000", sizeBytes: 300, payer: { kind: "identity", account: ID1 } },
        effect, ready: signed,
      });
    }
    if (path === `${API}/submit`) return ok({ txId: C.eip712Digest(node.drafted.get(body.unsigned)), accepted: true });
    if (/^\/api\/v1\/chain\/id\/wallets\/0x[0-9a-f]{40}\?at=head$/.test(path)) return { ok: false, status: 404, json: async () => ({ error: { code: "no_rules", message: "no rules" } }) };
    return { ok: false, status: 404, json: async () => ({ error: { code: "not_found", message: "none" } }) };
  };
}
// A wallet like MetaMask: each call recorded; `onApproval` runs while it
// is asked to sign the approval (what the page shows then, or another
// flow taking a number in between).
function wallet(account) {
  const w = { calls: [], account, onApproval: null };
  w.provider = { request: async ({ method, params }) => {
    w.calls.push([method, params]);
    if (method === "eth_requestAccounts") return [w.account];
    const approval = JSON.parse(params[1]).primaryType === "ApproveProposal";
    if (approval && w.onApproval) w.onApproval();
    return approval ? APPROVAL : TXSIG;
  } };
  w.info = { name: "MetaMask", uuid: "MetaMask" };
  return w;
}
const signed = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4").map(([, p]) => JSON.parse(p[1]));
const drafts = () => sent.filter(([p]) => p === `${API}/draft`).map(([, b]) => b);
const submits = () => sent.filter(([p]) => p === `${API}/submit`);
// GET /chain's rule version and base fees: every honest fee limit here well
// inside what they allow for its work and size (the whole draft check
// refuses a fee limit far above them, and fails closed without them)
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const CHAIN = { state: "live", network_id: NET, rule_version: 10, currency: { symbol: "$fake6529", asset_id: CUR, decimals: 18, test: true }, fees: { base: BASE_FEES } };
const OPS10 = { ruleVersion: 10, currencyAsset: CUR, maxProposalMs: String(30 * 86400000), maxApprovalsPerTx: 43, ops: ["BALANCE_TRANSFER", "POLICY_SET", "SHARED_CREATE", "PROPOSAL_CREATE", "PROPOSAL_APPROVE", "PROPOSAL_EXECUTE"].map((name) => ({ name })) };
const POLICY = { version: 1, members: [A1, B1].map((address, index) => ({ index, address })), recovery: false,
  rules: [{ class: "money", tree: { op: "all", of: [{ op: "all", of: [{ op: "member", member: 0 }, { op: "member", member: 1 }] }, { op: "delay", hours: 48 }] }, direct: false, fewest: 2, most: 2, alone: [] }, { class: "policy", tree: R.thresholdTree(2, 2), direct: true, fewest: 2, most: 2, alone: [] }] };
// A fresh browser on the proposal's page: no kept requests, no gate records.
function fresh() {
  store.clear();
  tab.clear();
  const S = { session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: B1 }, now: () => NOW / 1000, idv: { ops: OPS10, tx: {} }, rulesPreMs: 0, path: `/proposal/${PID}`,
    rv: { shared: { [SH]: { account: SH, kind: "shared", status: "active", seq: "0", balance: { asset: CUR, available: "100000000000000000000" }, policy: POLICY, pending: null } }, wallets: {}, props: { [PID]: proposalRead() } } };
  const w = wallet(A1);
  S.rf = { wallet: w, account: A1, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, path: S.path };
  const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} };
  return { S, A, w };
}
const press = (main, text) => { const b = all(main, "button").find((x) => textOf(x).includes(text) && !x.hasAttribute("disabled")); assert.ok(b, `a button ${text}`); b.click(); };
async function approveIt(S, A) {
  R.rulesPage(S, A);
  await settle();
  press(R.rulesPage(S, A).main, "Approve");
  await settle();
  // the confirm's fee shows first: its transaction is held to that limit
  R.rulesPage(S, A);
  await settle();
  press(R.rulesPage(S, A).main, "Approve with MetaMask");
  await settle();
}
// A request this browser keeps unsent, at `nonce`, signed by A1 for
// `principal` in line `lane`: held for its other signers.
function keep(nonce, principal = ID1, lane = 0) {
  const hd = { ruleVersion: 10, principal, keyId: C.addressWord(A1), nonceLane: lane, nonce };
  K.keepRequest("0x" + "71".repeat(32), { unsigned: unsignedOf(hd, "cd".repeat(40)), sigs: [TXSIG], until: NOW + 3600000, at: NOW, what: "Revoke delegation manager 0x6c2a…19e7.", principal });
}

// ---------------------------------------------------------------- a kept request holds the number
test("while a request this browser keeps unsent holds the approval's number, it waits and the wallet signs nothing", async () => {
  serve({ head: 3 });
  const { S, A, w } = fresh();
  keep(3);
  await approveIt(S, A);
  assert.deepEqual(signed(w), [], "the wallet was asked for nothing: no approval, no transaction");
  assert.equal(submits().length, 0);
  assert.ok(drafts().every((b) => b.body.approvals[0] === STAND_IN), "only the stand-in's drafts: no approval went to this validator");
  assert.equal(S.rf.msg, `A signing request in this browser hasn't gone through yet: Revoke delegation manager 0x6c2a…19e7. A second change now wouldn't go through. Sign this one once that request is in a block, or after ${S.rf.msg.match(/after (.+) if it never is/)[1]} if it never is. Nothing was approved.`);
  assert.equal(S.rf.phase, "idle");
});

test("a kept request at a number below the node's holds nothing; one at it holds, and the approval waits", async () => {
  // the node's head is past it: it is in a block or can't land
  serve({ head: 5 });
  const { S, A, w } = fresh();
  keep(4);
  await approveIt(S, A);
  assert.deepEqual(signed(w).map((t) => t.primaryType), ["ApproveProposal", "ProposalApprove"]);
  assert.equal(signed(w)[1].message.header.nonce, "5");
  assert.equal(submits().length, 1);
  // a request at the head's own number again waits
  serve({ head: 5 });
  const again = fresh();
  keep(5);
  await approveIt(again.S, again.A);
  assert.deepEqual(signed(again.w), []);
  assert.match(again.S.rf.msg, /^A signing request in this browser hasn't gone through yet: .+ Nothing was approved\.$/);
});

test("a kept request of another identity, or in another line, doesn't hold the approval's number", async () => {
  for (const [principal, lane] of [[ID2, 0], [ID1, 1]]) {
    serve({ head: 3 });
    const { S, A, w } = fresh();
    keep(3, principal, lane);
    await approveIt(S, A);
    assert.equal(S.rf.msg, null, `${principal} line ${lane}`);
    assert.deepEqual(signed(w).map((t) => t.primaryType), ["ApproveProposal", "ProposalApprove"]);
    assert.equal(submits().length, 1);
  }
});

// ---------------------------------------------------------------- shown, then taken by signFirst
test("the number its transaction should take is shown while the wallet signs the approval, and signFirst drafts it with no number of the page's", async () => {
  serve({ head: 3 });
  const { S, A, w } = fresh();
  let shown = null;
  w.onApproval = () => { shown = textOf(R.rulesPage(S, A).main); };
  await approveIt(S, A);
  assert.match(shown, /Waiting for MetaMask… Check what your wallet shows before you sign\. Its transaction should take number 3\./, "numberFor's number, while the approval is signed");
  assert.equal(S.rf.msg, null);
  assert.equal(S.rf.number, null, "not shown once the approval is signed");
  assert.deepEqual(signed(w).map((t) => t.primaryType), ["ApproveProposal", "ProposalApprove"]);
  // the approval's transaction is asked for with no number or line: signFirst's own draft
  const real = drafts().filter((b) => b.body.approvals[0] === APPROVAL);
  assert.equal(real.length, 1, "drafted once, at the node's number");
  assert.deepEqual([real[0].nonce, real[0].nonceLane], [undefined, undefined]);
  assert.equal(signed(w)[1].message.header.nonce, "3");
  assert.equal(submits().length, 1);
  assert.equal(A.went, `/proposal/${PID}`);
});

test("a change sent, or a number taken, while the wallet signs the approval keeps the signed approval on the page", async () => {
  // a change of this identity sent here at 3 while the wallet signs the approval: one
  // change at a time, so the approval stays here and nothing is sent
  serve({ head: 3 });
  const one = fresh();
  one.w.onApproval = () => {
    const hd = { principal: ID1, keyId: C.addressWord(A1), nonceLane: 0 };
    G.noteSent(one.S, "0x" + "73".repeat(32), { op: "DELEGATION_REVOKE", at: NOW, until: NOW + 3600000, space: G.spaceOfHeader(hd), nonce: "3" });
  };
  await approveIt(one.S, one.A);
  assert.deepEqual(signed(one.w).map((t) => t.primaryType), ["ApproveProposal"], "the transaction never reached the wallet");
  assert.ok(drafts().every((b) => b.body.approvals[0] === STAND_IN), "the signed approval never went to this validator");
  assert.equal(submits().length, 0);
  assert.match(one.S.rf.msg, /^Your last change from this wallet is still waiting for a block\. .+ Your signed approval was never sent, so nothing was approved\.$/);
  assert.equal(one.S.rf.number, null);
  // a request this browser keeps takes 3 while the wallet signs the approval: asked again
  // before the approval leaves the page, it stays here; no transaction, nothing sent
  serve({ head: 3 });
  const two = fresh();
  two.w.onApproval = () => keep(3);
  await approveIt(two.S, two.A);
  assert.deepEqual(signed(two.w).map((t) => t.primaryType), ["ApproveProposal"], "the transaction never reached the wallet");
  assert.ok(drafts().every((b) => b.body.approvals[0] === STAND_IN), "the signed approval never went to this validator");
  assert.equal(submits().length, 0);
  const until = two.S.rf.msg.match(/after (.+) if it never is/)[1];
  assert.equal(two.S.rf.msg, `A signing request in this browser hasn't gone through yet: Revoke delegation manager 0x6c2a…19e7. A second change now wouldn't go through. Sign this one once that request is in a block, or after ${until} if it never is. Your signed approval was never sent, so nothing was approved.`);
  assert.equal(two.S.rf.number, null);
});

test("a change sent while the stand-in is checked stops the approval before the wallet signs anything", async () => {
  serve({ head: 3 });
  const { S, A, w } = fresh();
  // the node's reading of the stand-in: meanwhile a change of this identity is sent from here
  let noted = false;
  const fetch0 = globalThis.fetch;
  globalThis.fetch = async (path, opts) => {
    if (!noted && path === `${API}/describe`) {
      noted = true;
      const hd = { principal: ID1, keyId: C.addressWord(A1), nonceLane: 0 };
      G.noteSent(S, "0x" + "75".repeat(32), { op: "DELEGATION_REVOKE", at: NOW, until: NOW + 3600000, space: G.spaceOfHeader(hd), nonce: "3" });
    }
    return fetch0(path, opts);
  };
  await approveIt(S, A);
  assert.deepEqual(signed(w), [], "the wallet was asked for nothing");
  assert.equal(submits().length, 0);
  assert.match(S.rf.msg, /^Your last change from this wallet is still waiting for a block\./);
  assert.doesNotMatch(S.rf.msg, /signed approval/);
});
