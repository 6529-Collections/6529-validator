// Rule version 15's member approvals (P61 N3.9, as amended): a member of a
// shared wallet approves a proposal with its own signature,
// PROPOSAL_APPROVE at opVersion 3 (ProposalApprove3<X>), under its own
// wallet's rules, and withdraws it: a payment on the wallet's everyday
// lane, a stop or a recovery of the shared wallet as a safety approval
// (P61 1.29), on a safety lane, with the recovery code alone where the
// wallet's rules let it. A 6529 wallet this computer keeps signs with this
// computer's passkey and the recovery code its rules need; the body
// carries the proposal's terms and its whole action, checked against its
// actionHash; the node's draft is checked whole before the passkey signs.
// Every wallet and figure is made up.
//
//   node --test crates/node-ui/tools/memberapprove315.test.mjs
//
// MEMBERAPPROVE_ASSETS=<an assets folder> runs these against another
// release's pages: on 0.31.3's (release/0.31.3), which offer no member
// approval, the tests marked "must fail" fail.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { installDom, textOf as rawText, all } from "./dom.mjs";
import { chainTypes, CHAIN as CHAIN9, NET } from "./walletdraft.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.?])/g, "$1");
const { store } = installDom();
globalThis.location.hostname = "localhost";
globalThis.location.port = "3101";
globalThis.location.origin = "http://localhost:3101";
globalThis.location.hash = "";
globalThis.PublicKeyCredential = function PublicKeyCredential() {};
globalThis.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
const NOW = 1797000000000;
Date.now = () => NOW;

const DIR = process.env.MEMBERAPPROVE_ASSETS ? pathToFileURL(process.env.MEMBERAPPROVE_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const R = await import(DIR + "rules.js");
const C = await import(DIR + "chain.js");
const API = await import(DIR + "wallet-api.js");
const WR = await import(DIR + "wallet-rules.js");
const WL = await import(DIR + "wallet.js");
// none on pages before member approvals: those tests fail, the rest still load
const MA = await import(DIR + "memberapprove.js").catch(() => ({}));
const P256 = await import(DIR + "p256.js");
const K = await import(DIR + "passkey.js");
// the fixtures' hashStruct: this tree's, whichever pages are under test
const FIX = await import(new URL("../assets/chain.js", import.meta.url).href);

const Z = "0x" + "0".repeat(64);
const KEY = "6529.wallets.v1";
const RAW = Uint8Array.from({ length: 16 }, (_, i) => 7 * i + 1);
const CODE = API.codeSigner(RAW).keyAddress.toLowerCase();
const OTHER_RAW = Uint8Array.from({ length: 16 }, (_, i) => 3 * i + 2);
const B1 = "0x5eed00000000000000000000000000000000a1b2";
const C1 = "0xc1c1000000000000000000000000000000000c1c";
const OUT = "0x6c2a0000000000000000000000000000000019e7";
const SH = "0x" + "5e".repeat(32);
const PID = "0x" + "9a".repeat(32);
const CUR = "0x" + "80".repeat(32);
const API_ID = "/api/v1/chain/id";
const CHAIN = { ...CHAIN9, rule_version: 15, state: "live", currency: { symbol: "$fake6529", asset_id: CUR, decimals: 18, test: true } };
// GET ops under rule version 15: shared wallets open, PROPOSAL_CREATE at opVersion 2.
const OPS15 = { ruleVersion: 15, currencyAsset: CUR, maxProposalMs: String(30 * 86400000), maxApprovalsPerTx: 43, ops: ["BALANCE_TRANSFER", "POLICY_SET", "SHARED_CREATE", "PROPOSAL_APPROVE", "PROPOSAL_EXECUTE"].map((name) => ({ name, opVersion: 1 })).concat([{ name: "PROPOSAL_CREATE", opType: 264, opVersion: 2 }]) };
const settle = async () => { for (let j = 0; j < 4; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); } };
const lcx = (x) => String(x).toLowerCase();

// ---------------------------------------------------------------- this computer's passkey
function authenticator(d) {
  const q = P256.publicOf(d);
  const der = (r, s) => {
    const int = (n) => { let x = [...P256.bytesOf(n)]; while (x.length > 1 && x[0] === 0) x.shift(); if (x[0] & 0x80) x.unshift(0); return [2, x.length, ...x]; };
    const body = [...int(r), ...int(s)];
    return Uint8Array.from([0x30, body.length, ...body]);
  };
  const calls = [];
  const get = async (o) => {
    calls.push(o);
    const ch = new Uint8Array(o.publicKey.challenge);
    const cd = new TextEncoder().encode(`{"type":"webauthn.get","challenge":"${K.b64url(ch)}","origin":"http://localhost:3101","crossOrigin":false}`);
    const ad = P256.concat(P256.sha256(new TextEncoder().encode("localhost")), [K.UP | K.UV], [0, 0, 0, 7]);
    const { r, s } = P256.signRaw(d, P256.concat(ad, P256.sha256(cd)));
    return { rawId: new Uint8Array([9, 9]).buffer, response: { authenticatorData: ad.buffer, clientDataJSON: cd.buffer, signature: der(r, s).buffer } };
  };
  Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0)", credentials: { create: async () => null, get } }, configurable: true });
  const kd = K.keyDesc6(q, 1, "localhost");
  return { calls, kept: { keyType: 6, credentialId: "0909", x: "0x" + q[0].toString(16), y: "0x" + q[1].toString(16), keyAddress: K.keyAddress(6, kd).toLowerCase(), rpId: "localhost", label: "This computer" } };
}

// ---------------------------------------------------------------- the chain's types
// ProposalApprove3<X>Body's fields as chain-tx proposal_actions.rs
// `structs` writes them, X's action struct by its pair (`body_struct`);
// TxHeader and the action structs from schema.rs (walletdraft.mjs).
const SRC = readFileSync(new URL("../../chain-tx/src/proposal_actions.rs", import.meta.url), "utf8").replace(/\r\n/g, "\n");
function rustApproveBody() {
  const block = /approve_body,\s*vec!\[([\s\S]*?)\],\s*\)\);/.exec(SRC);
  assert.ok(block, "structs() writes the member approval's body");
  const ty = (t) => {
    t = t.trim();
    if (t === "st(action)") return "ACTION";
    const m = /^Ty::(BytesN|Uint)\((\d+)\)$/.exec(t);
    if (m) return m[1] === "BytesN" ? `bytes${m[2]}` : `uint${m[2]}`;
    throw new Error(`a type proposal_actions.rs writes as ${t}`);
  };
  return [...block[1].matchAll(/\("(\w+)", ([^\n]+?)\),\s*$/gm)].map((m) => [m[1], ty(m[2])]);
}
const BODY_OF = (action) => rustApproveBody().map(([n, t]) => [n, t === "ACTION" ? action : t]);
const BODY = BODY_OF("BalanceTransferBody");
const { structs: CHAIN_STRUCTS } = chainTypes();
const fieldsOf = (list) => list.map(([name, type]) => ({ name, type }));
// Each pair's names as chain-tx writes them: `names` and `body_struct`.
const PAIRS = {
  [0x0901]: { primary: "ProposalApprove3Transfer", action: "BalanceTransferBody", pair: "PAIR_TRANSFER" },
  [0x010b]: { primary: "ProposalApprove3PolicyCancel", action: "PolicyCancelBody", pair: "PAIR_POLICY_CANCEL" },
  [0x0106]: { primary: "ProposalApprove3RecoveryStart", action: "RecoveryStartBody", pair: "PAIR_RECOVERY_START" },
};
// The types a draft of pair `op` carries: the domain, the primary and
// every struct it reaches, from chain-tx's tables.
function typesFor(op) {
  const x = PAIRS[op];
  const all = { ...CHAIN_STRUCTS, [x.primary]: [["header", "TxHeader"], ["body", `${x.primary}Body`]], [`${x.primary}Body`]: BODY_OF(x.action) };
  const out = { EIP712Domain: fieldsOf(CHAIN_STRUCTS.EIP712Domain) };
  const todo = [x.primary];
  while (todo.length) {
    const n = todo.pop();
    if (out[n]) continue;
    out[n] = fieldsOf(all[n]);
    for (const [, t] of all[n]) { const b = t.replace(/\[\]$/, ""); if (all[b]) todo.push(b); }
  }
  return out;
}
function nodeValue(type, v, structs) {
  if (type.endsWith("[]")) return (v || []).map((x) => nodeValue(type.slice(0, -2), x, structs));
  if (structs[type]) return Object.fromEntries(structs[type].map(([n, t]) => [n, nodeValue(t, v[n], structs)]));
  const u = /^uint(\d+)$/.exec(type);
  if (u) { const n = BigInt(v === null || v === undefined ? 0 : String(v)); return Number(u[1]) <= 32 ? Number(n) : n.toString(); }
  return String(v).toLowerCase();
}
const word = (a) => "0x" + "0".repeat(24) + String(a).slice(2).toLowerCase();

// ---------------------------------------------------------------- the node
// rule version 15 takes no memo (chain-api reads a payment with one as
// closed, `actionNotRun`)
const action = { assetId: CUR, amount: "25000000000000000000", recipientKind: 2, recipient: C.addressWord(OUT), memo: Z };
const actionHash = (a) => FIX.structHashOf("BalanceTransferBody", a, { BalanceTransferBody: C.TRANSFER_BODY });
// A schemaVersion 2 payment of SH, as GET /v1/proposal/{id} reads it:
// members `me` (this computer's wallet), B1 and C1.
function v2Read(me, o = {}) {
  const p = {
    schemaVersion: 2, account: SH, status: "open", takesApprovals: true, closedWhy: null,
    pair: { opType: 2305, opVersion: 1, kind: "payment" }, class: 1, actionHash: actionHash(action),
    creator: { member: true }, ruleVersion: 15, createdMs: String(NOW - 3600000), expiresMs: String(NOW + 7 * 86400000), queuedMs: "0",
    memberApprovals: 0, approvals: 0, action: { ...action, to: { kind: "address", address: OUT } },
    members: [{ address: me, approved: false, mark: null, counts: false }, { address: B1, approved: false, mark: null, counts: false }, { address: C1, approved: false, mark: null, counts: false }],
    execute: "notYet", proposalActions: true, ...o,
  };
  p.approve = { networkId: NET, proposalId: PID, account: SH, opType: 2305, opVersion: 1, expiresAt: p.expiresMs, actionHash: p.actionHash, memberApprovalOpVersion: 3, digest: "0x" + "d1".repeat(32), ...(o.approve || {}) };
  if (o.action && !o.approve) p.approve.actionHash = p.actionHash;
  return p;
}
// A stop of SH's waiting recovery (POLICY_CANCEL kind 2), and a recovery
// of SH giving it members X1 and X2, as GET /v1/proposal/{id} reads them.
const X1 = "0x" + "a1".repeat(20), X2 = "0x" + "a2".repeat(20);
const stopAction = { kind: 2, proposalId: Z };
const recoveryBody = { version: 1, members: [X1, X2].map((a) => ({ kind: 1, id: word(a) })), nodes: [{ class: 1, op: 1, inputs: [], arg: "0x00" }, { class: 1, op: 1, inputs: [], arg: "0x01" }, { class: 1, op: 2, inputs: [0, 1], arg: "0x" }, { class: 2, op: 1, inputs: [], arg: "0x00" }, { class: 2, op: 1, inputs: [], arg: "0x01" }, { class: 2, op: 2, inputs: [0, 1], arg: "0x" }] };
const recoveryAction = { version: 1, members: [X1, X2].map((address, index) => ({ index, address })), rules: [{ class: "money", tree: { op: "all", of: [{ op: "member", member: 0 }, { op: "member", member: 1 }] } }, { class: "policy", tree: { op: "all", of: [{ op: "member", member: 0 }, { op: "member", member: 1 }] } }], recovery: false, body: recoveryBody };
const POLICY_STRUCTS = { PolicyMember: CHAIN_STRUCTS.PolicyMember, PolicyNode: CHAIN_STRUCTS.PolicyNode };
function ruleChange(me, kind, o = {}) {
  const stop = kind === "stopChange";
  // the record's actionHash, the one the node's approval terms name: the action's, or `o.actionHash`
  const hash = o.actionHash || (stop ? FIX.structHashOf("PolicyCancelBody", stopAction, { PolicyCancelBody: CHAIN_STRUCTS.PolicyCancelBody }) : FIX.structHashOf("RecoveryStartBody", recoveryBody, { RecoveryStartBody: CHAIN_STRUCTS.RecoveryStartBody, ...POLICY_STRUCTS }));
  const opType = stop ? 0x010b : 0x0106;
  return v2Read(me, { pair: { opType, opVersion: 1, kind }, class: stop ? 2 : 3, actionHash: hash, action: stop ? stopAction : recoveryAction, approve: { opType, opVersion: 1, actionHash: hash }, ...o });
}
let sent = [];
let reply = {};
let described = [];
// `o.lie(typedData)`: the node edits its draft; `o.refuse`: the submit's
// refusal (`o.lieFrom`: from that draft on); `o.fee(n)`: the n-th draft's fee as a fraction [a, b] of the
// usual; `o.effect(effect)`: the node's reading of the draft (POST
// /describe, chain-api's `proposal_approve3`), by default the member's
// own as `o.p` reads it.
function serve(me, policy, o = {}) {
  sent = [];
  reply = {};
  reply[`${API_ID}/wallets/${lcx(me)}?at=head`] = () => [200, { read: {}, data: { policy } }];
  for (const w of [B1, C1]) reply[`${API_ID}/wallets/${w}?at=head`] = () => [404, { error: { code: "no_rules", message: "no rules" } }];
  const drafted = [];
  described = [];
  reply[API.DRAFT] = (b) => {
    if (Number(b.opType) !== 0x0109 || Number(b.opVersion) !== 3) return [400, { error: { code: "bad", message: "not here" } }];
    const entries = 1 + (b.cosigners || []).length;
    const maxWork = "425300", sizeBytes = 400 + 120 * entries;
    const per = (k) => BigInt(CHAIN.fees.base.find((x) => x.kind === k).per_unit);
    const worst = BigInt(maxWork) * per("ru") + BigInt(sizeBytes) * per("bytes");
    const up = o.fee ? o.fee(drafted.length) : [1n, 1n];
    const header = {
      ruleVersion: 15, principal: b.principal ? lcx(b.principal) : Z, keyType: b.keyType, keyId: word(b.signer), authRef: Z, nonceLane: b.nonceLane || 0, nonce: "7",
      notBefore: String(NOW - 60000), expiresAt: String(NOW + 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: (((worst * 2n + worst / 4n) * up[0]) / up[1]).toString(), maxWork, tipPerRU: "0",
    };
    const x = PAIRS[Number(b.body.opType)];
    const types = typesFor(Number(b.body.opType));
    const structs = Object.fromEntries(Object.entries(types).map(([k, v]) => [k, v.map((f) => [f.name, f.type])]));
    const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: x.primary, types, message: { header, body: nodeValue(`${x.primary}Body`, b.body, structs) } };
    // from the `o.lieFrom`-th draft on (0, the card's own fee draft)
    if (o.lie && drafted.length >= (o.lieFrom || 0)) o.lie(typedData);
    const d = { txId: C.eip712Digest(typedData), opType: 0x0109, opVersion: 3, typedData, unsigned: "0x" + "ab".repeat(400), signatures: [], fee: { maxWork, maxFee: header.maxFee, sizeBytes } };
    drafted.push(d);
    return [200, { read: {}, data: d }];
  };
  reply[`${API_ID}/describe`] = () => {
    const d = drafted[drafted.length - 1];
    const b = d.typedData.message.body;
    const m = (o.p && o.p.members ? o.p.members : []).findIndex((x) => lcx(x.address) === lcx(me));
    const row = m >= 0 ? o.p.members[m] : null;
    const effect = { kind: "proposal_approve3", proposal: b.proposalId, account: b.account, act: b.act === 1 ? "approve" : b.act === 2 ? "withdraw" : "other", member: m >= 0 ? m : null, approved: !!(row && row.approved), counts: !!(row && row.counts), closedWhy: null, fails: null };
    described.push(effect);
    return [200, { read: {}, data: { effect: o.effect ? o.effect(effect) : effect } }];
  };
  reply[API.SUBMIT] = (b) => (o.refuse ? [409, { error: { code: "refused", message: o.refuse } }] : [200, { read: {}, data: { txId: drafted[drafted.length - 1].txId } }]);
  globalThis.fetch = async (path, opt = {}) => {
    const body = opt.body ? JSON.parse(opt.body) : null;
    sent.push([path, body]);
    const r = reply[path];
    const [status, out] = r ? r(body) : [404, { error: { code: "not_found", message: "none" } }];
    return { ok: status < 400, status, json: async () => out };
  };
}
const drafts = () => sent.filter(([p]) => p === API.DRAFT).map(([, b]) => b);
const submits = () => sent.filter(([p]) => p === API.SUBMIT).map(([, b]) => b);

// The shared wallet as the page reads it: members `me`, B1 and C1; two of
// them to pay, all three to change its rules or to recover it.
const all3 = { op: "all", of: [0, 1, 2].map((member) => ({ op: "member", member })) };
const acctOf = (me) => ({ account: SH, kind: "shared", status: "active", seq: "0", balance: { asset: CUR, available: "100000000000000000000" }, pending: null,
  policy: { version: 1, members: [me, B1, C1].map((address, index) => ({ index, address })), recovery: true,
    rules: [{ class: "money", tree: { op: "atLeast", k: 2, of: [0, 1, 2].map((member) => ({ op: "member", member })) } }, { class: "policy", tree: all3 }, { class: "recovery", tree: all3 }] } });

// ---------------------------------------------------------------- the page
// This computer's 6529 wallet: its passkey and its recovery code, under
// the Wallet tab's rules; the proposal page for `read(me)`. `o.pending`:
// the shared wallet's waiting change, as its read gives it; `o.nodeMs`: the
// node's time (this computer's clock stays NOW).
function at(read, o = {}) {
  const au = authenticator(o.seed || 31337n);
  const me = au.kept.keyAddress;
  const mine = { address: me, handle: null, signers: [au.kept, { keyType: 5, keyAddress: CODE, label: "Recovery code" }], codeCheckedMs: NOW, activity: [], rulesHere: NOW };
  store.clear();
  window.localStorage.setItem(KEY, JSON.stringify({ wallets: [mine] }));
  const policy = o.policy ? o.policy(me) : WR.twoSignerPolicy([me], CODE);
  const p = read(me);
  serve(me, policy, { ...o, p });
  const S = { session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: B1 }, now: () => (o.nodeMs || NOW) / 1000, idv: { ops: OPS15, tx: {} }, rulesPreMs: 0, path: `/proposal/${PID}`, rv: { shared: { [SH]: { ...acctOf(me), pending: o.pending || null } }, wallets: {}, props: { [PID]: p } } };
  WL.resetWallet(S);
  S.rf = { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, path: S.path };
  const A = { went: null, rerender() {}, go(x) { A.went = x; }, flash() {} };
  return { S, A, au, me, p };
}
const view = (S, A) => R.rulesPage(S, A).main;
const page = (S, A) => textOf(view(S, A));
const press = (main, text) => { const b = all(main, "button").find((x) => textOf(x).trim() === text && !x.hasAttribute("disabled")); assert.ok(b, `a button ${text}`); b.click(); };
const typeCode = (main, raw = RAW) => { const box = all(main, "input").find((x) => x.getAttribute("aria-label") === "Your recovery code"); assert.ok(box, "a recovery code box"); box.value = K.recoveryCode(raw); };
// The page drawn until its reads are in: the wallet's rules, then the
// fee its card drafts before anything is signed.
async function ready(S, A) {
  for (let i = 0; i < 3; i++) { R.rulesPage(S, A); await settle(); }
}
// What a press drafted: the drafts since the page was ready (the card's
// own fee draft is before).
let mark = 0;
const pressed = () => sent.slice(mark).filter(([q]) => q === API.DRAFT).map(([, b]) => b);
async function approveWith(S, A, label, raw = RAW) {
  await ready(S, A);
  mark = sent.length;
  const main = view(S, A);
  typeCode(main, raw);
  press(main, label);
  await settle();
}

// ---------------------------------------------------------------- approve
test("must fail on 0.31.3: this computer's wallet approves a payment with its passkey and its recovery code, by PROPOSAL_APPROVE opVersion 3", async () => {
  const { S, A, au, me } = at((me) => v2Read(me));
  await ready(S, A);
  const t = page(S, A);
  assert.match(t, /Approve with your 6529 wallet/);
  assert.match(t, new RegExp(`Approve paying 25 \\$fake6529 to ${OUT} from shared wallet 0x5e5e…5e5e\\? This computer and your recovery code are needed\\.`));
  assert.match(t, /Fee: up to 0\.02 \$fake6529, from this wallet's own balance\./, "the fee limit, drafted before anything is signed");
  assert.match(t, /0x[0-9a-f]{4}…[0-9a-f]{4} \(on this computer\) Not yet/, "its row in the members list");
  await approveWith(S, A, "Approve");
  const [req] = pressed();
  assert.ok(req, "drafted");
  assert.deepEqual([req.opType, req.opVersion, lcx(req.signer), req.keyType, req.principal, req.nonceLane], [0x0109, 3, me, 6, null, 0], "PROPOSAL_APPROVE at opVersion 3, signed by the wallet's passkey at entry 0, at principal zero, on the everyday lane");
  assert.deepEqual(req.cosigners.map((c) => [c.signer, c.keyType]), [[CODE, 5]], "the recovery code as its co-signer");
  assert.deepEqual(req.body, { proposalId: PID, account: SH, opType: 2305, opVersion: 1, action: { assetId: CUR, amount: action.amount, recipientKind: 2, recipient: C.addressWord(OUT), memo: action.memo }, expiresAt: String(NOW + 7 * 86400000), act: 1 });
  assert.equal(au.calls.length, 1, "one passkey prompt");
  const [sub] = submits();
  assert.deepEqual(sub.signatures.map((e) => [e.role, e.keyType]), [[0, 6], [2, 5]], "the passkey, then the code");
  assert.match(page(S, A), /Your approval was sent\. It counts once a block on the 6529 network has it\./);
});

test("an approval that no longer counts says so and asks to approve again; Approve again approves, Withdraw withdraws", async () => {
  const read = (me) => v2Read(me, { members: [{ address: me, approved: true, mark: "3", counts: false }, { address: B1, approved: false, mark: null, counts: false }, { address: C1, approved: false, mark: null, counts: false }], memberApprovals: 1, approvals: 1 });
  let { S, A } = at(read);
  await ready(S, A);
  const t = page(S, A);
  assert.match(t, /Your approval no longer counts: your wallet's rules changed after you approved\. Approve again\?/);
  await approveWith(S, A, "Approve again");
  assert.equal(pressed()[0].body.act, 1, "approve again: act 1");
  ({ S, A } = at(read));
  await approveWith(S, A, "Withdraw your approval");
  assert.equal(pressed()[0].body.act, 2, "withdraw: act 2");
  assert.match(page(S, A), /Withdrawing your approval was sent\./);
});

test("an approval that counts can be withdrawn, and isn't offered again", async () => {
  const { S, A } = at((me) => v2Read(me, { members: [{ address: me, approved: true, mark: "3", counts: true }, { address: B1, approved: false, mark: null, counts: false }, { address: C1, approved: false, mark: null, counts: false }], memberApprovals: 1, approvals: 1 }));
  await ready(S, A);
  const main = view(S, A);
  assert.match(textOf(main), /This wallet's approval counts\./);
  assert.equal(all(main, "button").filter((b) => /^Approve( again)?$/.test(textOf(b).trim())).length, 0);
  await approveWith(S, A, "Withdraw your approval");
  assert.equal(pressed()[0].body.act, 2);
  assert.equal(submits().length, 1);
});

// ---------------------------------------------------------------- the stops
test("a key another member's approval holds: whose, before anything is drafted", async () => {
  const { S, A } = at((me) => v2Read(me, { members: [{ address: me, approved: false, mark: null, counts: false }, { address: B1, approved: false, mark: null, counts: false }, { address: C1, approved: true, mark: "2", counts: true, keys: [CODE] }], memberApprovals: 1, approvals: 1 }));
  await ready(S, A);
  assert.match(page(S, A), /0xc1c1…0c1c's approval already used this backup key\. Approve with your other keys, or ask 0xc1c1…0c1c to withdraw their approval\./);
  assert.equal(all(view(S, A), "button").filter((b) => textOf(b).trim() === "Approve").length, 0);
  assert.equal(drafts().length, 0);
});

test("the chain's KEY_IN_USE at the code's entry, in words", async () => {
  const { S, A } = at((me) => v2Read(me), { refuse: `0x2217 KEY_IN_USE, detail ${0x200 * 65536 + 2}` });
  await approveWith(S, A, "Approve");
  assert.match(page(S, A), /Another member's approval already used this backup key\. Approve with your other keys, or ask that member to withdraw their approval\./);
});

test("another wallet's recovery code, a node whose draft isn't the approval asked, or a read that doesn't hold together: nothing is signed", async () => {
  let { S, A, au } = at((me) => v2Read(me));
  await approveWith(S, A, "Approve", OTHER_RAW);
  assert.match(page(S, A), /That recovery code isn't this wallet's, so nothing was signed\./);
  assert.equal(pressed().length, 0);
  assert.equal(au.calls.length, 0);
  for (const lie of [(td) => { td.message.body.act = 2; }, (td) => { td.message.body.action.amount = "26000000000000000000"; }, (td) => { td.message.body.opVersion = 2; }]) {
    ({ S, A, au } = at((me) => v2Read(me), { lie, lieFrom: 1 }));
    await approveWith(S, A, "Approve");
    assert.equal(au.calls.length, 0, "the passkey never asked");
    assert.equal(submits().length, 0);
    assert.match(page(S, A), /What your validator prepared isn't what you asked for/);
  }
  // a node whose draft for the card's fee isn't the approval: no fee, nothing offered
  ({ S, A, au } = at((me) => v2Read(me), { lie: (td) => { td.message.body.act = 2; } }));
  await ready(S, A);
  assert.match(page(S, A), /This validator couldn't work out the fee, so nothing is offered to sign\./);
  assert.equal(all(view(S, A), "button").filter((b) => textOf(b).trim() === "Approve").length, 0);
  // an action that isn't its actionHash: nothing offered, nothing drafted
  ({ S, A, au } = at((me) => v2Read(me, { actionHash: "0x" + "ac".repeat(32), approve: { actionHash: "0x" + "ac".repeat(32) } })));
  await ready(S, A);
  assert.match(page(S, A), /This validator's reading of the proposal doesn't hold together, so nothing is offered to sign\./);
  assert.equal(all(view(S, A), "button").filter((b) => textOf(b).trim() === "Approve").length, 0);
  assert.equal(drafts().length, 0);
});

test("rules this computer's keys don't meet, a v1 proposal, and a node that didn't say the wallet's rules: no member approval", async () => {
  // a payment rule that needs a third key this computer doesn't keep
  const third = "0x" + "3d".repeat(20);
  let { S, A } = at((me) => v2Read(me), { policy: (me) => WR.makePolicy2([[WR.WALLET, me], [WR.WALLET, CODE], [WR.WALLET, third]], [[WR.MONEY, ["ALL", [["M", 0], ["M", 1], ["M", 2]]]], [WR.POLICY, ["ALL", [["M", 0], ["M", 1]]]], [WR.RECOVERY, ["M", 1]], [WR.EVERYDAY, ["M", 0]], [WR.STOP, ["ALL", [["M", 0], ["M", 1]]]]], WR.DEFAULT_LIMIT, 7, 0) });
  await ready(S, A);
  assert.match(page(S, A), /This wallet's rules for paying need keys this computer doesn't keep, so it can't approve here\./);
  ({ S, A } = at((me) => ({ ...v2Read(me), schemaVersion: 1, approve: { digest: "0x" + "d1".repeat(32) } })));
  await ready(S, A);
  assert.doesNotMatch(page(S, A), /Approve with your 6529 wallet/, "a v1 proposal takes no opVersion 3 approval");
  ({ S, A } = at((me) => v2Read(me)));
  reply[`${API_ID}/wallets/${lcx(S.rv.props[PID].members[0].address)}?at=head`] = () => [500, {}];
  await ready(S, A);
  assert.match(page(S, A), /This validator didn't say what this wallet's rules are, so Approve stays off\./);
});

// ---------------------------------------------------------------- a stop, a recovery
const BEN = "0x" + "be".repeat(20);
const withContact = (me) => WR.defaultPolicy([me], CODE, BEN);
// The shared wallet's waiting recovery, as GET /v1/shared reads it, two
// days from the node's time.
const WAITING_RECOVERY = { kind: "recovery", appliesAtMs: String(NOW + 2 * 86400000), policy: null };
test("must fail on 0.31.3: a stop of the shared wallet's waiting recovery, approved by the recovery code alone, at principal zero on a safety lane", async () => {
  const { S, A, au, me } = at((me) => ruleChange(me, "stopChange"), { policy: withContact, pending: WAITING_RECOVERY });
  await ready(S, A);
  const t = page(S, A);
  assert.match(t, /^Proposed stop Stopping the waiting recovery of shared wallet 0x5e5e…5e5e\. Of /);
  assert.match(t, /Its rule needs all of /, "the shared wallet's rule for changing its rules");
  assert.match(t, /Approve stopping the waiting recovery of shared wallet 0x5e5e…5e5e\? Your recovery code is needed\./);
  assert.match(t, /It doesn't use your wallet's daily fee allowance, so you can approve it even when that is used up\./);
  assert.match(t, /Connect the member wallet you approve with, from a wallet app in your browser\./, "a wallet app's member wallet approves it below");
  await approveWith(S, A, "Approve");
  const [req] = pressed();
  assert.deepEqual([req.opType, req.opVersion, lcx(req.signer), req.keyType, lcx(req.member), req.principal, req.nonceLane], [0x0109, 3, me, 5, CODE, null, 8], "the code signs entry 0 for the wallet, at principal zero, on safety lane 8");
  assert.deepEqual(req.cosigners, [], "the code alone");
  assert.deepEqual(req.body, { proposalId: PID, account: SH, opType: 0x010b, opVersion: 1, action: { kind: 2, proposalId: Z }, expiresAt: String(NOW + 7 * 86400000), act: 1 });
  assert.equal(au.calls.length, 0, "the phone is never asked");
  assert.deepEqual(submits()[0].signatures.map((e) => [e.role, e.keyType]), [[0, 5]]);
  assert.match(page(S, A), /Your approval was sent\./);
});

test("a stop under the Wallet tab's two-signer rules needs this computer and the code, still on a safety lane", async () => {
  const { S, A, au } = at((me) => ruleChange(me, "stopChange"), { pending: WAITING_RECOVERY });
  await ready(S, A);
  assert.match(page(S, A), /This computer and your recovery code are needed\./);
  await approveWith(S, A, "Approve");
  const [req] = pressed();
  assert.deepEqual([req.keyType, req.nonceLane, req.cosigners.map((c) => [c.signer, c.keyType])], [6, 8, [[CODE, 5]]]);
  assert.equal(au.calls.length, 1);
});

test("a recovery of the shared wallet: its new rules in words, and the code alone approves it", async () => {
  const { S, A, me } = at((me) => ruleChange(me, "recovery"), { policy: withContact });
  await ready(S, A);
  const t = page(S, A);
  assert.match(t, /^Proposed recovery A recovery of shared wallet 0x5e5e…5e5e: once it is approved and sent, the recovery starts, and after its wait the shared wallet's signing rules are the new ones below\./);
  assert.match(t, new RegExp(`The new rules Member 1 ${X1} Member 2 ${X2} Spending Both `), "each member written out whole");
  assert.match(t, /Changing members and rules Both /);
  assert.match(t, /Recovery No recovery person\./, "the new rules have no recovery rule, said so");
  await approveWith(S, A, "Approve");
  const [req] = pressed();
  assert.deepEqual([req.opType, req.opVersion, lcx(req.signer), req.keyType, req.nonceLane], [0x0109, 3, me, 5, 8]);
  assert.deepEqual(req.body.action, recoveryBody);
  assert.deepEqual([req.body.opType, req.body.act], [0x0106, 1]);
  assert.equal(submits().length, 1);
});

test("the node's reading of the approval stops it before any key signs: closed, other terms, nothing to withdraw", async () => {
  for (const [effect, words] of [
    [(e) => ({ ...e, closedWhy: "expired", fails: { code: "0x2208", name: "PROPOSAL_CLOSED", detail: 65536 } }), /It takes no approvals now, so nothing was signed\./],
    [(e) => ({ ...e, fails: { code: "0x220c", name: "PROPOSAL_APPROVAL_INVALID", detail: 6 * 65536 } }), /The proposal's terms on the chain aren't the ones this page read, or this wallet can't approve it, so nothing was signed\./],
    [(e) => ({ ...e, member: null }), /This validator doesn't read this wallet as a member of the shared wallet's rules, so nothing was signed\./],
    [(e) => ({ ...e, kind: "proposal_approve" }), /This validator couldn't read the approval, so nothing was signed\./],
  ]) {
    const { S, A, au } = at((me) => v2Read(me), { effect });
    await approveWith(S, A, "Approve");
    assert.equal(described.length, 1, "read once");
    assert.match(page(S, A), words);
    assert.equal(au.calls.length, 0, "the passkey never asked");
    assert.equal(submits().length, 0);
  }
  const { S, A, au } = at((me) => v2Read(me, { members: [{ address: me, approved: true, mark: "3", counts: true }, { address: B1, approved: false, mark: null, counts: false }, { address: C1, approved: false, mark: null, counts: false }] }), { effect: (e) => ({ ...e, approved: false }) });
  await approveWith(S, A, "Withdraw your approval");
  assert.match(page(S, A), /This validator reads no approval of this wallet to withdraw, so nothing was signed\./);
  assert.equal(au.calls.length, 0);
});

test("a stop no proposal carries is neither shown as one nor approved: a cancel of a proposal (kind 3), a control change's (kind 4), a stop naming a proposal, a stop with no proposalId", async () => {
  const cancel3 = { kind: 3, proposalId: "0x" + "77".repeat(32) };
  for (const action of [cancel3, { kind: 4, proposalId: Z }, { kind: 2, proposalId: "0x" + "77".repeat(32) }, { kind: 2 }]) {
    const { S, A } = at((me) => ruleChange(me, "stopChange", { action, actionHash: FIX.structHashOf("PolicyCancelBody", { proposalId: Z, ...action }, { PolicyCancelBody: CHAIN_STRUCTS.PolicyCancelBody }) }), { policy: withContact, pending: WAITING_RECOVERY });
    R.rulesPage(S, A);
    await settle();
    const t = page(S, A);
    assert.match(t, /This app can't show, approve or send this kind of proposal yet\./, JSON.stringify(action));
    assert.doesNotMatch(t, /Approve with your 6529 wallet|Proposed cancel/);
    assert.equal(drafts().length, 0);
  }
  // and the body a stop's approval carries takes kinds 1 and 2 with a zero proposalId only
  assert.equal(MA.approveBody(PID, ruleChange(B1, "stopChange", { action: cancel3, actionHash: FIX.structHashOf("PolicyCancelBody", cancel3, { PolicyCancelBody: CHAIN_STRUCTS.PolicyCancelBody }) }), 1), null);
});

test("must fail on 0.31.3: a stop's approval is outside the daily fee allowance only while what it stops waits, by the node's time", async () => {
  const exempt = /It doesn't use your wallet's daily fee allowance/;
  const fee = /Fee: up to [0-9.]+ \$fake6529, from this wallet's own balance\./;
  // nothing waits: no exemption, and the page says the stop would do nothing
  let { S, A } = at((me) => ruleChange(me, "stopChange"), { policy: withContact });
  await ready(S, A);
  let t = page(S, A);
  assert.match(t, /^Proposed stop Stopping a recovery of shared wallet 0x5e5e…5e5e\. No recovery of it is waiting now, so sending this stop would do nothing\./);
  assert.match(t, /Approve stopping a recovery of shared wallet 0x5e5e…5e5e\? Your recovery code is needed\./);
  assert.doesNotMatch(t, exempt, "no pending change");
  assert.match(t, fee);
  // a waiting change of the other kind
  ({ S, A } = at((me) => ruleChange(me, "stopChange"), { policy: withContact, pending: { ...WAITING_RECOVERY, kind: "weakening" } }));
  await ready(S, A);
  t = page(S, A);
  assert.match(t, /No recovery of it is waiting now, so sending this stop would do nothing\./);
  assert.doesNotMatch(t, exempt, "a weakening waits, not a recovery");
  // a recovery due by the node's time, though not by this computer's clock
  ({ S, A } = at((me) => ruleChange(me, "stopChange"), { policy: withContact, pending: { ...WAITING_RECOVERY, appliesAtMs: String(NOW + 60000) }, nodeMs: NOW + 120000 }));
  await ready(S, A);
  t = page(S, A);
  assert.match(t, /No recovery of it is waiting now/);
  assert.doesNotMatch(t, exempt, "due by the node's time");
  // a weakening waits for a kind 1 stop: exempt
  const stop1 = { kind: 1, proposalId: Z };
  ({ S, A } = at((me) => ruleChange(me, "stopChange", { action: stop1, actionHash: FIX.structHashOf("PolicyCancelBody", stop1, { PolicyCancelBody: CHAIN_STRUCTS.PolicyCancelBody }) }), { policy: withContact, pending: { ...WAITING_RECOVERY, kind: "weakening" } }));
  await ready(S, A);
  t = page(S, A);
  assert.match(t, /^Proposed stop Stopping the waiting change to the signing rules of shared wallet 0x5e5e…5e5e\. Of /);
  assert.match(t, exempt);
  // a recovery's approval: exempt whatever waits
  ({ S, A } = at((me) => ruleChange(me, "recovery"), { policy: withContact }));
  await ready(S, A);
  assert.match(page(S, A), exempt);
  // a withdrawal never is
  ({ S, A } = at((me) => ruleChange(me, "stopChange", { members: [{ address: me, approved: true, mark: "3", counts: true }, { address: B1, approved: false, mark: null, counts: false }, { address: C1, approved: false, mark: null, counts: false }] }), { policy: withContact, pending: WAITING_RECOVERY }));
  await ready(S, A);
  t = page(S, A);
  assert.match(t, /This wallet's approval counts\./);
  assert.doesNotMatch(t, exempt);
});

test("must fail on 0.31.3: a recovery's new rules are its signed body's, never the node's reading of them", async () => {
  // the node reads other members and another rule than the body signs
  const X9 = "0x" + "a9".repeat(20);
  const lying = { ...recoveryAction, members: [X9].map((address, index) => ({ index, address })), rules: [{ class: "money", tree: { op: "member", member: 0 } }], recovery: true };
  const { S, A } = at((me) => ruleChange(me, "recovery", { action: lying }), { policy: withContact });
  await ready(S, A);
  const t = page(S, A);
  assert.match(t, new RegExp(`Member 1 ${X1} Member 2 ${X2} `), "the signed body's members, whole");
  assert.doesNotMatch(t, new RegExp(`${X9.slice(0, 6)}`), "never the node's reading");
  assert.match(t, /Recovery No recovery person\./, "the body has no recovery rule, whatever the node says");
});

// ---------------------------------------------------------------- the fee, and after a send
test("the fee limit is shown before anything is signed, and the press is held to it: a rise since stops it before the passkey", async () => {
  let { S, A, au } = at((me) => v2Read(me));
  await ready(S, A);
  assert.match(page(S, A), /Fee: up to 0\.02 \$fake6529, from this wallet's own balance\./);
  // the press drafts at a higher fee than the card showed
  ({ S, A, au } = at((me) => v2Read(me), { fee: (n) => (n === 0 ? [1n, 1n] : [3n, 2n]) }));
  await approveWith(S, A, "Approve");
  assert.match(page(S, A), /Fees went up since this page showed the fee, so nothing was signed\. Check the new fee, then try again\./);
  assert.equal(au.calls.length, 0, "the passkey never asked");
  assert.equal(submits().length, 0);
  // the card asks again, and shows the new figure
  await ready(S, A);
  assert.match(page(S, A), /Fee: up to 0\.03 \$fake6529/);
});

test("after a send the card holds until the read shows the approval, so a second press can't draft another; if its time runs out it says so", async () => {
  const { S, A, me } = at((me) => v2Read(me));
  await approveWith(S, A, "Approve");
  assert.equal(submits().length, 1);
  await ready(S, A);
  let t = page(S, A);
  assert.match(t, /Your approval was sent\. It counts once a block on the 6529 network has it\. This shows the change once a block has it\./);
  assert.equal(all(view(S, A), "button").filter((b) => /^(Approve|Withdraw your approval)$/.test(textOf(b).trim())).length, 0, "nothing to press");
  // the read shows it: the card reads as one that counts
  S.rv.props[PID] = v2Read(me, { members: [{ address: me, approved: true, mark: "3", counts: true }, { address: B1, approved: false, mark: null, counts: false }, { address: C1, approved: false, mark: null, counts: false }], memberApprovals: 1, approvals: 1 });
  await ready(S, A);
  assert.match(page(S, A), /This wallet's approval counts\./);
  // another send whose time runs out by the node's clock before the read
  // shows it: said on the very draw that lets the card go
  const x = at((me) => v2Read(me));
  await approveWith(x.S, x.A, "Approve");
  await ready(x.S, x.A);
  assert.match(page(x.S, x.A), /This shows the change once a block has it\./, "held");
  x.S.now = () => (NOW + 2 * 3600000) / 1000;
  t = page(x.S, x.A);
  assert.match(t, /Your approval was sent\. This page didn't see it recorded before its time ran out\./, "on the draw that lets it go");
  await ready(x.S, x.A);
  assert.match(page(x.S, x.A), /This page didn't see it recorded before its time ran out\./, "and on the draws after");
  assert.equal(all(view(x.S, x.A), "button").filter((b) => textOf(b).trim() === "Approve").length, 1);
});

test("a wallet with no rules of its own: the words fit the page", async () => {
  let { S, A, me } = at((me) => v2Read(me));
  reply[`${API_ID}/wallets/${lcx(me)}?at=head`] = () => [404, { error: { code: "no_rules", message: "no rules" } }];
  await ready(S, A);
  assert.match(page(S, A), /This wallet has no rules of its own, so it approves with its own key in the section below, connected from a wallet app in your browser\./);
  assert.match(page(S, A), /Connect the wallet you approve or send with, from a wallet app in your browser\. A wallet with signing rules of its own approves with its own keys, on the computer that keeps them\./);
  ({ S, A, me } = at((me) => ruleChange(me, "stopChange"), { policy: withContact, pending: WAITING_RECOVERY }));
  reply[`${API_ID}/wallets/${lcx(me)}?at=head`] = () => [404, { error: { code: "no_rules", message: "no rules" } }];
  await ready(S, A);
  assert.match(page(S, A), /This wallet has no rules of its own, so it approves with its own key in the section below, connected from a wallet app in your browser\./);
  assert.match(page(S, A), /Connect the member wallet you approve with, from a wallet app in your browser\./, "and the section below takes it");
});

test("a stop whose rule is met takes effect once someone sends it", async () => {
  const { S, A } = at((me) => ruleChange(me, "stopChange", { execute: "carriesOut" }), { policy: withContact, pending: WAITING_RECOVERY });
  await ready(S, A);
  assert.match(page(S, A), /Its rule is met: it takes effect once someone sends it\./);
  assert.doesNotMatch(page(S, A), /This app can't send it yet/);
});

// ---------------------------------------------------------------- the template
test("the page's stop's and recovery's member approvals are chain-tx's, field for field", () => {
  for (const [k, op] of [["stopChange", 0x010b], ["recovery", 0x0106]]) {
    const x = C.APPROVE3[k];
    const y = PAIRS[op];
    assert.equal(x.primary, y.primary);
    assert.deepEqual(x.pair, [op, 1]);
    assert.equal(x.action, y.action);
    assert.deepEqual(x.body, BODY_OF(y.action));
    assert.match(SRC, new RegExp(`${y.pair} => "${y.action}"`), "body_struct");
    assert.match(SRC, new RegExp(`${y.pair} => \\(\\s*"ProposalCreate2\\w+",\\s*"ProposalCreate2\\w+Body",\\s*"${y.primary}",\\s*"${y.primary}Body",`), "names");
    const two = (list) => list.map(([n, t]) => [n, t]);
    const want = { [y.action]: two(CHAIN_STRUCTS[y.action]) };
    for (const [, t] of CHAIN_STRUCTS[y.action]) { const b = t.replace(/\[\]$/, ""); if (CHAIN_STRUCTS[b]) want[b] = two(CHAIN_STRUCTS[b]); }
    assert.deepEqual(x.structs, want, "the action's structs, schema.rs's");
  }
});

test("the page's ProposalApprove3Transfer is chain-tx's, field for field", () => {
  const x = C.APPROVE3.payment;
  assert.deepEqual(x.body, BODY);
  assert.equal(x.primary, "ProposalApprove3Transfer");
  assert.match(SRC, /_ => \(\s*"ProposalCreate2Transfer",\s*"ProposalCreate2TransferBody",\s*"ProposalApprove3Transfer",\s*"ProposalApprove3TransferBody",/);
  assert.match(SRC, /PAIR_TRANSFER => "BalanceTransferBody"/);
  assert.deepEqual(x.structs.BalanceTransferBody, CHAIN_STRUCTS.BalanceTransferBody.map(([n, t]) => [n, t]));
  assert.match(SRC, /pub const APPROVE_VERSION: u16 = 3;/);
  assert.equal(x.version, 3);
  assert.match(SRC, /pub const ACT_APPROVE: u8 = 1;/);
  assert.match(SRC, /pub const ACT_WITHDRAW: u8 = 2;/);
  assert.deepEqual([C.ACT.APPROVE, C.ACT.WITHDRAW], [1, 2]);
  const ops = readFileSync(new URL("../../chain-tx/src/ops.rs", import.meta.url), "utf8");
  assert.match(ops, /pub const PROPOSAL_APPROVE: u16 = 0x0109;/);
  assert.equal(x.op, 0x0109);
});
