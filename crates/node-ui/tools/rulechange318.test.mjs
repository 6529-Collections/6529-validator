// A proposal of new signing rules for a shared wallet (rule version 15;
// P61 "Shared account rule changes by proposal, and member approvals"):
// its page shows the new rules its signed body gives, never the node's
// reading of them, who proposed it, who approved and whether each approval
// still counts; a 6529 wallet this computer keeps approves it with its own
// signature, PROPOSAL_APPROVE at opVersion 3 with the POLICY_SET pair
// (ProposalApprove3PolicySet), under its own rule for changing its rules,
// on its everyday nonces and inside its daily fee allowance (P61 rule
// version 15's class table: POLICY, not a safety approval). The fake node
// drafts the approval's types from chain-tx's own sources
// (proposal_actions.rs `structs`, `names` and `body_struct`; schema.rs).
// Every wallet and figure is made up.
//
//   node --test crates/node-ui/tools/rulechange318.test.mjs
//
// RULECHANGE_ASSETS=<an assets folder> runs these against another
// release's pages: on pages from before new rules by proposal, the tests
// marked "fails on older pages" fail.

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

const DIR = process.env.RULECHANGE_ASSETS ? pathToFileURL(process.env.RULECHANGE_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const R = await import(DIR + "rules.js");
const C = await import(DIR + "chain.js");
const API = await import(DIR + "wallet-api.js");
const WR = await import(DIR + "wallet-rules.js");
const WL = await import(DIR + "wallet.js");
const P256 = await import(DIR + "p256.js");
const K = await import(DIR + "passkey.js");
// the fixtures' hashStruct and rules: this tree's, whichever pages are under test
const FIX = await import(new URL("../assets/chain.js", import.meta.url).href);
const FR = await import(new URL("../assets/rules.js", import.meta.url).href);

const Z = "0x" + "0".repeat(64);
const KEY = "6529.wallets.v1";
const RAW = Uint8Array.from({ length: 16 }, (_, i) => 7 * i + 1);
const CODE = API.codeSigner(RAW).keyAddress.toLowerCase();
const B1 = "0x5eed00000000000000000000000000000000a1b2";
const C1 = "0xc1c1000000000000000000000000000000000c1c";
const X1 = "0x" + "a1".repeat(20);
const X9 = "0x" + "a9".repeat(20);
const SH = "0x" + "5e".repeat(32);
const PID = "0x" + "9a".repeat(32);
const CUR = "0x" + "80".repeat(32);
const API_ID = "/api/v1/chain/id";
const CHAIN = { ...CHAIN9, rule_version: 15, state: "live", currency: { symbol: "$fake6529", asset_id: CUR, decimals: 18, test: true } };
const OPS15 = { ruleVersion: 15, currencyAsset: CUR, maxProposalMs: String(30 * 86400000), maxApprovalsPerTx: 43, ops: ["BALANCE_TRANSFER", "POLICY_SET", "SHARED_CREATE", "PROPOSAL_APPROVE", "PROPOSAL_EXECUTE"].map((name) => ({ name, opVersion: 1 })).concat([{ name: "PROPOSAL_CREATE", opType: 264, opVersion: 2, variant: { caseType: "pair", cases: [[2305, 1], [261, 1], [262, 1], [267, 1]].map(([opType, opVersion]) => ({ opType, opVersion, primaryType: null })) }, principalZero: true }]) };
const settle = async () => { for (let j = 0; j < 4; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); } };
const lcx = (x) => String(x).toLowerCase();
const word = (a) => "0x" + "0".repeat(24) + String(a).slice(2).toLowerCase();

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
// ProposalApprove3PolicySet as chain-tx writes it: the approval body's
// fields from proposal_actions.rs `structs`, its name from `names`, its
// action's struct from `body_struct`; PolicySetBody and TxHeader from
// schema.rs (walletdraft.mjs).
const SRC = readFileSync(new URL("../../chain-tx/src/proposal_actions.rs", import.meta.url), "utf8").replace(/\r\n/g, "\n");
const { structs: CHAIN_STRUCTS } = chainTypes();
function rustApproveBody(action) {
  const block = /approve_body,\s*vec!\[([\s\S]*?)\],\s*\)\);/.exec(SRC);
  assert.ok(block, "structs() writes the member approval's body");
  const ty = (t) => {
    t = t.trim();
    if (t === "st(action)") return action;
    const m = /^Ty::(BytesN|Uint)\((\d+)\)$/.exec(t);
    if (m) return m[1] === "BytesN" ? `bytes${m[2]}` : `uint${m[2]}`;
    throw new Error(`a type proposal_actions.rs writes as ${t}`);
  };
  return [...block[1].matchAll(/\("(\w+)", ([^\n]+?)\),\s*$/gm)].map((m) => [m[1], ty(m[2])]);
}
// the pair: ops.rs's POLICY_SET code, at the version proposal_actions.rs names
const PAIR = /pub const PAIR_POLICY_SET: Pair = \(code::(\w+), (\d+)\);/.exec(SRC);
const OPS_RS = readFileSync(new URL("../../chain-tx/src/ops.rs", import.meta.url), "utf8");
const OP = Number(new RegExp(`pub const ${PAIR[1]}: u16 = (0x[0-9A-Fa-f]{4});`).exec(OPS_RS)[1]);
const NAMES = /PAIR_POLICY_SET => \(\s*"(\w+)",\s*"(\w+)",\s*"(\w+)",\s*"(\w+)",/.exec(SRC);
const ACTION = /PAIR_POLICY_SET => "(\w+)"/.exec(SRC)[1];
const PRIMARY = NAMES[3];
const fieldsOf = (list) => list.map(([name, type]) => ({ name, type }));
function typesOf() {
  const all = { ...CHAIN_STRUCTS, [PRIMARY]: [["header", "TxHeader"], ["body", NAMES[4]]], [NAMES[4]]: rustApproveBody(ACTION) };
  const out = { EIP712Domain: fieldsOf(CHAIN_STRUCTS.EIP712Domain) };
  const todo = [PRIMARY];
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
const POLICY_STRUCTS = { PolicySetBody: CHAIN_STRUCTS.PolicySetBody, PolicyMember: CHAIN_STRUCTS.PolicyMember, PolicyNode: CHAIN_STRUCTS.PolicyNode };
const hashOf = (body) => FIX.structHashOf("PolicySetBody", body, POLICY_STRUCTS);

// ---------------------------------------------------------------- the proposal
// The new rules: `me`, B1 and X1 (C1 leaves), 2 of them to pay, all three
// to change the rules, no recovery person; as the proposal's signed body
// holds them.
const newBody = (me) => FR.policyBody([me, B1, X1], { money: 2, policy: 3, recovery: null, wait: null }, null);
const tree = (op, n, k) => ({ op, ...(k ? { k } : {}), of: Array.from({ length: n }, (_, member) => ({ op: "member", member })) });
// the node's reading of them (chain-api's policy_json), with the body
const readOf = (me, body) => ({ version: 1, members: [me, B1, X1].map((address, index) => ({ index, address })), recovery: false,
  rules: [{ class: "money", tree: tree("atLeast", 3, 2) }, { class: "policy", tree: tree("all", 3) }], body });
// A proposal of new rules for SH, as GET /v1/proposal/{id} reads it: its
// members `me`, B1 and C1, proposed by C1. `o`: fields over these.
function changeRead(me, o = {}) {
  const body = newBody(me);
  const hash = o.actionHash || hashOf(body);
  const p = {
    schemaVersion: 2, account: SH, status: "open", takesApprovals: true, closedWhy: null,
    pair: { opType: OP, opVersion: 1, kind: "changeRules" }, class: 2, actionHash: hash,
    creator: { member: true, address: C1 }, ruleVersion: 15, createdMs: String(NOW - 3600000), expiresMs: String(NOW + 7 * 86400000), queuedMs: "0",
    memberApprovals: 0, approvals: 0, action: readOf(me, body),
    members: [{ address: me, approved: false, mark: null, counts: false }, { address: B1, approved: false, mark: null, counts: false }, { address: C1, approved: false, mark: null, counts: false }],
    execute: "notYet", proposalActions: true, ...o,
  };
  p.approve = { networkId: NET, proposalId: PID, account: SH, opType: OP, opVersion: 1, expiresAt: p.expiresMs, actionHash: hash, memberApprovalOpVersion: 3, digest: "0x" + "d1".repeat(32) };
  return p;
}

// ---------------------------------------------------------------- the node
let sent = [];
let reply = {};
// `o.lie(typedData)`: the node edits its draft
function serve(me, policy, o = {}) {
  sent = [];
  reply = {};
  reply[`${API_ID}/wallets/${lcx(me)}?at=head`] = () => (policy ? [200, { read: {}, data: { policy } }] : [404, { error: { code: "no_rules", message: "no rules" } }]);
  for (const w of [B1, C1]) reply[`${API_ID}/wallets/${w}?at=head`] = () => [404, { error: { code: "no_rules", message: "no rules" } }];
  const drafted = [];
  reply[API.DRAFT] = (b) => {
    if (Number(b.opType) !== 0x0109 || Number(b.opVersion) !== 3 || Number(b.body.opType) !== OP) return [400, { error: { code: "bad", message: "not here" } }];
    const maxWork = "425300", sizeBytes = 900;
    const per = (k) => BigInt(CHAIN.fees.base.find((x) => x.kind === k).per_unit);
    const maxFee = ((BigInt(maxWork) * per("ru") + BigInt(sizeBytes) * per("bytes")) * 2n).toString();
    const header = {
      ruleVersion: 15, principal: b.principal ? lcx(b.principal) : Z, keyType: b.keyType, keyId: word(b.signer), authRef: Z, nonceLane: b.nonceLane || 0, nonce: "7",
      notBefore: String(NOW - 60000), expiresAt: String(NOW + 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee, maxWork, tipPerRU: "0",
    };
    const types = typesOf();
    const structs = Object.fromEntries(Object.entries(types).map(([k, v]) => [k, v.map((f) => [f.name, f.type])]));
    const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: PRIMARY, types, message: { header, body: nodeValue(NAMES[4], b.body, structs) } };
    if (o.lie && drafted.length > 0) o.lie(typedData);
    const d = { txId: C.eip712Digest(typedData), opType: 0x0109, opVersion: 3, typedData, unsigned: "0x" + "ab".repeat(400), signatures: [], fee: { maxWork, maxFee, sizeBytes } };
    drafted.push(d);
    return [200, { read: {}, data: d }];
  };
  reply[`${API_ID}/describe`] = () => {
    const b = drafted[drafted.length - 1].typedData.message.body;
    const m = o.p.members.findIndex((x) => lcx(x.address) === lcx(me));
    const row = o.p.members[m];
    return [200, { read: {}, data: { effect: { kind: "proposal_approve3", proposal: b.proposalId, account: b.account, act: b.act === 1 ? "approve" : "withdraw", member: m, approved: !!row.approved, counts: !!row.counts, closedWhy: null, fails: null } } }];
  };
  reply[API.SUBMIT] = () => [200, { read: {}, data: { txId: drafted[drafted.length - 1].txId } }];
  globalThis.fetch = async (path, opt = {}) => {
    const body = opt.body ? JSON.parse(opt.body) : null;
    sent.push([path, body]);
    const r = reply[path];
    const [status, out] = r ? r(body) : [404, { error: { code: "not_found", message: "none" } }];
    return { ok: status < 400, status, json: async () => out };
  };
}
const submits = () => sent.filter(([p]) => p === API.SUBMIT).map(([, b]) => b);

// The shared wallet as the page reads it: members `me`, B1 and C1; two of
// them to pay or to recover it, all three to change its rules.
const all3 = tree("all", 3);
const acctOf = (me) => ({ account: SH, kind: "shared", status: "active", seq: "0", balance: { asset: CUR, available: "100000000000000000000" }, pending: null,
  policy: { version: 1, members: [me, B1, C1].map((address, index) => ({ index, address })), recovery: true,
    rules: [{ class: "money", tree: tree("atLeast", 3, 2) }, { class: "policy", tree: all3 }, { class: "recovery", tree: tree("atLeast", 3, 2) }] } });

// ---------------------------------------------------------------- the page
// This computer's 6529 wallet, its passkey and its recovery code, under
// the Wallet tab's two-signer rules (or `o.policy(me)`; null: none of its
// own); the proposal page for `read(me)`.
function at(read, o = {}) {
  const au = authenticator(31337n);
  const me = au.kept.keyAddress;
  const mine = { address: me, handle: null, signers: [au.kept, { keyType: 5, keyAddress: CODE, label: "Recovery code" }], codeCheckedMs: NOW, activity: [], rulesHere: NOW };
  store.clear();
  window.localStorage.setItem(KEY, JSON.stringify({ wallets: [mine] }));
  const policy = o.policy !== undefined ? (o.policy && o.policy(me)) : WR.twoSignerPolicy([me], CODE);
  const p = read(me);
  serve(me, policy, { ...o, p });
  const S = { session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: B1 }, now: () => NOW / 1000, idv: { ops: OPS15, tx: {} }, rulesPreMs: 0, path: `/proposal/${PID}`, rv: { shared: { [SH]: acctOf(me) }, wallets: {}, props: { [PID]: p } } };
  WL.resetWallet(S);
  S.rf = { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, path: S.path };
  const A = { went: null, rerender() {}, go(x) { A.went = x; }, flash() {} };
  return { S, A, au, me, p };
}
const view = (S, A) => R.rulesPage(S, A).main;
const page = (S, A) => textOf(view(S, A));
const press = (main, text) => { const b = all(main, "button").find((x) => textOf(x).trim() === text && !x.hasAttribute("disabled")); assert.ok(b, `a button ${text}`); b.click(); };
const typeCode = (main) => { const box = all(main, "input").find((x) => x.getAttribute("aria-label") === "Your recovery code"); assert.ok(box, "a recovery code box"); box.value = K.recoveryCode(RAW); };
async function ready(S, A) { for (let i = 0; i < 3; i++) { R.rulesPage(S, A); await settle(); } }
let mark = 0;
const pressed = () => sent.slice(mark).filter(([q]) => q === API.DRAFT).map(([, b]) => b);
async function approveWith(S, A, label) {
  await ready(S, A);
  mark = sent.length;
  const main = view(S, A);
  typeCode(main);
  press(main, label);
  await settle();
}
const short = (a) => `${a.slice(0, 6)}…${a.slice(-4)}`;

// ---------------------------------------------------------------- the page
test("fails on older pages: a proposal of new rules shows them from its signed body, who proposed it, and who approved, whether each still counts", async () => {
  // the node reads other members and rules than the body signs
  const lying = (me) => ({ ...readOf(me, newBody(me)), members: [X9].map((address, index) => ({ index, address })), rules: [{ class: "money", tree: { op: "member", member: 0 } }], recovery: true });
  const { S, A, me } = at((me) => changeRead(me, {
    action: lying(me),
    members: [{ address: me, approved: false, mark: null, counts: false }, { address: B1, approved: true, mark: "3", counts: true }, { address: C1, approved: true, mark: "2", counts: false }],
    memberApprovals: 2, approvals: 1,
  }));
  await ready(S, A);
  const t = page(S, A);
  assert.match(t, /^Proposed new rules New signing rules for shared wallet 0x5e5e…5e5e, as the proposal signs them\. Once the members approve and someone sends the change, these rules replace the ones it has now\./);
  assert.match(t, new RegExp(`Proposed [A-Z][a-z]{2} \\d+ [A-Z][a-z]{2}, \\d\\d:\\d\\d UTC, by ${short(C1)} `), "who proposed it");
  assert.match(t, new RegExp(`The new rules Member 1 ${me} On this computer Member 2 ${B1} Member 3 ${X1} New Spending Any 2 of `), "the signed body's members, whole; the new one tagged");
  assert.match(t, /Changing members and rules All of /);
  assert.match(t, /Recovery No recovery person\./, "the body has no recovery rule, whatever the node says");
  assert.match(t, new RegExp(`This member leaves: ${short(C1)}\\.`));
  assert.doesNotMatch(t, new RegExp(X9.slice(0, 6)), "never the node's reading");
  assert.match(t, /Its rule needs all of /, "the shared wallet's rule for changing its rules counts the approvals");
  assert.match(t, new RegExp(`${me} ${short(me)} ${short(me)} \\(on this computer\\) Not yet ${B1} ${short(B1)} ${short(B1)} \\(this validator\\) Approved ${C1} ${short(C1)} Approved, but it no longer counts`), "each member: approved or not, and whether it still counts");
  assert.match(t, /Its rule isn't met yet\./);
  assert.match(t, /Approve with your 6529 wallet/);
});

// ---------------------------------------------------------------- approve
test("fails on older pages: this computer's wallet approves new rules by PROPOSAL_APPROVE opVersion 3 with the POLICY_SET pair, under its rule for changing rules, at nonceLane 0 as a payment is", async () => {
  const { S, A, au, me } = at((me) => changeRead(me));
  await ready(S, A);
  const t = page(S, A);
  assert.match(t, /Approve the new signing rules above for shared wallet 0x5e5e…5e5e\? This computer and your recovery code are needed\./);
  assert.match(t, /Fee: up to 0\.\d+ \$fake6529, from this wallet's own balance\./, "the fee before anything is signed");
  assert.doesNotMatch(t, /daily fee allowance/, "not a safety approval");
  await approveWith(S, A, "Approve");
  const [req] = pressed();
  assert.ok(req, "drafted");
  assert.deepEqual([req.opType, req.opVersion, lcx(req.signer), req.keyType, req.principal, req.nonceLane], [0x0109, 3, me, 6, null, 0], "the passkey at entry 0, at principal zero, at nonceLane 0");
  assert.deepEqual(req.cosigners.map((c) => [c.signer, c.keyType]), [[CODE, 5]], "the recovery code as its co-signer: the wallet's rule for changing its rules");
  assert.deepEqual(req.body, { proposalId: PID, account: SH, opType: OP, opVersion: 1, action: newBody(me), expiresAt: String(NOW + 7 * 86400000), act: 1 });
  assert.equal(au.calls.length, 1, "one passkey prompt");
  assert.deepEqual(submits()[0].signatures.map((e) => [e.role, e.keyType]), [[0, 6], [2, 5]]);
  assert.match(page(S, A), /Your approval was sent\. It counts once a block on the 6529 network has it\./);
});

test("fails on older pages: an approval of new rules that no longer counts is offered again, and one that counts can be withdrawn", async () => {
  const row = (me, counts) => [{ address: me, approved: true, mark: "3", counts }, { address: B1, approved: false, mark: null, counts: false }, { address: C1, approved: false, mark: null, counts: false }];
  let { S, A } = at((me) => changeRead(me, { members: row(me, false), memberApprovals: 1, approvals: 0 }));
  await ready(S, A);
  assert.match(page(S, A), /Your approval no longer counts: your wallet's rules changed after you approved\. Approve again\?/);
  await approveWith(S, A, "Approve again");
  assert.deepEqual([pressed()[0].body.opType, pressed()[0].body.act], [OP, 1]);
  ({ S, A } = at((me) => changeRead(me, { members: row(me, true), memberApprovals: 1, approvals: 1 })));
  await ready(S, A);
  assert.match(page(S, A), /This wallet's approval counts\./);
  await approveWith(S, A, "Withdraw your approval");
  assert.deepEqual([pressed()[0].body.opType, pressed()[0].body.act, pressed()[0].nonceLane], [OP, 2, 0]);
});

// ---------------------------------------------------------------- the stops
test("fails on older pages: a wallet whose rule for changing rules needs keys this computer doesn't keep, or that has no rules of its own, isn't offered an approval", async () => {
  const third = "0x" + "3d".repeat(20);
  let { S, A } = at((me) => changeRead(me), { policy: (me) => WR.makePolicy2([[WR.WALLET, me], [WR.WALLET, CODE], [WR.WALLET, third]], [[WR.MONEY, ["ALL", [["M", 0], ["M", 1]]]], [WR.POLICY, ["ALL", [["M", 0], ["M", 1], ["M", 2]]]], [WR.RECOVERY, ["M", 1]], [WR.EVERYDAY, ["M", 0]], [WR.STOP, ["ALL", [["M", 0], ["M", 1]]]]], WR.DEFAULT_LIMIT, 7, 0) });
  await ready(S, A);
  let main = view(S, A);
  assert.match(textOf(main), /This wallet's rules for changing rules need keys this computer doesn't keep, so it can't approve here\. Approve on the computer that keeps them\./);
  assert.equal(all(main, "button").filter((b) => textOf(b).trim() === "Approve").length, 0);
  ({ S, A } = at((me) => changeRead(me), { policy: null }));
  await ready(S, A);
  main = view(S, A);
  assert.match(textOf(main), /This wallet has no rules of its own, so it approves with its own key in the section below, connected from a wallet app in your browser\./);
  assert.equal(all(main, "button").filter((b) => textOf(b).trim() === "Approve").length, 0);
  assert.equal(sent.filter(([q]) => q === API.DRAFT).length, 0, "nothing drafted");
});

test("fails on older pages: new rules whose body isn't the proposal's actionHash, or a draft of other rules, are never signed", async () => {
  // the read's body isn't the one the record's actionHash names
  let { S, A, au } = at((me) => changeRead(me, { actionHash: hashOf(FR.policyBody([me, B1, X9], { money: 2, policy: 3, recovery: null, wait: null }, null)) }));
  await ready(S, A);
  const main = view(S, A);
  assert.match(textOf(main), /This validator's reading of the proposal doesn't hold together, so nothing is offered to sign\./);
  assert.equal(all(main, "button").filter((b) => textOf(b).trim() === "Approve").length, 0);
  assert.equal(sent.filter(([q]) => q === API.DRAFT).length, 0);
  // the node drafts the approval with another member in the rules
  ({ S, A, au } = at((me) => changeRead(me), { lie: (td) => { td.message.body.action.members[2].id = word(X9); } }));
  await approveWith(S, A, "Approve");
  assert.equal(au.calls.length, 0, "the passkey never asked");
  assert.equal(submits().length, 0);
  assert.doesNotMatch(page(S, A), /Your approval was sent/);
});

// A recovery of SH giving it the same new rules, as GET /v1/proposal/{id}
// reads it; its record's actionHash `hash`, by default its body's.
const recoveryHash = (body) => FIX.structHashOf("RecoveryStartBody", body, { RecoveryStartBody: CHAIN_STRUCTS.RecoveryStartBody, PolicyMember: CHAIN_STRUCTS.PolicyMember, PolicyNode: CHAIN_STRUCTS.PolicyNode });
function recoveryRead(me, hash = null) {
  const p = changeRead(me, { pair: { opType: 0x0106, opVersion: 1, kind: "recovery" }, class: 3, actionHash: hash || recoveryHash(newBody(me)) });
  p.approve.opType = 0x0106;
  return p;
}

test("fails on older pages: new rules or a recovery whose body isn't the proposal's actionHash shows none of the rules it reads", async () => {
  const other = (me) => FR.policyBody([me, B1, X9], { money: 2, policy: 3, recovery: null, wait: null }, null);
  for (const [name, read, held] of [
    ["new rules", (me) => changeRead(me), (me) => changeRead(me, { actionHash: hashOf(other(me)) })],
    ["a recovery", (me) => recoveryRead(me), (me) => recoveryRead(me, recoveryHash(other(me)))],
  ]) {
    let { S, A, me } = at(read);
    await ready(S, A);
    let t = page(S, A);
    assert.match(t, name === "a recovery" ? /^Proposed recovery A recovery of shared wallet / : /^Proposed new rules /);
    assert.match(t, new RegExp(`The new rules Member 1 ${me} On this computer Member 2 ${B1} Member 3 ${X1} `), `${name}: its rules, when its body is its actionHash`);
    assert.match(t, /Recovery No recovery person\./);
    ({ S, A } = at(held));
    await ready(S, A);
    t = page(S, A);
    assert.match(t, /The new rules This validator's reading of the proposal doesn't hold together, so its new rules aren't shown\. Approvals As this validator reads the chain\./, `${name}: said in place of its rules`);
    assert.doesNotMatch(t, new RegExp(X1), `${name}: none of the members it reads`);
    assert.doesNotMatch(t, /No recovery person|Changing members and rules/, `${name}: none of the rules it reads`);
    assert.match(t, /This validator's reading of the proposal doesn't hold together, so nothing is offered to sign\./);
    assert.equal(sent.filter(([q]) => q === API.DRAFT).length, 0, `${name}: nothing drafted`);
  }
});

// ---------------------------------------------------------------- the template
test("the page's ProposalApprove3PolicySet is chain-tx's, field for field", () => {
  const x = C.APPROVE3.policySet;
  assert.equal(x.primary, PRIMARY);
  assert.deepEqual(x.pair, [OP, Number(PAIR[2])]);
  assert.equal(x.action, ACTION);
  assert.deepEqual(x.body, rustApproveBody(ACTION));
  assert.equal(x.op, 0x0109);
  assert.equal(x.version, 3);
  const two = (list) => list.map(([n, t]) => [n, t]);
  assert.deepEqual(x.structs, { PolicySetBody: two(CHAIN_STRUCTS.PolicySetBody), PolicyMember: two(CHAIN_STRUCTS.PolicyMember), PolicyNode: two(CHAIN_STRUCTS.PolicyNode) });
});
