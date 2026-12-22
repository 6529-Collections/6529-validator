// Rule version 15's approvals by a wallet without signing rules of its own
// (P61 N3.9 as amended, "Bearer approvals of the three pairs"): such a
// wallet, a member of a shared wallet, approves a stop, a recovery or a
// change to its rules by its signed approval of exactly the proposed
// action (Approve<X>), carried by PROPOSAL_APPROVE at opVersion 1, and is
// offered no way to take it back until rule version 17. The types come
// from chain-tx's own sources (proposal_actions.rs `names`, `structs` and
// `body_struct`; schema.rs through walletdraft.mjs) and its spec vectors
// (vectors-proposal-actions.json). Every wallet and figure is made up.
//
//   node --test crates/node-ui/tools/plainapprove318.test.mjs
//
// PLAINAPPROVE_ASSETS=<an assets folder> runs these against another
// release's pages: on 0.31.7's, where no such wallet approves a stop, a
// recovery or a change of rules, the tests marked "must fail" fail.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { installDom, textOf as rawText, all } from "./dom.mjs";
import { chainTypes, codeOf } from "./walletdraft.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.?])/g, "$1");
const { store } = installDom();
const DIR = process.env.PLAINAPPROVE_ASSETS ? pathToFileURL(process.env.PLAINAPPROVE_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const R = await import(DIR + "rules.js");
const P = await import(DIR + "proposals.js");
const M = await import(DIR + "memberapprove.js");
const WR = await import(DIR + "wallet-rules.js");
const { h } = await import(DIR + "lib.js");
// the fixtures' hashes: this tree's, whichever pages are under test
const FIX = await import(new URL("../assets/chain.js", import.meta.url).href);

const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const A1 = "0x7a3f00000000000000000000000000000000c91e";
const B1 = "0x5eed00000000000000000000000000000000a1b2";
const C1 = "0xc1c1000000000000000000000000000000000c1c";
const X1 = "0x" + "a1".repeat(20), X2 = "0x" + "a2".repeat(20);
const CUR = "0x" + "80".repeat(32);
const API = "/api/v1/chain/id";
const APPROVAL = "0x" + "e1".repeat(32) + "21".repeat(32) + "1b";
const TXSIG = "0x" + "a1".repeat(32) + "11".repeat(32) + "1c";
const UNSIGNED = "0x" + "01" + "ab".repeat(180);
const STAND_IN = "0x" + "00".repeat(65);
const SH = "0x" + "5e".repeat(32);
const ID1 = "0x" + "1d".repeat(32);
const PID = "0x" + "9a".repeat(32);
const NOW = 1797000000000;
Date.now = () => NOW;
const lc = (x) => String(x).toLowerCase();
const word = (a) => "0x" + "0".repeat(24) + String(a).slice(2).toLowerCase();

// ---------------------------------------------------------------- chain-tx's types
const SRC = readFileSync(new URL("../../chain-tx/src/proposal_actions.rs", import.meta.url), "utf8").replace(/\r\n/g, "\n");
const VEC = JSON.parse(readFileSync(new URL("../../chain-tx/vectors/spec/vectors-proposal-actions.json", import.meta.url), "utf8"));
const { structs: SCHEMA } = chainTypes();
const rustTy = (t) => {
  t = t.trim();
  if (t === "st(action)") return "ACTION";
  const m = /^Ty::(BytesN|Uint)\((\d+)\)$/.exec(t);
  if (m) return m[1] === "BytesN" ? `bytes${m[2]}` : `uint${m[2]}`;
  throw new Error(`a type proposal_actions.rs writes as ${t}`);
};
const fieldsIn = (block) => [...block.matchAll(/\("(\w+)", ([^\n]+?)\),\s*$/gm)].map((m) => [m[1], rustTy(m[2])]);
// `structs`: the member approval's body, and the bearer approval
const APPROVE_BODY = fieldsIn(/approve_body,\s*vec!\[([\s\S]*?)\],\s*\)\);/.exec(SRC)[1]);
const BEARER_FIELDS = fieldsIn(/if let Some\(b\) = bearer \{\s*out\.push\(\(\s*b,\s*vec!\[([\s\S]*?)\],\s*\)\);/.exec(SRC)[1]);
// each listed pair's code and version, names (`names`) and action struct (`body_struct`)
const PAIRS = {};
for (const m of SRC.matchAll(/pub const (PAIR_\w+): Pair = \(code::(\w+), (\d+)\);/g)) PAIRS[m[1]] = { pair: [codeOf(m[2]), Number(m[3])] };
for (const m of SRC.matchAll(/(PAIR_\w+) => \(\s*"(\w+)",\s*"(\w+)",\s*"(\w+)",\s*"(\w+)",\s*Some\("(\w+)"\),?\s*\)/g)) Object.assign(PAIRS[m[1]], { approve: m[4], approveBody: m[5], bearer: m[6] });
// the transfer's: `names`' last arm, with no bearer approval of its own
{ const m = /_ => \(\s*"(\w+)",\s*"(\w+)",\s*"(\w+)",\s*"(\w+)",\s*None,?\s*\)/.exec(SRC); Object.assign(PAIRS.PAIR_TRANSFER, { approve: m[3], approveBody: m[4], bearer: null }); }
const bodyStructs = SRC.slice(SRC.indexOf("pub fn body_struct"), SRC.indexOf("pub fn op(&self)"));
for (const m of bodyStructs.matchAll(/(PAIR_\w+) => "(\w+)"/g)) PAIRS[m[1]].action = m[2];
const PAIR = (name) => { const x = PAIRS[name]; assert.ok(x && x.approve && x.action, `chain-tx lists ${name}`); return x; };
// The EIP-712 types of `primary`, every struct it reaches, from chain-tx's
// tables and `extra` ([name, fields] the row adds).
function typesFrom(primary, extra) {
  const all = { ...SCHEMA, ...extra };
  const out = { EIP712Domain: SCHEMA.EIP712Domain.map(([name, type]) => ({ name, type })) };
  const todo = [primary];
  while (todo.length) {
    const n = todo.pop();
    if (out[n]) continue;
    assert.ok(all[n], `chain-tx writes ${n}`);
    out[n] = all[n].map(([name, type]) => ({ name, type }));
    for (const [, t] of all[n]) { const b = t.replace(/\[\]$/, ""); if (all[b]) todo.push(b); }
  }
  return out;
}
// A member approval's (PROPOSAL_APPROVE opVersion 3) types for a pair.
const approve3Types = (x) => typesFrom(x.approve, { [x.approve]: [["header", "TxHeader"], ["body", x.approveBody]], [x.approveBody]: APPROVE_BODY.map(([n, t]) => [n, t === "ACTION" ? x.action : t]) });
// A bearer approval's types for a pair, and its encodeType as EIP-712
// writes it: the primary, then the structs it reaches by name.
const bearerFields = (x) => BEARER_FIELDS.map(([n, t]) => [n, t === "ACTION" ? x.action : t]);
const bearerTypes = (x) => typesFrom(x.bearer, { [x.bearer]: bearerFields(x) });
function encodeType(primary, types) {
  const one = (t) => `${t}(${types[t].map((q) => `${q.type} ${q.name}`).join(",")})`;
  const deps = Object.keys(types).filter((t) => t !== primary && t !== "EIP712Domain").sort();
  return one(primary) + deps.map(one).join("");
}
const bytesOf = (hex) => (String(hex).slice(2).match(/../g) || []).map((b) => parseInt(b, 16));
const uintWord = (n) => "0x" + BigInt(n).toString(16).padStart(64, "0");
// The node's bearer digest (chain-tx proposal_actions.rs bearer_digest,
// which chain-api's proposal read gives as `approve.digest`): the vector's
// typeHash, then the record's terms with its actionHash in place of the
// action's hashStruct, in this network's domain.
function nodeDigest(x, expiresMs, actionHash, net = NET) {
  const v = VEC.types.find((t) => t.type === x.bearer);
  const msg = "0x" + FIX.keccak256([v.typeHash, PID, SH, uintWord(x.pair[0]), uintWord(x.pair[1]), actionHash, uintWord(expiresMs)].flatMap(bytesOf));
  const dom = FIX.structHashOf("EIP712Domain", { name: "6529 Network", version: "1", salt: net }, { EIP712Domain: SCHEMA.EIP712Domain });
  return "0x" + FIX.keccak256([0x19, 0x01, ...bytesOf(dom), ...bytesOf(msg)]);
}

// ---------------------------------------------------------------- the records
const stopAction = { kind: 2, proposalId: Z };
// A recovery of SH giving it members X1 and X2: its signed body, and the
// read's words for it.
const recoveryBody = { version: 1, members: [X1, X2].map((a) => ({ kind: 1, id: word(a) })), nodes: [{ class: 1, op: 1, inputs: [], arg: "0x00" }, { class: 1, op: 1, inputs: [], arg: "0x01" }, { class: 1, op: 2, inputs: [0, 1], arg: "0x" }, { class: 2, op: 1, inputs: [], arg: "0x00" }, { class: 2, op: 1, inputs: [], arg: "0x01" }, { class: 2, op: 2, inputs: [0, 1], arg: "0x" }] };
const both = { op: "all", of: [{ op: "member", member: 0 }, { op: "member", member: 1 }] };
const recoveryAction = { version: 1, members: [X1, X2].map((address, index) => ({ index, address })), rules: [{ class: "money", tree: both }, { class: "policy", tree: both }], recovery: false, body: recoveryBody };
const STOP = "PAIR_POLICY_CANCEL", RECOVERY = "PAIR_RECOVERY_START";
// an action's hashStruct, the record's actionHash, by chain-tx's structs
const hashOf = (x, a) => FIX.structHashOf(x.action, a, Object.fromEntries(Object.keys(typesFrom(x.action, {})).filter((k) => k !== "EIP712Domain").map((k) => [k, SCHEMA[k]])));
const DAY = 86400000;
// A stop of SH's waiting recovery, or a recovery of SH, as GET
// /v1/proposal/{id} reads it: members A1 (the connected wallet), B1 and
// C1, none approved; the node's approval terms and its bearer digest.
function ruleChange(pairName, o = {}) {
  const x = PAIR(pairName);
  const stop = pairName === STOP;
  const hash = o.actionHash || hashOf(x, stop ? stopAction : recoveryBody);
  const p = {
    schemaVersion: 2, account: SH, status: "open", takesApprovals: true, closedWhy: null,
    pair: { opType: x.pair[0], opVersion: x.pair[1], kind: stop ? "stopChange" : "recovery" }, class: stop ? 2 : 3, actionHash: hash,
    creator: { member: true }, ruleVersion: 15, createdMs: String(NOW - 3600000), expiresMs: String(NOW + 7 * DAY), queuedMs: "0",
    memberApprovals: 0, approvals: 0, action: stop ? stopAction : recoveryAction,
    members: [{ address: A1, approved: false, mark: null, counts: false }, { address: B1, approved: false, mark: null, counts: false }, { address: C1, approved: false, mark: null, counts: false }],
    execute: "notYet", proposalActions: true, ...o,
  };
  p.approve = { networkId: NET, proposalId: PID, account: SH, opType: x.pair[0], opVersion: x.pair[1], expiresAt: p.expiresMs, actionHash: hash, memberApprovalOpVersion: 3, digest: nodeDigest(x, p.expiresMs, hash), ...(o.approve || {}) };
  return p;
}
const HEADER = (o = {}) => ({ ruleVersion: 15, principal: ID1, keyType: 1, keyId: word(A1), authRef: Z, nonceLane: 0, nonce: "3", notBefore: String(NOW - 60000), expiresAt: String(NOW + R.REQUEST_VALID_MS), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "90000000000000000", maxWork: "300000", tipPerRU: "0", ...o });
const withdrawBody = (o = {}) => ({ proposalId: PID, account: SH, opType: 0x010b, opVersion: 1, action: stopAction, expiresAt: String(NOW + 7 * 86400000), act: 2, ...o });

// ---------------------------------------------------------------- the draft check
test("must fail on 0.31.7: the draft check takes a member approval at opVersion 3 by its body's pair, and only a pair it lists", () => {
  const x = PAIR("PAIR_POLICY_CANCEL");
  const typed = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: x.approve, types: approve3Types(x), message: { header: HEADER(), body: withdrawBody() } };
  const d = { txId: FIX.eip712Digest(typed), opVersion: 3, typedData: typed };
  const spec = { op: "PROPOSAL_APPROVE", opVersion: 3, principal: ID1, signer: A1, body: withdrawBody() };
  const o = { networkId: NET, mainnet: false, now: NOW, maxFee: "90000000000000000" };
  assert.deepEqual(R.checkRulesDraft(d, spec, o), [], "a stop's withdrawal, by the type its pair picks");
  // the type of another pair for the same body
  const r = PAIR("PAIR_RECOVERY_START");
  const other = { ...typed, primaryType: r.approve, types: approve3Types(r) };
  assert.ok(R.checkRulesDraft({ ...d, typedData: other, txId: FIX.eip712Digest({ ...other, message: { header: HEADER(), body: { ...withdrawBody(), action: { version: 1, members: [], nodes: [] } } } }) }, spec, o).length > 0, "another pair's type");
  // a pair the table doesn't list, and no body: nothing to check it by
  assert.deepEqual(R.checkRulesDraft(d, { ...spec, body: withdrawBody({ opType: 0x0107 }) }, o), ["this app doesn't sign that kind of transaction"]);
  assert.deepEqual(R.checkRulesDraft(d, { ...spec, body: undefined }, o), ["this app doesn't sign that kind of transaction"]);
  // another opVersion of the same operation, and a form that is no proposal step
  assert.deepEqual(R.checkRulesDraft(d, { ...spec, opVersion: 2 }, o), ["this app doesn't sign that kind of transaction"]);
  assert.deepEqual(R.checkRulesDraft(d, { ...spec, op: "POLICY_SET", opVersion: 2 }, o), ["this app doesn't sign that kind of transaction"]);
});

// ---------------------------------------------------------------- the node
const SPEC1 = { PROPOSAL_APPROVE: ["ProposalApprove", [["proposalId", "bytes32"], ["approvals", "bytes[]"]]] };
// The node's draft of a request: PROPOSAL_APPROVE at opVersion 1, or at
// opVersion 3 by its body's pair (chain-tx's types).
function draftOf(b) {
  const header = HEADER({ principal: b.principal ? lc(b.principal) : Z, keyId: word(b.signer), nonceLane: b.nonceLane || 0, expiresAt: String(NOW + Number(b.validForMs || 3600000)) });
  let primary, types;
  if (Number(b.opVersion || 1) === 3) {
    const x = Object.values(PAIRS).find((y) => y.pair[0] === Number(b.body.opType) && y.pair[1] === Number(b.body.opVersion));
    primary = x.approve;
    types = approve3Types(x);
  } else {
    const [name, fields] = SPEC1[b.opType];
    primary = name;
    types = typesFrom(name, { [name]: [["header", "TxHeader"], ["body", `${name}Body`]], [`${name}Body`]: fields });
  }
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: primary, types, message: { header, body: b.body } };
  return { txId: FIX.eip712Digest(typedData), opName: b.opType, opVersion: Number(b.opVersion || 1), typedData, unsigned: UNSIGNED, fee: { maxFee: header.maxFee }, feePayer: { kind: "identity", account: ID1 } };
}
// The node's reading of a draft, signed by A1 or not yet, with `effect`.
function reading(typed, sigs, effect) {
  const signed = sigs.length > 0;
  return {
    txId: FIX.eip712Digest(typed), opType: 0, opName: "PROPOSAL_APPROVE", opVersion: 1, typedData: typed, header: typed.message.header, admission: null,
    principal: { id: ID1, kind: "identity", status: "active", handle: "tester" }, entry0: A1, joiner: null, class: null,
    rule: { kind: "one" }, signatures: signed ? [{ address: A1, role: 0, ok: true, problem: null }] : [], complete: signed,
    submit: signed ? [{ role: 0, keyType: 1, sig: sigs[0] }] : [], room: 0, workOk: true,
    window: { notBefore: String(NOW - 60000), expiresAt: typed.message.header.expiresAt, nowMs: String(NOW), state: "open" },
    nonce: { lane: 0, nonce: "3", next: "3", state: "ready" },
    fee: { maxFee: "90000000000000000", maxWork: "300000", sizeBytes: 300, payer: { kind: "identity", account: ID1 } },
    effect, ready: signed,
  };
}
let sent = [];
let reply = {};
// `o.member`: whether the node reads the approval's signer as a member
// (chain-api's `approvers[].member`); `o.read`: the proposal its
// opVersion 3 reading reads (members and approvals).
function serve(o = {}) {
  sent = [];
  reply = {};
  reply[`${API}/identities/by-wallet/${A1}?at=head`] = () => [200, { read: {}, data: { principalId: ID1, handle: "tester" } }];
  for (const w of [A1, B1, C1]) reply[`${API}/wallets/${w}?at=head`] = () => [404, { error: { code: "no_rules", message: "no rules" } }];
  let d = null;
  reply[`${API}/draft`] = (b) => { d = draftOf(b); return [200, { read: {}, data: d }]; };
  reply[`${API}/describe`] = (b) => {
    const sigs = b.signatures.map((x) => x.sig);
    const body = d.typedData.message.body;
    let effect;
    if (d.opVersion === 3) {
      // a member's approval or a withdrawal at opVersion 3: no wallet from a
      // wallet app signs one here now; held for rule version 17's withdrawal
      const i = ((o.read && o.read.members) || []).findIndex((m) => lc(m.address) === lc(A1));
      const row = i >= 0 ? o.read.members[i] : null;
      effect = { kind: "proposal_approve3", proposal: body.proposalId, account: body.account, act: body.act === 1 ? "approve" : body.act === 2 ? "withdraw" : "close", member: i >= 0 ? i : null, approved: !!(row && row.approved), counts: !!(row && row.counts), closedWhy: null, fails: null };
    } else if (body.approvals[0] === STAND_IN) {
      effect = { kind: "proposal_approve", proposal: PID, schemaVersion: 2, account: SH, approvers: [{ address: null, member: false }], closedWhy: null, fails: { code: "0x220c", name: "PROPOSAL_APPROVAL_INVALID", detail: 131073 } };
    } else {
      effect = { kind: "proposal_approve", proposal: PID, schemaVersion: 2, account: SH, approvers: [{ address: A1, member: o.member !== false, ownRules: false }], closedWhy: null, fails: null };
    }
    return [200, { read: {}, data: reading(d.typedData, sigs, o.effect ? o.effect(effect) : effect) }];
  };
  reply[`${API}/submit`] = () => [200, { read: {}, data: { txId: d.txId, accepted: true } }];
  globalThis.fetch = async (path, q = {}) => {
    const body = q.body ? JSON.parse(q.body) : null;
    sent.push([path, body]);
    const r = reply[path];
    const [status, out] = r ? r(body) : [404, { error: { code: "not_found", message: "none" } }];
    return { ok: status < 400, status, json: async () => out };
  };
}
// A wallet like MetaMask: each call recorded; an approval's typed data
// signed with APPROVAL, a transaction's with TXSIG.
function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => {
    w.calls.push([method, params]);
    if (method === "eth_requestAccounts") return [w.account];
    return /^Approve/.test(JSON.parse(params[1]).primaryType) ? APPROVAL : TXSIG;
  } };
  w.info = { name: "MetaMask", uuid: "MetaMask" };
  return w;
}
const signed = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4").map(([, q]) => JSON.parse(q[1]));
const drafts = () => sent.filter(([q]) => q.endsWith("/draft")).map(([, b]) => b);
const submits = () => sent.filter(([q]) => q.endsWith("/submit"));

// ---------------------------------------------------------------- the page
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const CHAIN = { state: "live", network_id: NET, rule_version: 15, currency: { symbol: "$fake6529", asset_id: CUR, decimals: 18, test: true }, fees: { base: BASE_FEES } };
const OPS15 = { ruleVersion: 15, currencyAsset: CUR, maxProposalMs: String(30 * DAY), maxApprovalsPerTx: 43, ops: ["BALANCE_TRANSFER", "POLICY_SET", "SHARED_CREATE", "PROPOSAL_APPROVE", "PROPOSAL_EXECUTE"].map((name) => ({ name, opVersion: 1 })).concat([{ name: "PROPOSAL_CREATE", opType: 264, opVersion: 2 }, { name: "PROPOSAL_APPROVE", opType: 265, opVersion: 3 }]) };
const all3 = { op: "all", of: [0, 1, 2].map((member) => ({ op: "member", member })) };
// SH as the page reads it: members A1, B1 and C1, all three to change its
// rules or recover it; a recovery waiting two days.
const ACCT = { account: SH, kind: "shared", status: "active", seq: "0", balance: { asset: CUR, available: "100000000000000000000" },
  policy: { version: 1, members: [A1, B1, C1].map((address, index) => ({ index, address })), recovery: true, rules: [{ class: "money", tree: all3, direct: true }, { class: "policy", tree: all3, direct: true }, { class: "recovery", tree: all3, direct: true }] },
  pending: { kind: "recovery", appliesAtMs: String(NOW + 2 * DAY), policy: null } };
const newTab = () => { window.sessionStorage.removeItem("validator.identity.sent"); window.sessionStorage.removeItem("validator.pending.sent"); };
// The proposal's page with A1 connected from a wallet app (`o.wallet`:
// false for none); `o.session`, `o.chain` in place of the usual.
function at(read, o = {}) {
  newTab();
  store.clear();
  const path = `/proposal/${PID}`;
  const S = { session: o.session || { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: B1 }, now: () => NOW / 1000, idv: { ops: OPS15, tx: {} }, rulesPreMs: 0, path, rv: { shared: { [SH]: ACCT }, wallets: {}, props: { [PID]: read } } };
  const w = wallet(A1);
  S.rf = { wallet: o.wallet === false ? null : w, account: o.wallet === false ? null : A1, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, path };
  const A = { went: null, rerender() {}, go(q) { A.went = q; }, flash() {} };
  return { S, A, w };
}
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };
const view = (S, A) => R.rulesPage(S, A).main;
const page = (S, A) => textOf(view(S, A));
const buttons = (main, re) => all(main, "button").filter((b) => re.test(textOf(b).trim()) && !b.hasAttribute("disabled"));
const press = (main, text) => { const b = all(main, "button").find((x) => textOf(x).trim() === text && !x.hasAttribute("disabled")); assert.ok(b, `a button ${text}`); b.click(); };
// The page drawn until its reads are in: the wallet's identity and
// whether it has signing rules of its own.
async function drawn(S, A) {
  for (let i = 0; i < 3; i++) { R.rulesPage(S, A); await settle(); }
  return view(S, A);
}
// Approve pressed, then the confirm drawn until its fee shows.
async function confirming(S, A, label = "Approve") {
  press(await drawn(S, A), label);
  await settle();
  R.rulesPage(S, A);
  await settle();
}

// ---------------------------------------------------------------- the types
test("must fail on 0.31.7: a stop's and a recovery's bearer approval are chain-tx's Approve<X>, its typeHash the spec vector's", () => {
  for (const name of ["PAIR_POLICY_SET", RECOVERY, STOP]) {
    const x = PAIR(name);
    const v = VEC.types.find((t) => t.type === x.bearer);
    assert.ok(v, `the vectors name ${x.bearer}`);
    assert.equal(encodeType(x.bearer, bearerTypes(x)), v.encodeType, `${x.bearer}: chain-tx's fields, as the vector writes them`);
    assert.equal("0x" + FIX.keccak256([...new TextEncoder().encode(v.encodeType)]), v.typeHash);
  }
  // the page's own typed data, for the two pairs it approves now
  for (const name of [STOP, RECOVERY]) {
    const x = PAIR(name);
    const read = ruleChange(name);
    const typed = P.bearerTypedOf(PID, read, NET);
    assert.ok(typed, `typed data for ${x.bearer}`);
    assert.equal(typed.primaryType, x.bearer);
    assert.deepEqual(typed.types, bearerTypes(x), "exactly chain-tx's types, nothing more");
    assert.deepEqual(typed.domain, { name: "6529 Network", version: "1", salt: NET });
    assert.equal(FIX.eip712Digest(typed), read.approve.digest, "the digest the node rebuilds from the record");
    assert.deepEqual(P.checkBearer(typed, PID, read, NET), []);
  }
});

test("the bearer approval holds the action to the record: another action, digest, network or proposal never passes", () => {
  const read = ruleChange(STOP);
  const typed = P.bearerTypedOf(PID, read, NET);
  // a read whose action isn't the record's actionHash builds nothing
  const moved = ruleChange(STOP, { action: { kind: 1, proposalId: Z } });
  assert.equal(P.bearerTypedOf(PID, moved, NET), null, "the action read isn't the one the record holds");
  assert.deepEqual(P.checkBearer(null, PID, moved, NET), ["its action isn't the one the proposal holds"]);
  assert.deepEqual(P.checkBearer(typed, PID, ruleChange(STOP, { approve: { digest: "0x" + "11".repeat(32) } }), NET), ["its terms aren't the ones the chain holds"]);
  assert.ok(P.checkBearer(typed, PID, ruleChange(STOP, { approve: { networkId: "0x" + "77".repeat(32) } }), NET).includes("it is for another network"));
  assert.ok(P.checkBearer(typed, PID, ruleChange(STOP, { approve: { proposalId: "0x" + "91".repeat(32) } }), NET).includes("it names another proposal"));
  // another network's typed data is another digest
  assert.notEqual(FIX.eip712Digest(P.bearerTypedOf(PID, read, "0x" + "77".repeat(32))), read.approve.digest);
  // a payment has no Approve<X>: 1.12's ApproveProposal is its
  assert.equal(P.bearerTypedOf(PID, { ...read, pair: { opType: 0x0901, opVersion: 1, kind: "payment" } }, NET), null);
});

// ---------------------------------------------------------------- approve
test("must fail on 0.31.7: a member wallet from a wallet app approves a stop: the confirm shows the stop, the wallet signs ApprovePolicyCancel, then PROPOSAL_APPROVE opVersion 1 carries it", async () => {
  serve();
  const read = ruleChange(STOP);
  const { S, A, w } = at(read);
  R.rulesPage(S, A);
  await settle();
  const t = page(S, A);
  assert.doesNotMatch(t, /can't approve it here yet/);
  assert.match(t, /A member that hasn't approved yet\./);
  assert.equal(drafts().length, 0, "nothing drafted before Approve");
  await confirming(S, A);
  const c = page(S, A);
  assert.match(c, /You approve Proposal 0x(?:9a){32} Shared wallet 0x(?:5e){32} Proposed Stopping the waiting recovery of shared wallet 0x5e5e…5e5e\. Approvals close /);
  assert.match(c, /Fee up to 0\.09 \$fake6529, from your identity/, "the fee, from a draft of the step itself");
  assert.match(c, /MetaMask asks twice: first to sign your approval of these terms, then the transaction that records it/);
  assert.equal(signed(w).length, 0, "nothing signed at the confirm");
  press(view(S, A), "Approve with MetaMask");
  await settle();
  assert.equal(S.rf.msg, null, S.rf.msg);
  const asks = signed(w);
  assert.deepEqual(asks.map((x) => x.primaryType), ["ApprovePolicyCancel", "ProposalApprove"]);
  assert.equal(FIX.eip712Digest(asks[0]), read.approve.digest, "the wallet signs the digest the chain checks");
  assert.deepEqual(asks[0].message, { proposalId: PID, account: SH, opType: 0x010b, opVersion: 1, action: stopAction, expiresAt: read.expiresMs }, "exactly the stop, and no act");
  const real = drafts().filter((b) => b.opType === "PROPOSAL_APPROVE" && b.body.approvals[0] === APPROVAL);
  assert.equal(real.length, 1);
  assert.deepEqual([real[0].opVersion, real[0].principal, lc(real[0].signer)], [undefined, ID1, A1], "opVersion 1, for the wallet's identity");
  assert.equal(submits().length, 1);
  assert.equal(A.went, `/proposal/${PID}`);
});

test("must fail on 0.31.7: a member wallet from a wallet app approves a recovery: the confirm lists the new rules from its signed body, the wallet signs ApproveRecoveryStart", async () => {
  serve();
  const read = ruleChange(RECOVERY);
  const { S, A, w } = at(read);
  await confirming(S, A);
  const c = page(S, A);
  assert.match(c, /You approve Proposal 0x(?:9a){32} Shared wallet 0x(?:5e){32} Proposed The recovery of shared wallet 0x5e5e…5e5e, which gives it the new rules above\./);
  assert.match(c, new RegExp(`Member 1 ${X1} Member 2 ${X2} `), "each new member, written out whole");
  assert.match(c, /No recovery person\. Approvals close /);
  press(view(S, A), "Approve with MetaMask");
  await settle();
  assert.equal(S.rf.msg, null, S.rf.msg);
  const asks = signed(w);
  assert.deepEqual(asks.map((x) => x.primaryType), ["ApproveRecoveryStart", "ProposalApprove"]);
  assert.equal(FIX.eip712Digest(asks[0]), read.approve.digest);
  assert.deepEqual(asks[0].message.action, recoveryBody, "the signed body, as the record holds it");
  assert.equal(submits().length, 1);
});

test("an action, digest or network the page can't stand behind: nothing reaches the wallet, and it says why", async () => {
  for (const [read, why] of [
    [ruleChange(STOP, { actionHash: "0x" + "ac".repeat(32) }), "its action isn't the one the proposal holds"],
    [ruleChange(STOP, { approve: { digest: "0x" + "11".repeat(32) } }), "its terms aren't the ones the chain holds"],
    [ruleChange(STOP, { approve: { networkId: "0x" + "77".repeat(32) } }), "it is for another network"],
  ]) {
    serve();
    const { S, A, w } = at(read);
    await confirming(S, A);
    press(view(S, A), "Approve with MetaMask");
    await settle();
    assert.equal(S.rf.msg, `This validator's reading of the proposal isn't what MetaMask would approve, so it never reached MetaMask: ${why}. Nothing was approved.`);
    assert.deepEqual(signed(w), [], why);
    assert.equal(submits().length, 0);
  }
});

test("only a member without signing rules of its own approves; the node's word that it is no member stops the transaction", async () => {
  // a member without rules of its own: Approve, once the reads are in
  serve();
  let x = at(ruleChange(STOP));
  assert.equal(buttons(await drawn(x.S, x.A), /^Approve$/).length, 1);
  // not a member
  serve();
  x = at(ruleChange(STOP, { members: [{ address: B1, approved: false, mark: null, counts: false }, { address: C1, approved: false, mark: null, counts: false }] }));
  let main = await drawn(x.S, x.A);
  assert.match(textOf(main), /Not a member of this shared wallet, so it can't approve this\./);
  assert.doesNotMatch(textOf(main), /Checking/, "its reads are in");
  assert.equal(buttons(main, /^Approve$/).length, 0);
  // signing rules of its own
  serve();
  reply[`${API}/wallets/${A1}?at=head`] = () => [200, { read: {}, data: { policy: { members: [{ kind: 1, id: word(A1) }] } } }];
  x = at(ruleChange(STOP));
  main = await drawn(x.S, x.A);
  assert.match(textOf(main), /This wallet has signing rules of its own, so it approves with its own keys, on the computer that keeps them\./);
  assert.equal(buttons(main, /^Approve$/).length, 0);
  // a member when Approve was pressed, no member by the time it is
  // confirmed (the terms unchanged): nothing is signed
  serve();
  x = at(ruleChange(STOP));
  await confirming(x.S, x.A);
  main = view(x.S, x.A);
  x.S.rv.props[PID] = { ...x.S.rv.props[PID], members: x.S.rv.props[PID].members.slice(1) };
  press(main, "Approve with MetaMask");
  await settle();
  assert.equal(x.S.rf.msg, "This wallet isn't a member of the shared wallet, so its approval wouldn't count. Nothing was approved.");
  assert.deepEqual(signed(x.w), []);
  // the node reads the signed approval's signer as no member: the
  // transaction isn't signed, and the words say the approval went out
  serve({ member: false });
  x = at(ruleChange(STOP));
  await confirming(x.S, x.A);
  press(view(x.S, x.A), "Approve with MetaMask");
  await settle();
  assert.equal(x.S.rf.msg, `This wallet isn't a member of the shared wallet, so its approval wouldn't count. ${P.AFTER_APPROVAL}`);
  assert.deepEqual(signed(x.w).map((q) => q.primaryType), ["ApprovePolicyCancel"]);
  assert.equal(submits().length, 0);
  // a reading that doesn't say whether the signer is a member
  serve({ effect: (e) => ({ ...e, approvers: (e.approvers || []).map((a) => (a.address ? (({ member, ...r }) => r)(a) : a)) }) });
  x = at(ruleChange(STOP));
  await confirming(x.S, x.A);
  press(view(x.S, x.A), "Approve with MetaMask");
  await settle();
  assert.equal(x.S.rf.msg, `This wallet isn't a member of the shared wallet, so its approval wouldn't count. ${P.AFTER_APPROVAL}`);
  assert.deepEqual(signed(x.w).map((q) => q.primaryType), ["ApprovePolicyCancel"], "the transaction isn't signed");
  assert.equal(submits().length, 0);
  // the chain's word on the wallet's own rules, unsaid by the press:
  // nothing is signed
  serve();
  x = at(ruleChange(STOP));
  await confirming(x.S, x.A);
  main = view(x.S, x.A);
  x.S.rf.ask["pk:" + A1.toLowerCase()] = { at: Date.now(), value: "?" };
  press(main, "Approve with MetaMask");
  await settle();
  assert.equal(x.S.rf.msg, "This validator didn't say whether this wallet has signing rules of its own, so nothing was approved. Try again in a moment.");
  assert.deepEqual(signed(x.w), []);
  assert.equal(submits().length, 0);
});

test("a read that changes under the confirm stops the approval before the wallet signs", async () => {
  serve();
  const { S, A, w } = at(ruleChange(RECOVERY));
  await confirming(S, A);
  const main = view(S, A);
  // the record now holds another recovery: another body, hash and digest
  const body = { ...recoveryBody, members: [X1].map((a) => ({ kind: 1, id: word(a) })) };
  S.rv.props[PID] = ruleChange(RECOVERY, { action: { ...recoveryAction, body }, actionHash: hashOf(PAIR(RECOVERY), body) });
  press(main, "Approve with MetaMask");
  await settle();
  assert.equal(S.rf.msg, "The proposal changed while you were confirming, so nothing was signed. Check it again, then confirm.");
  assert.deepEqual(signed(w), []);
  // the action as read changes alone (its hash and the node's digest as
  // they were): what the confirm showed isn't it, so the same words
  serve();
  const y = at(ruleChange(RECOVERY));
  await confirming(y.S, y.A);
  const shown = view(y.S, y.A);
  y.S.rv.props[PID] = { ...y.S.rv.props[PID], action: { ...recoveryAction, body } };
  press(shown, "Approve with MetaMask");
  await settle();
  assert.equal(y.S.rf.msg, "The proposal changed while you were confirming, so nothing was signed. Check it again, then confirm.");
  assert.deepEqual(signed(y.w), []);
});

test("Approve pressed before the confirm's fee shows: nothing is signed or sent", async () => {
  serve();
  const x = at(ruleChange(STOP));
  press(await drawn(x.S, x.A), "Approve");
  // the confirm drawn once: its fee is still being worked out
  const shown = view(x.S, x.A);
  assert.match(textOf(shown), /Fee working it out…/);
  press(shown, "Approve with MetaMask");
  await settle();
  assert.deepEqual(signed(x.w), [], "the wallet is asked for nothing");
  assert.ok(drafts().every((b) => b.body.approvals[0] === STAND_IN), "no signed approval reached this validator");
  assert.equal(x.S.rf.msg, "This page hasn't shown the fee yet. Sign again in a moment. Nothing was approved.");
  // once the fee shows, Approve goes through as before
  R.rulesPage(x.S, x.A);
  await settle();
  press(view(x.S, x.A), "Approve with MetaMask");
  await settle();
  assert.deepEqual(signed(x.w).map((q) => q.primaryType), ["ApprovePolicyCancel", "ProposalApprove"]);
  assert.equal(submits().length, 1);
});

test("no section where the page only shows, or the proposal takes no approvals; with no wallet, it asks for a member's", async () => {
  serve();
  let x = at(ruleChange(STOP), { wallet: false });
  // the page's one section for a wallet app, named for its approval, send
  // and close; this chain takes no send of a rule change, so only the close
  assert.match(page(x.S, x.A), /With a wallet app in your browser Connect the member wallet you approve with, from a wallet app in your browser\. A wallet with signing rules of its own approves with its own keys, on the computer that keeps them\. The wallet that proposed it can close it here while no other member has approved it\./);
  x = at(ruleChange(STOP), { session: { admin: false, mode: "node", network: "devnet" } });
  assert.doesNotMatch(page(x.S, x.A), /Connect the member wallet/);
  assert.equal(buttons(view(x.S, x.A), /^Approve/).length, 0);
  x = at(ruleChange(STOP, { takesApprovals: false, status: "cancelled", closedWhy: "cancelled" }));
  R.rulesPage(x.S, x.A);
  await settle();
  assert.equal(buttons(view(x.S, x.A), /^Approve/).length, 0);
  assert.equal(P.plainApprove(x.S, x.A, PID, x.S.rv.props[PID], "stopping it"), null);
  // in the app, which opens the page in the browser
  x = at(ruleChange(STOP), { session: { admin: true, mode: "node", network: "devnet", app: true } });
  globalThis.window.ipc = { postMessage() {} };
  try { assert.equal(P.plainApprove(x.S, x.A, PID, x.S.rv.props[PID], "stopping it"), null, "none in the app"); } finally { delete globalThis.window.ipc; }
  // a pair not approved here
  x = at(ruleChange(STOP, { pair: { opType: 0x0fff, opVersion: 9, kind: "other" } }));
  assert.equal(P.plainApprove(x.S, x.A, PID, x.S.rv.props[PID], "stopping it"), null, "none for a pair not approved here");
});

// ---------------------------------------------------------------- an approved member
// A payment of 25 from SH as GET /v1/proposal/{id} reads it.
const payAction = { assetId: CUR, amount: "25000000000000000000", recipientKind: 2, recipient: word(X1), memo: Z };
function payment(o = {}) {
  const x = PAIR("PAIR_TRANSFER");
  const hash = hashOf(x, payAction);
  const p = ruleChange(STOP, { pair: { opType: x.pair[0], opVersion: x.pair[1], kind: "payment" }, class: 1, actionHash: hash, action: { ...payAction, to: { kind: "address", address: X1 } }, ...o });
  p.approve = { ...p.approve, opType: x.pair[0], opVersion: x.pair[1], actionHash: hash, digest: "0x" + "d1".repeat(32), ...(o.approve || {}) };
  return p;
}
const approvedBy = (read) => ({ ...read, memberApprovals: 1, approvals: 1, members: read.members.map((m) => (lc(m.address) === lc(A1) ? { ...m, approved: true, counts: true } : m)) });

// ---------------------------------------------------------------- a change of rules
// A change of SH's rules to the recovery's new ones, as GET
// /v1/proposal/{id} reads a POLICY_SET proposal (chain-api's pair kind
// "changeRules", the record's class 2).
function changeRules(o = {}) {
  const x = PAIR("PAIR_POLICY_SET");
  return ruleChange("PAIR_POLICY_SET", { pair: { opType: x.pair[0], opVersion: x.pair[1], kind: "changeRules" }, class: 2, ...o });
}
// The page of a change of rules hosts the shared section as the stop's
// and the recovery's do (plainApprove(S, A, id, p, what)): drawn here
// alone, until its reads are in.
const CHANGE_WHAT = "the change of shared wallet 0x5e5e…5e5e's rules to the new ones above";
const hosted = (S, A) => h("main", {}, P.plainApprove(S, A, PID, S.rv.props[PID], CHANGE_WHAT));
async function hostedDrawn(S, A) {
  for (let i = 0; i < 3; i++) { hosted(S, A); await settle(); }
  return hosted(S, A);
}

test("must fail on 0.31.7: a member wallet from a wallet app approves a change of the shared wallet's rules: the confirm lists the new rules, the wallet signs ApprovePolicySet", async () => {
  serve();
  const read = changeRules();
  const { S, A, w } = at(read);
  let main = await hostedDrawn(S, A);
  assert.match(textOf(main), /A member that hasn't approved yet\./);
  assert.equal(drafts().length, 0, "nothing drafted before Approve");
  press(main, "Approve");
  await settle();
  hosted(S, A);
  await settle();
  const c = textOf(hosted(S, A));
  assert.match(c, /You approve Proposal 0x(?:9a){32} Shared wallet 0x(?:5e){32} Proposed The change of shared wallet 0x5e5e…5e5e's rules to the new ones above\./);
  assert.match(c, new RegExp(`Member 1 ${X1} Member 2 ${X2} `), "each new member, written out whole");
  assert.match(c, /No recovery person\. Approvals close /);
  assert.match(c, /Fee up to 0\.09 \$fake6529, from your identity/);
  assert.equal(signed(w).length, 0, "nothing signed at the confirm");
  press(hosted(S, A), "Approve with MetaMask");
  await settle();
  assert.equal(S.rf.msg, null, S.rf.msg);
  const asks = signed(w);
  assert.deepEqual(asks.map((x) => x.primaryType), [PAIR("PAIR_POLICY_SET").bearer, "ProposalApprove"]);
  assert.equal(FIX.eip712Digest(asks[0]), read.approve.digest, "the wallet signs the digest the chain checks");
  assert.deepEqual(asks[0].message, { proposalId: PID, account: SH, opType: 0x0105, opVersion: 1, action: recoveryBody, expiresAt: read.expiresMs }, "exactly the new rules, and no act");
  const real = drafts().filter((b) => b.opType === "PROPOSAL_APPROVE" && b.body.approvals[0] === APPROVAL);
  assert.equal(real.length, 1);
  assert.deepEqual([real[0].opVersion, real[0].principal, lc(real[0].signer)], [undefined, ID1, A1], "opVersion 1, for the wallet's identity");
  assert.equal(submits().length, 1);
  assert.equal(A.went, `/proposal/${PID}`);
});

test("a member's own approval of a change of rules meets its wallet's POLICY rule, and is never a safety approval", () => {
  const k = M.kindOf(changeRules());
  assert.ok(k, "a change of rules is approved here");
  assert.equal(k.cls({ members: [], nodes: [] }), WR.POLICY, "chain-tx approval_class: POLICY for the shared wallet's POLICY_SET");
  assert.equal(M.feeExempt({ now: () => NOW / 1000, rv: { shared: {} } }, changeRules()), false, "it counts against the daily fee allowance");
  // a stop, by contrast, is one while its change waits; a recovery always
  assert.equal(M.feeExempt({ now: () => NOW / 1000, rv: { shared: {} } }, ruleChange(RECOVERY)), true);
});

// ---------------------------------------------------------------- no take-back until rule version 17
// Until rule version 17 nothing on the page takes an approval back for a
// member wallet from a wallet app, or says it could: no Withdraw, and no
// words about withdrawing or about the signed approval being recorded
// again, whether the chain says the wallet has no rules of its own or
// hasn't said yet.
const NO_TAKE_BACK = /withdraw|undo|revok|take[sn]? (?:it|its approval|your approval) back|taken back|record(?:ed)? it again/i;

test("until rule version 17 a member wallet from a wallet app is offered no way to take its approval back, and no words speak of one", async () => {
  const cases = [["a stop", approvedBy(ruleChange(STOP))], ["a recovery", approvedBy(ruleChange(RECOVERY))], ["a payment", approvedBy(payment())], ["a change of rules", approvedBy(changeRules())]];
  for (const [what, read] of cases) {
    // no rules of its own (the node's 404), then its rules not said (a 500)
    for (const unsaid of [false, true]) {
      serve({ read });
      if (unsaid) reply[`${API}/wallets/${A1}?at=head`] = () => [500, { error: { code: "unavailable", message: "busy" } }];
      const x = at(read);
      const main = what === "a change of rules" ? await hostedDrawn(x.S, x.A) : await drawn(x.S, x.A);
      const text = textOf(main);
      const how = `${what}, ${unsaid ? "its rules not said" : "no rules of its own"}`;
      assert.match(text, /This validator reads this wallet as having approved it\./, how);
      assert.equal(all(main, "button").filter((b) => /withdraw|take.*back/i.test(textOf(b))).length, 0, `no button to take it back: ${how}`);
      assert.doesNotMatch(text, NO_TAKE_BACK, how);
      assert.equal(buttons(main, /^Approve$/).length, 0, `no approval again: ${how}`);
      assert.equal(drafts().length, 0, `nothing drafted: ${how}`);
    }
  }
});
