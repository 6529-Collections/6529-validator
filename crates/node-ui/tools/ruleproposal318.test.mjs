// New signing rules by proposal (rule version 15; P61 "Shared account rule
// changes by proposal, and member approvals"): a member of a shared wallet
// proposes new rules, PROPOSAL_CREATE at opVersion 2 with the POLICY_SET
// pair (ProposalCreate2PolicySet), from the change-rules screen, signed by
// the connected wallet at principal zero. The new rules pass the chain's
// limits for a shared wallet's rules (1.9), can be met in one transaction
// (fit.js), and the proposal and a member's approval each fit one
// transaction; a member with a rule change, recovery or stop of the wallet
// open proposes no other. The fake node answers as chain-api's draft does:
// the body's pair picks the type, which this file builds from chain-tx's
// own sources (proposal_actions.rs `structs` and `names`, schema.rs).
// Every wallet and figure is made up.
//
//   node --test crates/node-ui/tools/ruleproposal318.test.mjs
//
// RULEPROPOSAL_ASSETS=<an assets folder> runs these against another
// release's pages: on pages from before new rules by proposal, the tests
// marked "fails on older pages" fail.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { installDom, textOf as rawText, all } from "./dom.mjs";
import { chainTypes } from "./walletdraft.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
const { store } = installDom();
const DIR = process.env.RULEPROPOSAL_ASSETS ? pathToFileURL(process.env.RULEPROPOSAL_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const R = await import(DIR + "rules.js");
const C = await import(DIR + "chain.js");
const CO = await import(DIR + "cosign.js");
const FIT = await import(DIR + "fit.js");
// none on pages before rule changes by proposal: those tests fail, the rest still load
const RP = await import(DIR + "ruleproposal.js").catch(() => ({}));

const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const A1 = "0x7a3f00000000000000000000000000000000c91e";
const B1 = "0x5eed00000000000000000000000000000000a1b2";
const C1 = "0xc1c1000000000000000000000000000000000c1c";
const D1 = "0xd1d1000000000000000000000000000000000d1d";
const SH = "0x" + "5e".repeat(32);
const PID = "0x" + "9a".repeat(32);
const CUR = "0x" + "80".repeat(32);
const NOW = 1797000000000;
// this computer's clock, the test's time (the whole draft check reads Date.now)
Date.now = () => NOW;
const API = "/api/v1/chain/id";
const TXSIG = "0x" + "a1".repeat(32) + "11".repeat(32) + "1c";
const UNSIGNED = "0x" + "01" + "ab".repeat(180);
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };
const word = (a) => "0x" + "0".repeat(24) + String(a).slice(2).toLowerCase();

// ---------------------------------------------------------------- the chain's types
// ProposalCreate2PolicySet as chain-tx writes it: the create body's fields
// from proposal_actions.rs `structs`, its names from `names`, the action's
// struct from `body_struct`; PolicySetBody, its member and step structs
// and TxHeader from schema.rs (walletdraft.mjs).
const SRC = readFileSync(new URL("../../chain-tx/src/proposal_actions.rs", import.meta.url), "utf8").replace(/\r\n/g, "\n");
const { structs: CHAIN_STRUCTS } = chainTypes();
function rustCreateBody(action) {
  const block = /out\.push\(\(\s*create_body,\s*vec!\[([\s\S]*?)\],\s*\)\);/.exec(SRC);
  assert.ok(block, "structs() writes the create body");
  const ty = (t) => {
    t = t.trim();
    if (t === "st(action)") return action;
    if (/^Ty::Set\(Box::new\(Ty::Uint\(32\)\), \d+\)$/.test(t)) return "uint32[]";
    const m = /^Ty::(BytesN|Uint)\((\d+)\)$/.exec(t);
    if (m) return m[1] === "BytesN" ? `bytes${m[2]}` : `uint${m[2]}`;
    throw new Error(`a type proposal_actions.rs writes as ${t}`);
  };
  return [...block[1].matchAll(/\("(\w+)", ([^\n]+?)\),\s*$/gm)].map((m) => [m[1], ty(m[2])]);
}
// the POLICY_SET pair's create name, and its action's struct
const CREATE_NAME = /PAIR_POLICY_SET => \(\s*"(\w+)",\s*"(\w+)",/.exec(SRC);
const ACTION = /PAIR_POLICY_SET => "(\w+)"/.exec(SRC);
const PRIMARY = CREATE_NAME[1];
const BODY = rustCreateBody(ACTION[1]);
const fieldsOf = (list) => list.map(([name, type]) => ({ name, type }));
function typesOf(primary, body) {
  const all = { ...CHAIN_STRUCTS, [primary]: [["header", "TxHeader"], ["body", `${primary}Body`]], [`${primary}Body`]: body };
  const out = { EIP712Domain: fieldsOf(CHAIN_STRUCTS.EIP712Domain) };
  const todo = [primary];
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

// ---------------------------------------------------------------- the node
const header = (o = {}) => ({ ruleVersion: 15, principal: o.principal || Z, keyType: 1, keyId: word(A1), authRef: Z, nonceLane: 0, nonce: "3", notBefore: String(NOW - 60000), expiresAt: String(NOW + (o.validForMs || 3600000)), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "90000000000000000", maxWork: "300000", tipPerRU: "0" });
function typedOf(body, o = {}) {
  const primary = o.primary || PRIMARY;
  const types = typesOf(primary, o.fields || BODY);
  const structs = Object.fromEntries(Object.entries(types).map(([k, v]) => [k, v.map((f) => [f.name, f.type])]));
  return { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: primary, types, message: { header: header(o), body: nodeValue(`${primary}Body`, body, structs) } };
}
// `id`: the identity the draft is at, or null at principal zero; `rule`:
// the rule the node reads for it (one signature unless given)
const reading = (typed, sigs, id = null, rule = null) => {
  const signed = sigs.length > 0;
  const p = typed.message.header.principal;
  return {
    txId: C.eip712Digest(typed), opType: 0x0108, opName: "PROPOSAL_CREATE", typedData: typed, header: typed.message.header, admission: null,
    principal: id ? { id: p, kind: "identity", status: id.status, handle: id.handle } : null, entry0: A1, joiner: null, class: null,
    rule: rule || { kind: "one" }, signatures: signed ? [{ address: A1, role: 0, ok: true, problem: null }] : [], complete: signed,
    submit: signed ? [{ role: 0, keyType: 1, sig: sigs[0] }] : [], room: 0, workOk: true,
    window: { notBefore: String(NOW - 60000), expiresAt: String(NOW + 3600000), nowMs: String(NOW), state: "open" },
    nonce: { nonce: "3", next: "3", state: "ready" },
    fee: { maxFee: "90000000000000000", maxWork: "300000", sizeBytes: 300, payer: id ? { kind: "identity", account: p } : { kind: "wallet", account: A1 } },
    effect: null, ready: signed,
  };
};
let sent = [];
let reply = {};
// `o.lie(body)`: the node drafts another body than the one asked; `o.list`:
// the shared wallet's proposals as GET /shared/{id}/proposals reads them
// (an Error: the read fails); `o.ident`: A1's identity as GET
// /identities/by-wallet reads it ("?": the read fails; none: 404);
// `o.rule`: the identity's rule as the node reads a draft at its
// principal, and `o.signRule` as it reads the draft to sign (asked with
// entry0Key) when that differs; `o.fails`: the chain's refusal as the
// node reads the draft for the fee and the screen, and `o.signFails` as it
// reads the draft to sign
function serve(o = {}) {
  sent = [];
  reply = {};
  if (o.ident) reply[`${API}/identities/by-wallet/${A1}?at=head`] = () => (o.ident === "?" ? [503, { error: { code: "unavailable", message: "busy" } }] : [200, { read: {}, data: o.ident }]);
  for (const w of [A1, B1, C1, D1]) {
    reply[`${API}/wallets/${w}?at=head`] = () => [404, { error: { code: "no_rules", message: "no rules" } }];
    reply[`${API}/policy/wallet/${w}?at=head`] = () => [200, { read: {}, data: { proven: true } }];
  }
  reply[`${API}/shared/${SH}/proposals?at=head`] = () => (o.list instanceof Error ? [503, { error: { code: "unavailable", message: "busy" } }] : [200, { read: {}, data: o.list || [] }]);
  let typed = null;
  reply[`${API}/draft`] = (b) => {
    if (b.opType !== "PROPOSAL_CREATE" || Number(b.opVersion) !== 2) return [422, { read: {}, error: { code: "not_here", message: "this file drafts new rules by proposal only" } }];
    typed = typedOf(o.lie ? o.lie(b.body) : b.body, { validForMs: b.validForMs, principal: b.principal, ...(o.typed || {}) });
    const payer = b.principal ? { kind: "identity", account: b.principal } : { kind: "wallet", account: A1 };
    return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: "PROPOSAL_CREATE", opVersion: 2, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "90000000000000000" }, feePayer: payer } }];
  };
  reply[`${API}/describe`] = (b) => {
    const id = typed.message.header.principal !== Z ? o.ident : null;
    const r = reading(typed, b.signatures.map((s) => s.sig), id, id ? (b.entry0Key && o.signRule) || o.rule : null);
    const fails = b.entry0Key ? o.signFails : o.fails;
    if (fails) r.effect = { kind: "proposal_create2", proposal: Z, account: SH, pair: { opType: "0x0105", opVersion: 1, kind: "changeRules" }, action: null, expiresAt: typed.message.body.expiresAt, fails };
    return [200, { read: {}, data: r }];
  };
  reply[`${API}/submit`] = () => [200, { read: {}, data: { txId: C.eip712Digest(typed), accepted: true } }];
  globalThis.fetch = async (path, req = {}) => {
    const body = req.body ? JSON.parse(req.body) : null;
    sent.push([path, body]);
    const r = reply[path];
    const [status, out] = r ? r(body) : [404, { error: { code: "not_found", message: "none" } }];
    return { ok: status < 400, status, json: async () => out };
  };
}
function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); return method === "eth_requestAccounts" ? [w.account] : TXSIG; } };
  w.info = { name: "MetaMask", uuid: "MetaMask" };
  return w;
}
const signed = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4").map(([, p]) => JSON.parse(p[1]));
const drafts = () => sent.filter(([p]) => p.endsWith("/draft")).map(([, b]) => b);
const submits = () => sent.filter(([p]) => p.endsWith("/submit"));

// ---------------------------------------------------------------- the page
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const CHAIN = { state: "live", network_id: NET, currency: { symbol: "$fake6529", asset_id: CUR, decimals: 18, test: true }, fees: { base: BASE_FEES }, rule_version: 15 };
const NAMES = ["BALANCE_TRANSFER", "POLICY_SET", "SHARED_CREATE", "PROPOSAL_APPROVE", "PROPOSAL_EXECUTE"];
// GET ops under rule version 15, as chain-api lists PROPOSAL_CREATE at
// opVersion 2: one case for each pair the row lists. `pairs`: the cases'
// pairs (the transfer's alone on a node whose list names no rule change).
const caseOf = ([opType, opVersion]) => ({ opType, opVersion, primaryType: null });
const opsOf = (pairs = [[2305, 1], [261, 1], [262, 1], [267, 1]], o = {}) => ({ ruleVersion: 15, currencyAsset: CUR, maxProposalMs: String(30 * 86400000), maxApprovalsPerTx: 43, policyDelayMs: String(2 * 86400000), ...o,
  ops: [...NAMES.map((name) => ({ name, opVersion: 1 })), { name: "PROPOSAL_CREATE", opType: 264, opVersion: 2, primaryType: null, body: null, variant: { caseType: "pair", cases: pairs.map(caseOf) }, principalZero: true }] });
const OPS = opsOf();
const OPS_PAY = opsOf([[2305, 1]]);
const members = [A1, B1, C1].map((address, index) => ({ index, address }));
// a wallet that pays by co-signing: 2 of 3 to pay and to change its rules
const POLICY = { version: 1, members, recovery: false,
  rules: [{ class: "money", tree: R.thresholdTree(2, 3), direct: true, fewest: 2, most: 2, alone: [] }, { class: "policy", tree: R.thresholdTree(2, 3), direct: true, fewest: 2, most: 2, alone: [] }] };
const ACCT = { account: SH, kind: "shared", status: "active", seq: "0", balance: { asset: CUR, available: "100000000000000000000" }, policy: POLICY, pending: null };
const newTab = () => { window.sessionStorage.removeItem("validator.identity.sent"); window.sessionStorage.removeItem("validator.pending.sent"); };
// The change-rules screen at `path`, MetaMask connected as `who`.
function opened(o = {}) {
  newTab();
  store.clear();
  const path = o.path || `/shared/${SH}/propose-rules`;
  const S = { session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: B1 }, now: () => NOW / 1000, idv: { ops: o.ops || OPS, tx: {} }, rulesPreMs: 0, path, rv: { shared: { [SH]: { ...ACCT, ...(o.acct || {}) } }, wallets: {} } };
  const w = wallet(o.who || A1);
  S.rf = { wallet: w, account: o.who || A1, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, path: S.path };
  const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} };
  return { S, A, w };
}
// The page's reads of a shared wallet's proposals as app.js asks them,
// `get(name, path, ms, apply, onErr)`, with the node's JSON or its error's
// status; the rest the state above holds.
const get = (name, path, ms, apply, onErr) => {
  if (!/\/proposals\?at=head$/.test(path)) return;
  fetch(path).then(async (r) => { const j = await r.json(); if (r.ok) apply(j); else if (onErr) onErr({ status: r.status }); });
};
const draw = (S, A) => { R.rulesReads(S, get); return R.rulesPage(S, A); };
// the screen drawn, its reads and its draft answered; `edit(form)` once
// the form is filled from the rules
async function drawn(S, A, edit) {
  for (let i = 0; i < 3; i++) { draw(S, A); await settle(); }
  if (edit) { edit(S.rf.form); for (let i = 0; i < 2; i++) { draw(S, A); await settle(); } }
  return draw(S, A).main;
}
const signButton = (main) => all(main, "button").find((x) => textOf(x).includes("Sign with MetaMask"));
const on = (main) => { const b = signButton(main); return !!b && !b.hasAttribute("disabled"); };
async function press(S, A) {
  const t0 = S.rf.form.t0;
  const b = signButton(draw(S, A).main);
  assert.ok(b && !b.hasAttribute("disabled"), "Sign is on");
  b.click();
  await settle();
  return t0;
}
const chip = (main, words) => { const b = all(main, "button").find((x) => textOf(x).trim() === words); assert.ok(b, `a chip ${words}`); b.click(); };
// the new rules the form above sets: the three members, `money` of them to
// pay and 2 to change the rules, no recovery person
const rulesFor = (money) => R.policyBody([A1, B1, C1], { money, policy: 2, recovery: null, wait: null }, null);

// ---------------------------------------------------------------- propose
test("fails on older pages: a member proposes new rules by PROPOSAL_CREATE at opVersion 2 with the POLICY_SET pair, at principal zero, and the node's draft is checked whole first", async () => {
  serve();
  const { S, A, w } = opened();
  const main = await drawn(S, A, (f) => { f.money = 3; });
  const t = textOf(main);
  assert.match(t, /How the members approve it All sign together One at a time, over days/);
  assert.match(t, /Approvals stay open for/);
  assert.match(t, /Fee: up to 0\.09 \$fake6529, from your wallet\./, "the fee shows before Sign");
  assert.match(t, /The members approve it under the rule for changing the rules: any 2 of /);
  const t0 = await press(S, A);
  assert.equal(S.rf.msg, null, S.rf.msg);
  const exp = String(t0 + 7 * 86400000);
  const want = { account: SH, expiresAt: exp, opType: 0x0105, opVersion: 1, action: rulesFor(3), creatorIndices: [] };
  assert.ok(drafts().length > 0);
  for (const d of drafts()) {
    assert.deepEqual([d.opType, d.opVersion, d.principal, d.signer], ["PROPOSAL_CREATE", 2, null, A1], "opVersion 2, signed by the connected wallet at principal zero");
    assert.equal(d.cosigners, undefined, "no co-signers: the one wallet signs");
  }
  // the draft signed: the one the form asked last
  assert.deepEqual(drafts().at(-1).body, want);
  assert.deepEqual(signed(w).map((x) => x.primaryType), [PRIMARY]);
  assert.deepEqual(signed(w)[0].message.body.action.members.map((m) => m.id), [A1, B1, C1].map(word));
  assert.deepEqual(signed(w)[0].message.body.creatorIndices, []);
  assert.equal(submits().length, 1);
  assert.equal(A.went, `/shared/${SH}/proposals`);
  // how long approvals stay open: the choices up to the node's longest
  // proposal (GET ops maxProposalMs), 30 days here and 3 days on a node
  // that takes no longer
  const daysOf = (m) => all(m, "button").map((x) => textOf(x).trim()).filter((x) => /^\d+ days?$/.test(x));
  assert.deepEqual(daysOf(main), ["1 day", "3 days", "7 days", "14 days", "30 days"]);
  serve();
  const short = opened({ ops: opsOf(undefined, { maxProposalMs: 3 * 86400000 }) });
  assert.deepEqual(daysOf(await drawn(short.S, short.A, (f) => { f.money = 3; })), ["1 day", "3 days"]);
});

test("fails on older pages: on the change-rules screen the members sign together unless one at a time is chosen; a node whose list has no rule change offers no choice", async () => {
  // /rules: together first, a POLICY_SET of the shared wallet
  serve();
  let { S, A } = opened({ path: `/shared/${SH}/rules` });
  let main = await drawn(S, A, (f) => { f.money = 3; });
  assert.match(textOf(main), /How the members approve it/);
  assert.doesNotMatch(textOf(main), /Approvals stay open for/);
  assert.ok(drafts().length > 0);
  assert.deepEqual([...new Set(drafts().map((d) => d.opType))], ["POLICY_SET"], "together: a POLICY_SET of the shared wallet");
  chip(main, "One at a time, over days");
  main = await drawn(S, A);
  assert.match(textOf(main), /Approvals stay open for/);
  assert.ok(drafts().some((d) => d.opType === "PROPOSAL_CREATE" && d.opVersion === 2 && d.body.opType === 0x0105), "one at a time: the proposal's draft");
  assert.ok(on(main), "Sign is on for the proposal");
  // a node whose ops list names only the payment's pair
  serve();
  ({ S, A } = opened({ ops: OPS_PAY, path: `/shared/${SH}/propose-rules` }));
  main = await drawn(S, A, (f) => { f.money = 3; });
  assert.doesNotMatch(textOf(main), /How the members approve it|Approvals stay open for/);
  assert.equal(drafts().filter((d) => d.opType === "PROPOSAL_CREATE").length, 0, "no proposal drafted");
});

test("fails on older pages: the rules show in the wallet's table as new rules for this shared wallet, member by member", async () => {
  serve();
  const { S, A } = opened();
  const t = textOf(await drawn(S, A, (f) => { f.money = 3; }));
  assert.match(t, new RegExp(`primaryType ${PRIMARY} a proposal of new signing rules`));
  assert.match(t, new RegExp(`account …5e5e the shared wallet whose rules change: ${SH}`));
  assert.match(t, /opType 261 what it proposes: new signing rules/);
  assert.match(t, /opVersion 1 the version of that change/);
  for (const [i, a] of [A1, B1, C1].entries()) assert.match(t, new RegExp(`action\\.members\\[${i}\\]\\.id …${a.slice(-4)} Member ${i + 1}: ${a}`));
  assert.match(t, new RegExp(`action\\.nodes ${rulesFor(3).nodes.length} entries the new rules above, step by step`));
  assert.match(t, /creatorIndices empty empty for a shared wallet's proposal/);
  assert.doesNotMatch(t, /the shared wallet that pays|the payment's version/, "no payment's words");
});

// ---------------------------------------------------------------- who proposes
test("fails on older pages: only a member proposes, and one with a rule change, recovery or stop of the wallet open proposes no other", async () => {
  // not a member
  serve();
  let { S, A, w } = opened({ who: D1 });
  let main = await drawn(S, A, (f) => { f.money = 3; });
  assert.match(textOf(main), /Only a member of this shared wallet can propose new rules\. Switch in MetaMask to a member\./);
  assert.equal(on(main), false);
  // an open one of its own: new rules, a recovery or a stop
  for (const kind of ["changeRules", "recovery", "stopChange"]) {
    serve({ list: [{ schemaVersion: 2, account: SH, takesApprovals: true, pair: { opType: 0, opVersion: 1, kind }, creator: { member: true, address: A1 }, expiresMs: String(NOW + 86400000) }] });
    ({ S, A, w } = opened());
    main = await drawn(S, A, (f) => { f.money = 3; });
    assert.match(textOf(main), /This wallet already has an open proposal for this shared wallet: new rules, a recovery or a stop\. Each member can have one open at a time\./, kind);
    assert.equal(on(main), false, kind);
  }
  assert.deepEqual(signed(w), []);
  // another member's open one, its own closed one, or a payment of its own: it proposes
  serve({ list: [
    { schemaVersion: 2, account: SH, takesApprovals: true, pair: { opType: 261, opVersion: 1, kind: "changeRules" }, creator: { member: true, address: B1 } },
    { schemaVersion: 2, account: SH, takesApprovals: false, pair: { opType: 261, opVersion: 1, kind: "changeRules" }, creator: { member: true, address: A1 } },
    { schemaVersion: 2, account: SH, takesApprovals: true, pair: { opType: 2305, opVersion: 1, kind: "payment" }, creator: { member: true } },
  ] });
  ({ S, A } = opened());
  main = await drawn(S, A, (f) => { f.money = 3; });
  assert.match(textOf(main), /A member of this shared wallet, so it can propose new rules\. It pays the fee from its own balance\./);
  assert.ok(on(main));
  // the list not read yet (never asked here): Sign stays off, and the screen says why
  serve();
  ({ S, A, w } = opened());
  for (let i = 0; i < 3; i++) { R.rulesPage(S, A); await settle(); }
  S.rf.form.money = 3;
  for (let i = 0; i < 2; i++) { R.rulesPage(S, A); await settle(); }
  main = R.rulesPage(S, A).main;
  assert.match(textOf(main), /Checking this wallet's open proposals…/);
  assert.equal(on(main), false, "Sign off while the list is read");
  // the list not read yet holds Sign; one that couldn't be read leaves it to the chain
  serve({ list: new Error("busy") });
  ({ S, A } = opened());
  assert.equal(RP.ownOpen(S, SH, A1), undefined, "not read yet");
  main = await drawn(S, A, (f) => { f.money = 3; });
  assert.equal(RP.ownOpen(S, SH, A1), null, "unread");
  assert.ok(on(main), "the chain refuses a second one itself");
});

// ---------------------------------------------------------------- as the identity
// The chain takes the proposal at principal zero or at an identity the
// signing wallet is in; a member in an active identity proposes as it, as
// a payment's proposal is made, and the identity pays the fee first from
// what is left in it (chain-exec fees.rs `wallet_payer`).
const ID1 = "0x" + "1d".repeat(32);
const IDENT = { principalId: ID1, kind: "person", status: "active", handle: "sample_proposer", wallets: [] };
test("fails on older pages: a member in an identity proposes new rules as that identity, which pays from what's left in it; in none, or one not active, at principal zero", async () => {
  serve({ ident: IDENT });
  let { S, A, w } = opened();
  let main = await drawn(S, A, (f) => { f.money = 3; });
  let t = textOf(main);
  assert.match(t, /A member of this shared wallet, so it can propose new rules\. It proposes as your identity @sample_proposer\./);
  assert.match(t, /Fee: up to 0\.09 \$fake6529, from what's left in your identity if that covers it, else from this wallet's own balance\./);
  assert.match(t, new RegExp(`principal …${ID1.slice(-4)} your identity`));
  await press(S, A);
  assert.equal(S.rf.msg, null, S.rf.msg);
  assert.ok(drafts().length > 0);
  for (const d of drafts()) assert.deepEqual([d.opType, d.opVersion, d.principal, d.signer], ["PROPOSAL_CREATE", 2, ID1, A1], "at the identity's principal, signed by its wallet");
  assert.deepEqual(signed(w).map((x) => x.message.header.principal), [ID1]);
  assert.equal(submits().length, 1);
  // an identity that isn't active: the wallet itself, at principal zero
  serve({ ident: { ...IDENT, status: "held" } });
  ({ S, A, w } = opened());
  main = await drawn(S, A, (f) => { f.money = 3; });
  assert.match(textOf(main), /It pays the fee from its own balance\./);
  await press(S, A);
  assert.ok(drafts().length > 0);
  assert.deepEqual([...new Set(drafts().map((d) => d.principal))], [null]);
  assert.deepEqual(signed(w).map((x) => x.message.header.principal), [Z]);
  // an identity read whose principal isn't a 32-byte ID: the same
  serve({ ident: { ...IDENT, principalId: "0x1d" } });
  ({ S, A, w } = opened());
  main = await drawn(S, A, (f) => { f.money = 3; });
  assert.match(textOf(main), /It pays the fee from its own balance\./);
  await press(S, A);
  assert.ok(drafts().length > 0);
  assert.deepEqual([...new Set(drafts().map((d) => d.principal))], [null]);
  assert.deepEqual(signed(w).map((x) => x.message.header.principal), [Z]);
  // a node that didn't say: Sign stays off, nothing signed
  serve({ ident: "?" });
  ({ S, A, w } = opened());
  main = await drawn(S, A, (f) => { f.money = 3; });
  assert.match(textOf(main), /This validator didn't say which identity this wallet is in\. It asks again in a moment\./);
  assert.equal(on(main), false);
  assert.deepEqual(signed(w), []);
  // its proposals read, its identity not yet: said so
  serve({ ident: IDENT });
  ({ S, A } = opened());
  S.rv.plist = { [SH]: [] };
  assert.match(textOf(R.rulesPage(S, A).main), /Checking which identity this wallet is in…/);
  await settle();
});

// Who pays a proposal made as an identity, in the chain's order (chain-exec
// fees.rs `wallet_payer`): what's left in the identity when that covers
// the fee, else the wallet that signs it. One sentence, the one a stop's
// and a recovery's proposals give (proposalactions.js).
const ID_PAYS = "from what's left in your identity if that covers it, else from this wallet's own balance";
test("fails on older pages: a member in an identity is told the fee comes from what's left in the identity if that covers it, else from this wallet's own balance, in the words a stop's or a recovery's proposal gives", async () => {
  serve({ ident: IDENT });
  let { S, A } = opened();
  let t = textOf(await drawn(S, A, (f) => { f.money = 3; }));
  assert.ok(t.includes(`Fee: up to 0.09 $fake6529, ${ID_PAYS}.`), t);
  assert.equal(RP.IDENTITY_PAYS, ID_PAYS, "one sentence for both pages");
  // a wallet in no identity: its own balance, said once
  serve();
  ({ S, A } = opened());
  t = textOf(await drawn(S, A, (f) => { f.money = 3; }));
  assert.match(t, /Fee: up to 0\.09 \$fake6529, from your wallet\./);
  assert.doesNotMatch(t, /left in your identity/);
});

// The chain's refusals of a proposal of new rules the page's own reads
// didn't stop (its reads stale, or a race), as the node reads them
// (chain-api policy.rs proposal_create2_effect), each in its own words,
// before the wallet signs: on the screen, and when Sign is pressed.
const CREATE_REFUSALS = [
  [{ code: "0x220b", name: "CREATOR_NOT_ELIGIBLE", detail: null }, "Only a member of this shared wallet can propose a change of its rules, so the chain would refuse it."],
  [{ code: "0x2207", name: "TOO_MANY_PROPOSALS", detail: null }, "This wallet already has a proposal of its own open for this shared wallet, so the chain would refuse another."],
  [{ code: "0x100e", name: "EXPIRED_AT_EXECUTION", detail: 131072 }, "Its time for approvals would end before the chain takes it, so the chain would refuse it."],
  [{ code: "0x1006", name: "LIMIT", detail: 131072 }, "Its approvals would stay open longer than the chain allows, so the chain would refuse it. Choose a shorter time."],
];
const CODE_NAME = /\((creator not eligible|too many proposals|expired at execution|limit)\)|[A-Z]{2,}_[A-Z]/;
test("fails on older pages: a proposal of new rules the chain would refuse says why in plain words, on the screen and when Sign is pressed, and nothing is signed", async () => {
  for (const [fails, words] of CREATE_REFUSALS) {
    // on the screen: the reading of the draft for the fee
    serve({ fails });
    let { S, A, w } = opened();
    let main = await drawn(S, A, (f) => { f.money = 3; });
    let t = textOf(main);
    assert.ok(t.includes(words), `${fails.name}: ${t}`);
    assert.doesNotMatch(t, CODE_NAME, fails.name);
    assert.equal(on(main), false, `${fails.name}: Sign stays off`);
    assert.deepEqual(signed(w), []);
    // when Sign is pressed: the reading of the draft to sign
    serve({ signFails: fails });
    ({ S, A, w } = opened());
    main = await drawn(S, A, (f) => { f.money = 3; });
    assert.ok(on(main), `${fails.name}: the screen's reading lets it be signed`);
    await press(S, A);
    assert.equal(S.rf.msg, `${words} Nothing reached MetaMask.`, fails.name);
    assert.doesNotMatch(textOf(draw(S, A).main), CODE_NAME, fails.name);
    assert.deepEqual(signed(w), [], `${fails.name}: nothing signed`);
    assert.equal(submits().length, 0);
  }
});

// The identity's rule for this proposal as the node reads it: its two
// wallets, `need` of them to sign. No one can add a signature to a
// proposal afterwards (chain.js SIGN_FIRST_ONLY), so more than one stops
// it before the wallet signs, in the words of the other proposals a
// wallet app makes (proposalactions.js).
const identRule = (need) => ({ kind: "rule", class: "policy", entry0Member: true, fewestMore: need, tree: R.thresholdTree(need, 2),
  members: [{ index: 0, address: A1, signed: false, helps: true, entry0: true, bound: true }, { index: 1, address: D1, signed: false, helps: true, entry0: false, bound: true }] });
const MORE = /Your identity's rules need more than this wallet's signature to propose this, and no one can add a signature to a proposal afterwards, so this wallet can't propose it\./;
test("fails on older pages: a member whose identity's rules need more than its signature to propose is stopped before it signs, in the words of the other proposals", async () => {
  // read so for the fee's draft: said in place of who signs, Sign off
  serve({ ident: IDENT, rule: identRule(2) });
  let { S, A, w } = opened();
  let main = await drawn(S, A, (f) => { f.money = 3; });
  assert.match(textOf(main), MORE);
  assert.doesNotMatch(textOf(main), /You sign first|more members?,/);
  assert.equal(on(main), false);
  assert.equal(sent.filter(([p, b]) => p.endsWith("/describe") && b && b.entry0Key).length, 0, "nothing taken to the wallet");
  assert.deepEqual(signed(w), []);
  assert.equal(submits().length, 0);
  // read so only for the draft to sign: stopped there, before the wallet
  serve({ ident: IDENT, signRule: identRule(2) });
  ({ S, A, w } = opened());
  main = await drawn(S, A, (f) => { f.money = 3; });
  assert.doesNotMatch(textOf(main), MORE);
  await press(S, A);
  assert.match(S.rf.msg || "", new RegExp(`${MORE.source} Nothing reached MetaMask\\.`));
  assert.deepEqual(signed(w), []);
  assert.equal(submits().length, 0);
  // every wallet of the identity signs: the same
  serve({ ident: IDENT, rule: { kind: "every", wallets: [{ address: A1 }, { address: D1 }] } });
  ({ S, A, w } = opened());
  main = await drawn(S, A, (f) => { f.money = 3; });
  assert.match(textOf(main), MORE);
  assert.equal(on(main), false);
  // one signature meets the identity's rule: it proposes as the identity
  serve({ ident: IDENT, rule: identRule(1) });
  ({ S, A, w } = opened());
  main = await drawn(S, A, (f) => { f.money = 3; });
  assert.match(textOf(main), /Your signature is enough\./);
  assert.doesNotMatch(textOf(main), MORE);
  await press(S, A);
  assert.equal(S.rf.msg, null, S.rf.msg);
  assert.deepEqual(signed(w).map((x) => x.message.header.principal), [ID1]);
  assert.equal(submits().length, 1);
});

// The node's reading may leave out whether this wallet is in the rule
// (entry0Member), or say it isn't: more than one signature stops it the
// same way.
test("fails on older pages: an identity's rule that needs more than one signature stops the proposal whether or not the reading says this wallet is in it", async () => {
  const loose = (need, e0) => { const r = identRule(need); if (e0 === undefined) delete r.entry0Member; else r.entry0Member = e0; return r; };
  // read so for the fee's draft, entry0Member left out: Sign off
  serve({ ident: IDENT, rule: loose(2) });
  let { S, A, w } = opened();
  let main = await drawn(S, A, (f) => { f.money = 3; });
  assert.match(textOf(main), MORE);
  assert.equal(on(main), false);
  assert.equal(sent.filter(([p, b]) => p.endsWith("/describe") && b && b.entry0Key).length, 0, "nothing taken to the wallet");
  assert.deepEqual(signed(w), []);
  assert.equal(submits().length, 0);
  // read so for the draft to sign, entry0Member false: stopped there
  serve({ ident: IDENT, signRule: loose(2, false) });
  ({ S, A, w } = opened());
  main = await drawn(S, A, (f) => { f.money = 3; });
  assert.doesNotMatch(textOf(main), MORE);
  await press(S, A);
  assert.match(S.rf.msg || "", new RegExp(`${MORE.source} Nothing reached MetaMask\\.`));
  assert.deepEqual(signed(w), []);
  assert.equal(submits().length, 0);
  assert.equal(RP.moreSignersWords({ rule: loose(3) }), RP.MORE_SIGNERS_PROPOSE);
});

// A reading made with this wallet as its first signer that says the
// wallet isn't in the identity's rule: the chain refuses that first
// signer, so nothing goes to the wallet. The node lists the rule's
// wallets without it (`outOf`). A reading that still lists it as a member
// who helps (`listed`) isn't one the node writes; it shows the stop
// before the wallet signs holds by itself.
const NOT_IN = /This wallet isn't in your identity's rule for proposing this, so it can't propose it\. Connect one of your identity's wallets that is in that rule\./;
test("fails on older pages: a wallet its identity's rule leaves out is stopped before it signs, whatever the rule needs", async () => {
  const outOf = { ...identRule(1), entry0Member: false, members: [C1, D1].map((address, index) => ({ index, address, signed: false, helps: true, entry0: false, bound: true })) };
  const listed = { ...identRule(1), entry0Member: false };
  // read so for the fee's draft: said in place of who signs, Sign off
  serve({ ident: IDENT, rule: outOf });
  let { S, A, w } = opened();
  let main = await drawn(S, A, (f) => { f.money = 3; });
  assert.match(textOf(main), NOT_IN);
  assert.doesNotMatch(textOf(main), /isn't one of them|Your signature is enough/);
  assert.equal(on(main), false);
  assert.equal(sent.filter(([p, b]) => p.endsWith("/describe") && b && b.entry0Key).length, 0, "nothing taken to the wallet");
  assert.deepEqual(signed(w), []);
  assert.equal(submits().length, 0);
  // read so only for the draft to sign: stopped there, before the wallet
  serve({ ident: IDENT, signRule: listed });
  ({ S, A, w } = opened());
  main = await drawn(S, A, (f) => { f.money = 3; });
  assert.doesNotMatch(textOf(main), NOT_IN);
  await press(S, A);
  assert.deepEqual(signed(w).map((x) => x.message.header.principal), [], "nothing signed");
  assert.equal(submits().length, 0, "nothing submitted");
  assert.match(S.rf.msg || "", new RegExp(`${NOT_IN.source} Nothing reached MetaMask\\.`));
  // only a reading whose first signer is this wallet; one that leaves
  // entry0Member out is taken as the more-signers stop takes it
  const rule = { kind: "rule", entry0Member: false, fewestMore: 1 };
  assert.equal(RP.notInRuleWords({ entry0: A1, rule }, A1), RP.NOT_IN_RULE_PROPOSE);
  assert.equal(RP.notInRuleWords({ entry0: null, rule }, A1), null, "a reading without a first signer");
  assert.equal(RP.notInRuleWords({ entry0: D1, rule }, A1), null, "another first signer");
  assert.equal(RP.notInRuleWords({ entry0: A1, rule: { ...rule, entry0Member: undefined } }, A1), null, "left out");
  assert.equal(RP.notInRuleWords({ entry0: A1, rule: { ...rule, entry0Member: true } }, A1), null);
});

// ---------------------------------------------------------------- the limits
// chain-tx's figures for a shared wallet's rules: shared.rs's, the
// delay cap's and schema.rs's step limit
const SHARED = readFileSync(new URL("../../chain-tx/src/shared.rs", import.meta.url), "utf8");
const CAP = readFileSync(new URL("../../chain-tx/src/delay_cap.rs", import.meta.url), "utf8");
const SCHEMA = readFileSync(new URL("../../chain-tx/src/schema.rs", import.meta.url), "utf8");
const num = (src, re) => Number(re.exec(src)[1].replace(/_/g, ""));

test("fails on older pages: the page's limits are chain-tx's, and its byte count is fit.js's", () => {
  assert.equal(RP.LIMITS.bytes, num(SHARED, /pub const MAX_POLICY_BYTES: usize = ([\d_]+);/));
  assert.equal(RP.LIMITS.depth, num(SHARED, /pub const MAX_DEPTH: usize = (\d+);/));
  assert.equal(RP.LIMITS.steps, num(SCHEMA, /pub const MAX_RULE_NODES: u32 = (\d+);/));
  assert.equal(RP.LIMITS.waitHours, num(CAP, /pub const MAX_PROPOSAL_DELAY_HOURS: u32 = (\d+);/));
  assert.equal(RP.LIMITS.members, R.MAX_MEMBERS, "the screen's own member bound");
  // the rules' bytes, as fit.js sizes a POLICY_SET's body
  const frame = FIT.unsignedBytes({ version: 1, members: [], nodes: [] }) - (1 + 4 + 4);
  for (const b of [rulesFor(2), R.policyBody([A1, B1, C1, D1], { money: 3, policy: 2, recovery: null, wait: 72 }, null), R.policyBody([A1, B1], { money: 1, policy: 2, recovery: null, wait: null }, C1)]) {
    assert.equal(RP.policyBytes(b), FIT.unsignedBytes(b) - frame);
    assert.equal(RP.limitFault(b), null, "the rules the screen builds pass");
  }
});

test("fails on older pages: rules the chain refuses are refused here, each for its own reason", () => {
  const base = () => JSON.parse(JSON.stringify(R.policyBody([A1, B1, C1], { money: 2, policy: 2, recovery: null, wait: 48 }, D1)));
  const many = (n) => Array.from({ length: n }, (_, i) => "0x" + (i + 1).toString(16).padStart(40, "0"));
  const cases = [
    ["version 2", (b) => { b.version = 2; }, /written as a shared wallet's rules/],
    ["no member", (b) => { b.members = []; }, /1 to 16 members/],
    ["17 members", () => R.policyBody(many(17), { money: 2, policy: 2, recovery: null, wait: null }, null), /1 to 16 members/],
    ["a member of another kind", (b) => { b.members[1].kind = 2; }, /each member has to be a wallet address/],
    ["a member that isn't an address", (b) => { b.members[1].id = "0x" + "11".repeat(32); }, /each member has to be a wallet address/],
    ["the zero member", (b) => { b.members[1].id = Z; }, /each member has to be a wallet address/],
    ["a member twice", (b) => { b.members[1].id = b.members[0].id; }, /a wallet appears twice/],
    ["no rule for changing them", (b) => { b.nodes = b.nodes.filter((n) => n.class !== 2); }, /they need a spending rule and a rule for changing them/],
    ["no spending rule", (b) => { b.nodes = b.nodes.filter((n) => n.class !== 1); }, /they need a spending rule and a rule for changing them/],
    ["classes out of order", (b) => { b.nodes = [...b.nodes.filter((n) => n.class === 2), ...b.nodes.filter((n) => n.class !== 2)]; }, /they need a spending rule and a rule for changing them/],
    ["an unknown class", (b) => { b.nodes.push({ class: 4, op: 1, inputs: [], arg: "0x00" }); }, /they need a spending rule and a rule for changing them/],
    ["a weight step", (b) => { b.nodes[0] = { class: 1, op: 16, inputs: [], arg: "0x" + "00".repeat(18) }; }, /a step this app doesn't set/],
    ["a wrong argument", (b) => { b.nodes[0].arg = "0x0000"; }, /a step this app doesn't set/],
    ["a wait in the rule for changing them", (b) => { const i = b.nodes.findIndex((n) => n.class === 2); b.nodes.splice(i, 0, { class: 2, op: 6, inputs: [], arg: "0x00000030" }); }, /only the spending rule can wait/],
    ["a later input", (b) => { b.nodes[0] = { ...b.nodes[0], op: 2, inputs: [1], arg: "0x" }; }, /out of order/],
    ["a repeated input", (b) => { const r = b.nodes.findIndex((n) => n.op === 4); b.nodes[r].inputs = [0, 0, 1]; }, /out of order/],
    ["a leaf with inputs", (b) => { b.nodes[1].inputs = [0]; }, /out of order/],
    ["a member past the list", (b) => { b.nodes[0].arg = "0x09"; }, /a member the rules don't have/],
    ["a member named twice", (b) => { b.nodes[1].arg = b.nodes[0].arg; }, /names a member twice/],
    ["k past its inputs", (b) => { const r = b.nodes.findIndex((n) => n.op === 4); b.nodes[r].arg = "0x04"; }, /more approvals than it has members/],
    ["k zero", (b) => { const r = b.nodes.findIndex((n) => n.op === 4); b.nodes[r].arg = "0x00"; }, /more approvals than it has members/],
    ["two waits", (b) => { const i = b.nodes.findIndex((n) => n.op === 6); b.nodes.splice(i, 0, { class: 1, op: 6, inputs: [], arg: "0x00000001" }); b.nodes.filter((n) => n.class === 1 && n.op === 2).forEach((n) => { n.inputs = n.inputs.map((j) => (j >= i ? j + 1 : j)); }); }, /more than one wait/],
    ["a wait of 337 hours", (b) => { b.nodes.find((n) => n.op === 6).arg = "0x00000151"; }, /longer than 14 days/],
    // shared.rs's own case: m(0), m(1), any(0, 1), any(0, 1)
    ["a step that leads nowhere", (b) => { b.nodes = [...[[1, [], "0x00"], [1, [], "0x01"], [3, [0, 1], "0x"], [3, [0, 1], "0x"]].map(([op, inputs, arg]) => ({ class: 1, op, inputs, arg })), ...b.nodes.filter((n) => n.class !== 1)]; }, /a part that counts for nothing/],
    ["met with no approval", (b) => { b.nodes = [{ class: 1, op: 6, inputs: [], arg: "0x00000030" }, ...b.nodes.filter((n) => n.class !== 1)]; }, /a rule needs no approval at all/],
  ];
  for (const [name, edit, re] of cases) {
    const b = base();
    const out = edit(b) || b;
    const why = RP.limitFault(out);
    assert.ok(why, `${name}: refused`);
    assert.match(why, re, name);
    assert.match(RP.limitWords(why), /^The chain doesn't take these rules: .+\.$/);
  }
  // at and past its wait, its depth, its step limit and its bytes: the
  // spending rule's wait of 14 days is taken
  const longest = base();
  longest.nodes.find((n) => n.op === 6).arg = "0x00000150";
  assert.equal(RP.limitFault(longest), null, "a wait of 336 hours");
  // the spending rule is 3 steps deep (a member, AT_LEAST, then ALL with
  // the wait): one ALL over it is 4, the most; two are 5
  const deep = base();
  const onTop = (b) => { const at = b.nodes.filter((n) => n.class === 1).length; b.nodes.splice(at, 0, { class: 1, op: 2, inputs: [at - 1], arg: "0x" }); };
  onTop(deep);
  assert.equal(RP.limitFault(deep), null, "4 steps deep");
  onTop(deep);
  assert.match(RP.limitFault(deep), /too many groups inside groups/);
  const long = base();
  const keep = long.nodes.filter((n) => n.class !== 1);
  const steps = [];
  for (let i = 0; i < 33; i++) steps.push(i === 0 ? { class: 1, op: 1, inputs: [], arg: "0x00" } : { class: 1, op: 3, inputs: [i - 1], arg: "0x" });
  long.nodes = [...steps, ...keep];
  assert.match(RP.limitFault(long), /more than 32 steps/);
  const fat = R.policyBody(many(16), { money: 16, policy: 16, recovery: null, wait: null }, null);
  assert.equal(RP.limitFault(fat), null, "16 members, every rule all of them: within 2,000 bytes");
  assert.ok(RP.policyBytes(fat) <= RP.LIMITS.bytes);
  // 16 members, and in each of three rules 15 ANY steps over all of them
  // under one ALL: every step within its limits, 2,310 bytes in all
  const wide = { version: 1, members: many(16).map((a) => ({ kind: 1, id: word(a) })), nodes: [] };
  const every = Array.from({ length: 16 }, (_, i) => i);
  for (const c of [1, 2, 3]) {
    wide.nodes.push(...every.map((i) => ({ class: c, op: 1, inputs: [], arg: "0x" + i.toString(16).padStart(2, "0") })));
    for (let j = 0; j < 15; j++) wide.nodes.push({ class: c, op: 3, inputs: every, arg: "0x" });
    wide.nodes.push({ class: c, op: 2, inputs: Array.from({ length: 15 }, (_, j) => 16 + j), arg: "0x" });
  }
  assert.equal(RP.policyBytes(wide), 2310);
  assert.equal(RP.limitFault(wide), "they are too long for it to hold");
  assert.equal(RP.limitWords(RP.limitFault(wide)), "The chain doesn't take these rules: they are too long for it to hold.");
  // exactly 2,000 bytes is taken and 2,001 isn't: the wide rules with 15,
  // 15 and 4 ANY steps, single inputs dropped from the later ones
  const sized = (drop) => {
    const b = { version: 1, members: many(16).map((a) => ({ kind: 1, id: word(a) })), nodes: [] };
    let left = drop;
    for (const [c, anys] of [[1, 15], [2, 15], [3, 4]]) {
      b.nodes.push(...every.map((i) => ({ class: c, op: 1, inputs: [], arg: "0x" + i.toString(16).padStart(2, "0") })));
      for (let j = 0; j < anys; j++) { const cut = j === 0 ? 0 : Math.min(left, 14); left -= cut; b.nodes.push({ class: c, op: 3, inputs: every.slice(cut), arg: "0x" }); }
      b.nodes.push({ class: c, op: 2, inputs: Array.from({ length: anys }, (_, j) => 16 + j), arg: "0x" });
    }
    return b;
  };
  assert.equal(RP.policyBytes(sized(13)), 2000);
  assert.equal(RP.limitFault(sized(13)), null, "2,000 bytes: taken");
  assert.equal(RP.policyBytes(sized(12)), 2001);
  assert.equal(RP.limitFault(sized(12)), "they are too long for it to hold");
  // one member is the fewest the chain takes
  assert.equal(RP.limitFault(R.policyBody([A1], { money: 1, policy: 1, recovery: null, wait: null }, null)), null, "one member: taken");
});

test("fails on older pages: on the screen, rules the chain or one transaction won't take leave Sign off and say why", async () => {
  // the node's figure for one transaction: the proposal fits, a member's
  // approval with a passkey and a recovery code doesn't
  const b = rulesFor(3);
  const room = RP.createBytes(b) + 10;
  assert.ok(RP.approveBytes(b) > room);
  serve();
  let { S, A, w } = opened({ ops: opsOf(undefined, { fit: { maxTxBytes: room } }) });
  let main = await drawn(S, A, (f) => { f.money = 3; });
  assert.match(textOf(main), /These rules are too large for a member to approve in one transaction\./);
  assert.equal(on(main), false);
  serve();
  ({ S, A, w } = opened({ ops: opsOf(undefined, { fit: { maxTxBytes: RP.createBytes(b) - 1 } }) }));
  main = await drawn(S, A, (f) => { f.money = 3; });
  assert.match(textOf(main), /These rules are too large to propose in one transaction\./);
  assert.equal(on(main), false);
  // rules whose rule for changing them can't be met in one transaction
  // (fit.js, the screen's own guard)
  serve();
  ({ S, A, w } = opened({ ops: opsOf(undefined, { fit: { maxSignatures: 1 } }) }));
  main = await drawn(S, A, (f) => { f.money = 3; });
  assert.match(textOf(main), /Changing the members and rules can need 2 signatures, and one transaction carries at most 1\./);
  assert.equal(on(main), false);
  assert.deepEqual(signed(w), []);
  // the sizes: the frame fit.js gives a POLICY_SET, this body, one signature or two
  const frame = FIT.unsignedBytes({ version: 1, members: [], nodes: [] }) - (1 + 4 + 4);
  assert.equal(RP.createBytes(b), frame + 32 + 8 + 2 + 2 + RP.policyBytes(b) + 4 + 4 + FIT.ENTRY_BYTES[1]);
  assert.equal(RP.approveBytes(b), frame + 32 + 32 + 2 + 2 + RP.policyBytes(b) + 8 + 1 + 4 + FIT.ENTRY_BYTES[6] + FIT.ENTRY_BYTES[5]);
  // the largest rules the chain takes fit both at the chain's own figure
  const fat = { version: 1, members: Array.from({ length: 16 }, (_, i) => ({ kind: 1, id: word("0x" + (i + 1).toString(16).padStart(40, "0")) })), nodes: [] };
  assert.ok(RP.approveBytes({ ...fat, nodes: [{ class: 1, op: 1, inputs: [], arg: "0x" + "00".repeat(2000 - RP.policyBytes(fat) - 14) }] }) <= FIT.PINS.maxTxBytes);
});

// ---------------------------------------------------------------- the whole check
test("fails on older pages: a draft of other rules, another pair or another form never reaches the wallet", async () => {
  // other rules than the ones chosen
  serve({ lie: (b) => ({ ...b, action: rulesFor(1) }) });
  let { S, A, w } = opened();
  await drawn(S, A, (f) => { f.money = 3; });
  await press(S, A);
  assert.deepEqual(signed(w), []);
  assert.equal(submits().length, 0);
  assert.equal(S.rf.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
  assert.equal(S.rf.why, "its body isn't the one you chose");
  // the payment's type for the rules' pair
  serve({ typed: { primary: "ProposalCreate2Transfer" } });
  ({ S, A, w } = opened());
  await drawn(S, A, (f) => { f.money = 3; });
  await press(S, A);
  assert.deepEqual(signed(w), []);
  assert.equal(S.rf.why, `it is a "ProposalCreate2Transfer", not a ${PRIMARY}`);
});

test("fails on older pages: a proposal's step is checked against the template its asked body's pair names, and no other", () => {
  const body = { account: SH, expiresAt: String(NOW + 86400000), opType: 0x0105, opVersion: 1, action: rulesFor(2), creatorIndices: [] };
  const typed = typedOf(body);
  const o = { opName: "PROPOSAL_CREATE", opVersion: 2, txId: C.eip712Digest(typed), networkId: NET, mainnet: false };
  assert.deepEqual(CO.checkRequestTyped(typed, { ...o, body }), [], "the rules' pair: its own template");
  assert.equal(CO.checkRequestTyped(typed, { ...o, body: { ...body, opType: 0x0901 } })[0], `it is a "${PRIMARY}", not a ProposalCreate2Transfer`, "a payment was asked");
  assert.deepEqual(CO.checkRequestTyped(typed, o), ["this app doesn't sign that kind of transaction"], "no body: no template");
  assert.deepEqual(CO.checkRequestTyped(typed, { ...o, body: { ...body, opVersion: 2 } }), ["this app doesn't sign that kind of transaction"], "a pair the page doesn't list");
  assert.deepEqual(CO.checkRequestTyped(typed, { ...o, opName: "POLICY_SET", body }), ["this app doesn't sign that kind of transaction"], "only a proposal's steps take another form here");
});

// ---------------------------------------------------------------- where it shows
test("fails on older pages: a shared wallet offers new rules by proposal, and its proposals, once the chain takes them", () => {
  serve();
  let { S, A } = opened({ path: `/shared/${SH}` });
  let t = textOf(draw(S, A).main);
  assert.match(t, /Signing rules Change .* Propose new rules Proposals/);
  const hrefs = all(R.rulesPage(S, A).main, "a").map((a) => a.getAttribute("href"));
  assert.ok(hrefs.includes(`/shared/${SH}/propose-rules`));
  assert.ok(hrefs.includes(`/shared/${SH}/proposals`));
  ({ S, A } = opened({ path: `/shared/${SH}`, ops: OPS_PAY }));
  t = textOf(R.rulesPage(S, A).main);
  assert.doesNotMatch(t, /Propose new rules|Proposals/);
  // its list: a wallet that pays by co-signing takes new rules
  S.path = `/shared/${SH}/proposals`;
  S.idv.ops = OPS;
  S.rv.plist = { [SH]: [{ schemaVersion: 2, proposalId: PID, account: SH, takesApprovals: true, status: "open", pair: { opType: 261, opVersion: 1, kind: "changeRules" }, creator: { member: true, address: C1 }, memberApprovals: 1, approvals: 1, expiresMs: String(NOW + 86400000), action: null }] };
  t = textOf(R.rulesPage(S, A).main);
  assert.match(t, /Proposals of shared wallet 0x5e5e…5e5e/);
  assert.match(t, /A change to the shared wallet's signing rules, proposed by 0xc1c1…0c1c Waiting for approvals\./);
  assert.match(t, /Propose new rules Back$/);
  assert.doesNotMatch(t, /pays by co-signing, so it takes no proposals|Propose a payment/);
  S.idv.ops = OPS_PAY;
  assert.match(textOf(R.rulesPage(S, A).main), /This shared wallet pays by co-signing, so it takes no proposals\./);
});
