// Rule version 15 retires PROPOSAL_CREATE at opVersion 1 (P61 N3.9, as
// amended; chain-tx proposal_actions.rs). From then a shared wallet's
// payment is proposed at opVersion 2, the payment named by its pair,
// BALANCE_TRANSFER version 1, in ProposalCreate2Transfer. The propose
// screen picks the form by the ops list the node gives (GET ops): opVersion
// 2 once it lists PROPOSAL_CREATE at opVersion 2, else opVersion 1. The
// fake node answers as chain-api's draft does (api_mode/draft.rs): the
// pair in the body picks the type, and a rule set that has retired
// opVersion 1 refuses its draft (422, not_admitted). Every wallet and
// figure is made up.
//
//   node --test crates/node-ui/tools/proposalscreate315.test.mjs
//
// PROPOSALSCREATE_ASSETS=<an assets folder> runs these against another
// release's pages: on 0.31.3's (release/0.31.3), whose screen asks for
// opVersion 1 under rule version 15 and so signs nothing, the test marked
// "must fail on 0.31.3" fails; on 0.31.7's, which read the ops list again
// only each minute, the tests marked "must fail on 0.31.7" fail.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
const { store } = installDom();
const DIR = process.env.PROPOSALSCREATE_ASSETS ? pathToFileURL(process.env.PROPOSALSCREATE_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const R = await import(DIR + "rules.js");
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
const TXSIG = "0x" + "a1".repeat(32) + "11".repeat(32) + "1c";
const UNSIGNED = "0x" + "01" + "ab".repeat(180);
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };

// ---------------------------------------------------------------- the node
const TRANSFER = [["assetId", "bytes32"], ["amount", "uint128"], ["recipientKind", "uint8"], ["recipient", "bytes32"], ["memo", "bytes32"]];
const header = (o = {}) => ({ ruleVersion: o.ruleVersion || 15, principal: ID1, keyType: 1, keyId: C.addressWord(A1), authRef: Z, nonceLane: 0, nonce: "3", notBefore: String(NOW - 60000), expiresAt: String(NOW + (o.validForMs || 3600000)), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "90000000000000000", maxWork: "300000", tipPerRU: "0" });
const typesOf = (primary, body, extra) => ({
  EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }],
  [primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${primary}Body` }],
  TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })),
  [`${primary}Body`]: body.map(([name, type]) => ({ name, type })),
  ...Object.fromEntries(Object.entries(extra).map(([k, v]) => [k, v.map(([name, type]) => ({ name, type }))])),
});
// opVersion 1's ProposalCreate, and opVersion 2's ProposalCreate2Transfer
const V1 = ["ProposalCreate", [["account", "bytes32"], ["expiresAt", "uint64"], ["opType", "uint16"], ["action", "BalanceTransferBody"]]];
const V2 = ["ProposalCreate2Transfer", [["account", "bytes32"], ["expiresAt", "uint64"], ["opType", "uint16"], ["opVersion", "uint16"], ["action", "BalanceTransferBody"], ["creatorIndices", "uint32[]"]]];
function typedOf([primary, fields], body, o = {}) {
  const msg = Object.fromEntries(fields.map(([n]) => [n, body[n]]));
  if (msg.creatorIndices) msg.creatorIndices = msg.creatorIndices.map(Number);
  return { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: primary, types: typesOf(primary, fields, { BalanceTransferBody: TRANSFER }), message: { header: header(o), body: msg } };
}
const reading = (typed, sigs) => {
  const signed = sigs.length > 0;
  return {
    txId: C.eip712Digest(typed), opType: 0x0108, opName: "PROPOSAL_CREATE", typedData: typed, header: typed.message.header, admission: null,
    principal: { id: ID1, kind: "identity", status: "active", handle: "tester" }, entry0: A1, joiner: null, class: null,
    rule: { kind: "one" }, signatures: signed ? [{ address: A1, role: 0, ok: true, problem: null }] : [], complete: signed,
    submit: signed ? [{ role: 0, keyType: 1, sig: sigs[0] }] : [], room: 0, workOk: true,
    window: { notBefore: String(NOW - 60000), expiresAt: String(NOW + 3600000), nowMs: String(NOW), state: "open" },
    nonce: { lane: 0, nonce: "3", next: "3", state: "ready" },
    fee: { maxFee: "90000000000000000", maxWork: "300000", sizeBytes: 300, payer: { kind: "identity", account: ID1 } },
    effect: { kind: "proposal_create", proposal: PID, account: SH, fails: null }, ready: signed,
  };
};
let sent = [];
let reply = {};
// `v15`: the node's rule set has retired opVersion 1; `lie`: it answers a
// draft with the typed data of `lie` ([primary, fields]) instead; `ops`: its
// answer to GET ops (none: 404), given once `opsGate` (a promise) settles
function serve(o = {}) {
  sent = [];
  reply = {};
  reply[`${API}/identities/by-wallet/${A1}?at=head`] = () => [200, { read: {}, data: { principalId: ID1, handle: "tester" } }];
  for (const w of [A1, B1]) reply[`${API}/wallets/${w}?at=head`] = () => [404, { error: { code: "no_rules", message: "no rules" } }];
  let typed = null;
  reply[`${API}/draft`] = (b) => {
    const v = Number(b.opVersion || 1);
    if (o.v15 && v === 1) return [422, { read: {}, error: { code: "not_admitted", message: "rule version 15 doesn't run operation 0x0108 version 1" } }];
    if (!o.v15 && v === 2) return [422, { read: {}, error: { code: "not_admitted", message: "rule version 10 doesn't run operation 0x0108 version 2" } }];
    typed = typedOf(o.lie || (v === 2 ? V2 : V1), b.body, { ruleVersion: o.v15 ? 15 : 10, validForMs: b.validForMs });
    return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: "PROPOSAL_CREATE", opVersion: o.lieVersion || v, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "90000000000000000" }, feePayer: { kind: "identity", account: ID1 } } }];
  };
  reply[`${API}/describe`] = (b) => [200, { read: {}, data: reading(typed, b.signatures.map((s) => s.sig)) }];
  reply[`${API}/submit`] = () => [200, { read: {}, data: { txId: C.eip712Digest(typed), accepted: true } }];
  if (o.ops) reply[`${API}/ops`] = async () => { await o.opsGate; return [200, { read: {}, data: o.ops }]; };
  globalThis.fetch = async (path, req = {}) => {
    const body = req.body ? JSON.parse(req.body) : null;
    sent.push([path, body]);
    const r = reply[path];
    const [status, out] = r ? await r(body) : [404, { error: { code: "not_found", message: "none" } }];
    return { ok: status < 400, status, json: async () => out };
  };
  return o;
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
const opsReads = () => sent.filter(([p]) => p.endsWith("/ops"));

// ---------------------------------------------------------------- the page
// GET /chain's base fees: every honest fee limit here well inside what they
// allow for its work and size (the whole draft check refuses a fee limit far
// above them, and fails closed without them)
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const CHAIN = { state: "live", network_id: NET, currency: { symbol: "$fake6529", asset_id: CUR, decimals: 18, test: true }, fees: { base: BASE_FEES } };
const NAMES = ["BALANCE_TRANSFER", "POLICY_SET", "SHARED_CREATE", "PROPOSAL_APPROVE", "PROPOSAL_EXECUTE"];
// GET ops as chain-api gives it: rule version 10 lists PROPOSAL_CREATE at
// opVersion 1; rule version 15 at opVersion 2, with one case a pair, and
// not at 1
const OPS10 = { ruleVersion: 10, currencyAsset: CUR, maxProposalMs: String(30 * 86400000), maxApprovalsPerTx: 43, ops: [...NAMES.map((name) => ({ name, opVersion: 1 })), { name: "PROPOSAL_CREATE", opType: 264, opVersion: 1, primaryType: "ProposalCreate" }] };
const OPS15 = { ...OPS10, ruleVersion: 15, ops: [...NAMES.map((name) => ({ name, opVersion: 1 })), { name: "PROPOSAL_CREATE", opType: 264, opVersion: 2, primaryType: null, body: null, variant: { caseType: "pair", cases: [{ opType: 2305, opVersion: 1, primaryType: "ProposalCreate2Transfer" }] }, principalZero: true }] };
const tree = { op: "all", of: [{ op: "all", of: [{ op: "member", member: 0 }, { op: "member", member: 1 }] }, { op: "delay", hours: 48 }] };
const POLICY = { version: 1, members: [A1, B1].map((address, index) => ({ index, address })), recovery: false,
  rules: [{ class: "money", tree, direct: false, fewest: 2, most: 2, alone: [] }, { class: "policy", tree: R.thresholdTree(2, 2), direct: true, fewest: 2, most: 2, alone: [] }] };
const ACCT = { account: SH, kind: "shared", status: "active", seq: "0", balance: { asset: CUR, available: "100000000000000000000" }, policy: POLICY, pending: null };
const newTab = () => { window.sessionStorage.removeItem("validator.identity.sent"); window.sessionStorage.removeItem("validator.pending.sent"); };
// `rv`: the rule version GET /chain gives, where the ops list is behind it
// or missing (null: the node answered GET ops 404)
function proposing(ops, rv) {
  newTab();
  store.clear();
  const S = { session: { admin: true, mode: "node", network: "devnet" }, chain: { ...CHAIN, rule_version: rv != null ? rv : ops.ruleVersion }, chainMe: { wallet: B1 }, now: () => NOW / 1000, idv: { ops, tx: {} }, rulesPreMs: 0, path: `/shared/${SH}/propose`, rv: { shared: { [SH]: ACCT }, wallets: {} } };
  const w = wallet(A1);
  S.rf = { wallet: w, account: A1, phase: "idle", msg: null, req: 0, form: { to: OUT, amt: "25", days: 7 }, ask: {}, pre: null, path: S.path };
  const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} };
  return { S, A, w };
}
const press = (main, text) => { const b = all(main, "button").find((x) => textOf(x).includes(text) && !x.hasAttribute("disabled")); assert.ok(b, `a button ${text}`); b.click(); };
async function propose(S, A) {
  R.rulesPage(S, A);
  await settle();
  R.rulesPage(S, A);
  await settle();
  const t = textOf(R.rulesPage(S, A).main);
  // the closing time the form fixed (a sent change clears the form)
  S.t0 = S.rf.form.t0;
  press(R.rulesPage(S, A).main, "Sign with MetaMask");
  await settle();
  return t;
}
const action = { assetId: CUR, amount: "25000000000000000000", recipientKind: 2, recipient: C.addressWord(OUT), memo: Z };
// the screen drawn and its draft asked for and answered, Sign not pressed
async function drawn(S, A) {
  R.rulesPage(S, A);
  await settle();
  R.rulesPage(S, A);
  await settle();
  return R.rulesPage(S, A).main;
}
const signButton = (main) => all(main, "button").find((x) => textOf(x).includes("Sign with MetaMask"));
// what a person can do on the screen drawn: press Sign where it is on
async function pressIfOn(main) {
  const b = signButton(main);
  if (b && !b.hasAttribute("disabled")) {
    b.click();
    await settle();
  }
}

// ---------------------------------------------------------------- the switch
test("must fail on 0.31.3: under rule version 15 the screen never signs opVersion 1: the payment is proposed at opVersion 2, with its pair", async () => {
  serve({ v15: true });
  const { S, A, w } = proposing(OPS15);
  await propose(S, A);
  assert.equal(S.rf.msg, null, S.rf.msg);
  assert.deepEqual(signed(w).map((t) => t.primaryType), ["ProposalCreate2Transfer"], "opVersion 2's type, never ProposalCreate");
  const exp = String(S.t0 + 7 * 86400000);
  assert.ok(drafts().length > 0);
  for (const d of drafts()) {
    assert.equal(d.opVersion, 2, "every draft asks for opVersion 2");
    assert.deepEqual(d.body, { account: SH, expiresAt: exp, opType: 2305, opVersion: 1, action, creatorIndices: [] });
  }
  assert.deepEqual(signed(w)[0].message.body.creatorIndices, []);
  assert.equal(submits().length, 1);
  assert.equal(A.went, `/shared/${SH}/proposals`);
});

test("below rule version 15 the screen proposes at opVersion 1, as before", async () => {
  serve({ v15: false });
  const { S, A, w } = proposing(OPS10);
  const t = await propose(S, A);
  assert.equal(S.rf.msg, null, S.rf.msg);
  assert.doesNotMatch(t, /what it proposes/, "opVersion 1's check card names no pair");
  assert.deepEqual(signed(w).map((t) => t.primaryType), ["ProposalCreate"]);
  for (const d of drafts()) {
    assert.equal(d.opVersion, undefined, "no opVersion asked: the node's 1");
    assert.deepEqual(d.body, { account: SH, expiresAt: String(S.t0 + 7 * 86400000), opType: 2305, action });
  }
  assert.equal(submits().length, 1);
});

test("the form follows the ops list: opVersion 2 only where it lists PROPOSAL_CREATE at opVersion 2", () => {
  assert.equal(C.createVersion(OPS15), 2);
  assert.equal(C.createVersion(OPS10), 1);
  assert.equal(C.createVersion({ ops: [{ name: "PROPOSAL_CREATE" }] }), 1, "an older node's list, names only");
  assert.equal(C.createVersion(undefined), 1);
  assert.equal(C.createVersion({ ops: [{ name: "PROPOSAL_APPROVE", opVersion: 2 }] }), 1, "another operation's opVersion 2");
});

// Rule version 15 never takes the old form: whatever the screen is
// given, no ProposalCreate (opVersion 1) is ever signed.
const oldForm = (w) => signed(w).filter((t) => t.primaryType === "ProposalCreate");
test("a rule version 15 node whose ops list is out of date or missing: nothing is signed or sent, and Sign stays off", async () => {
  // The "nothing signed" checks, and the form each draft asks for, pin the
  // design, not safety: the screen takes the form from the ops list alone,
  // never from GET /chain's rule version. A page that took opVersion 2
  // from /chain would sign a ProposalCreate2Transfer here, which the spec
  // allows. Safety has its own line: the old form is never signed.
  // out of date: the list read before the change still names
  // PROPOSAL_CREATE at opVersion 1, so the screen asks for that form, and
  // the node refuses its draft. The screen reads the list again at once,
  // and here the node's list still lags (the next test has it give the
  // new one)
  serve({ v15: true, ops: OPS10 });
  const old = proposing(OPS10, 15);
  let main = await drawn(old.S, old.A);
  await pressIfOn(main);
  assert.deepEqual(oldForm(old.w), [], "the old form never signed");
  assert.deepEqual(signed(old.w).map((t) => t.primaryType), [], "nothing signed");
  assert.equal(submits().length, 0, "nothing sent");
  assert.ok(drafts().length > 0, "the screen asked for its draft");
  for (const d of drafts()) assert.equal(d.opVersion, undefined, "opVersion 1, the form the list names");
  assert.equal(opsReads().length, 1, "the list read again once, at the refusal");
  assert.match(textOf(main), /The chain's rules changed since this page read them, and this validator didn't give the new ones\. It asks again in a minute\./);
  assert.doesNotMatch(textOf(main), /run this change yet/, "a retired form is no form the rules run \"yet\"");
  assert.ok(signButton(main), "a Sign button");
  assert.ok(signButton(main).hasAttribute("disabled"), "Sign stays off");
  // missing: without the list the page doesn't open shared wallets at all
  // (rules.js rulesOpen): no form, no draft and no Sign
  serve({ v15: true });
  const none = proposing(null, 15);
  main = await drawn(none.S, none.A);
  await pressIfOn(main);
  assert.deepEqual(oldForm(none.w), [], "the old form never signed");
  assert.deepEqual(signed(none.w).map((t) => t.primaryType), [], "nothing signed");
  assert.equal(submits().length, 0, "nothing sent");
  assert.equal(drafts().length, 0, "no draft asked for");
  assert.equal(opsReads().length, 0, "nothing refused, so the list isn't read again");
  assert.equal(textOf(main), "Shared wallets aren't open yet. They open with a chain update.");
  assert.equal(signButton(main), undefined, "no Sign");
});

test("must fail on 0.31.7: a draft of the form an out-of-date list names is refused, the list is read again at once, and the payment is proposed at opVersion 2", async () => {
  let release;
  const node = serve({ v15: true, ops: OPS15, opsGate: new Promise((r) => { release = r; }) });
  const { S, A, w } = proposing(OPS10, 15);
  R.rulesPage(S, A);
  await settle();
  R.rulesPage(S, A);
  await settle();
  // refused, and the list asked for again: until it answers, the screen
  // says so, with no "yet", and Sign stays off
  let main = R.rulesPage(S, A).main;
  assert.equal(opsReads().length, 1, "the list asked for at the refusal");
  assert.match(textOf(main), /The chain's rules changed since this page read them\. Reading them again…/);
  assert.doesNotMatch(textOf(main), /run this change yet/);
  assert.ok(signButton(main).hasAttribute("disabled"), "Sign stays off");
  release();
  await settle();
  assert.equal(S.idv.ops, node.ops, "the list the node gave now");
  main = await drawn(S, A);
  assert.deepEqual(drafts().map((d) => d.opVersion), [undefined, 2], "the old form once, then the one the rules run");
  assert.deepEqual(drafts()[1].body, { account: SH, expiresAt: String(S.rf.form.t0 + 7 * 86400000), opType: 2305, opVersion: 1, action, creatorIndices: [] });
  assert.ok(!signButton(main).hasAttribute("disabled"), "Sign is on");
  await pressIfOn(main);
  assert.equal(S.rf.msg, null, S.rf.msg);
  assert.deepEqual(oldForm(w), [], "the old form never signed");
  assert.deepEqual(signed(w).map((t) => t.primaryType), ["ProposalCreate2Transfer"]);
  assert.equal(submits().length, 1);
  assert.equal(opsReads().length, 1, "read again once");
  assert.equal(A.went, `/shared/${SH}/proposals`);
});

test("must fail on 0.31.7: rules that retire the form between the fee shown and Sign: nothing is signed, the list is read again, and the next Sign proposes at opVersion 2", async () => {
  // the fee is drafted under rule version 10's list and node
  const node = serve({ v15: false, ops: OPS15 });
  const { S, A, w } = proposing(OPS10);
  let main = await drawn(S, A);
  assert.ok(!signButton(main).hasAttribute("disabled"), "Sign is on, for opVersion 1");
  // then the node's rules move to rule version 15
  node.v15 = true;
  S.chain = { ...S.chain, rule_version: 15 };
  await pressIfOn(main);
  assert.deepEqual(signed(w), [], "nothing signed");
  assert.equal(submits().length, 0);
  assert.equal(S.rf.msg, "The chain's rules changed since this page read them. Check the change again, then sign.");
  assert.equal(opsReads().length, 1, "the list read again at the refusal");
  assert.equal(S.idv.ops, node.ops);
  // the screen now asks for the form the rules run, and signs it
  main = await drawn(S, A);
  await pressIfOn(main);
  assert.deepEqual(oldForm(w), [], "the old form never signed");
  assert.deepEqual(signed(w).map((t) => t.primaryType), ["ProposalCreate2Transfer"]);
  assert.equal(submits().length, 1);
  assert.deepEqual(drafts().map((d) => d.opVersion), [undefined, undefined, 2, 2], "opVersion 1's fee and its refused draft, then opVersion 2's fee and its draft");
});

test("a refusal of a form the list doesn't name still says the rules don't run it yet, and reads nothing again", async () => {
  // a list that names no PROPOSAL_CREATE: the screen asks for opVersion 1,
  // which the node's rules don't run
  serve({ v15: true, ops: OPS15 });
  const { S, A } = proposing({ ...OPS10, ops: OPS10.ops.filter((o) => o.name !== "PROPOSAL_CREATE") }, 15);
  const main = await drawn(S, A);
  assert.equal(drafts()[0].opVersion, undefined);
  assert.match(textOf(main), /The chain's rules don't run this change yet\./);
  assert.equal(opsReads().length, 0);
});

test("under rule version 15 a draft in another form or of another pair never reaches the wallet", async () => {
  // the node answers with opVersion 1's type
  serve({ v15: true, lie: V1, lieVersion: 1 });
  const one = proposing(OPS15);
  await propose(one.S, one.A);
  assert.deepEqual(signed(one.w), []);
  assert.equal(submits().length, 0);
  assert.equal(one.S.rf.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
  assert.equal(one.S.rf.why, 'it is a "ProposalCreate", not a ProposalCreate2Transfer');
  // the node answers with another pair's type
  serve({ v15: true, lie: ["ProposalCreate2PolicySet", V2[1]] });
  const two = proposing(OPS15);
  await propose(two.S, two.A);
  assert.deepEqual(signed(two.w), []);
  assert.equal(two.S.rf.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
  assert.equal(two.S.rf.why, 'it is a "ProposalCreate2PolicySet", not a ProposalCreate2Transfer');
  // the node says another form than the one asked
  serve({ v15: true, lieVersion: 1 });
  const three = proposing(OPS15);
  await propose(three.S, three.A);
  assert.deepEqual(signed(three.w), []);
  assert.equal(three.S.rf.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
  assert.equal(three.S.rf.why, "it is another form of the change than the one asked");
});

test("what the wallet shows at opVersion 2, in words: the pair and the empty creators", async () => {
  serve({ v15: true });
  const { S, A } = proposing(OPS15);
  const t = await propose(S, A);
  assert.match(t, /opType …2305|opType 2305/);
  assert.match(t, /what it proposes: a payment/);
  assert.match(t, /opVersion 1 the payment's version/);
  assert.match(t, /creatorIndices empty empty for a shared wallet's proposal/);
  assert.match(t, /the shared wallet that pays: 0x5e5e/);
  assert.match(t, new RegExp(`who receives it: ${OUT}`));
});

// ---------------------------------------------------------------- the page's template is the chain's
test("the page's ProposalCreate2Transfer is chain-tx's, field for field", () => {
  const src = readFileSync(new URL("../../chain-tx/src/proposal_actions.rs", import.meta.url), "utf8").replace(/\r\n/g, "\n");
  // the create body's fields, as `structs` pushes them for every pair
  const block = /out\.push\(\(\s*create_body,\s*vec!\[([\s\S]*?)\],\s*\)\);/.exec(src);
  assert.ok(block, "structs' create body");
  const ty = (x) => {
    const t = x.trim();
    if (t === "Ty::BytesN(32)") return "bytes32";
    if (/^Ty::Uint\((\d+)\)$/.test(t)) return `uint${/\d+/.exec(t)[0]}`;
    if (t === "st(action)") return "BalanceTransferBody";
    if (/^Ty::Set\(Box::new\(Ty::Uint\(32\)\), \d+\)$/.test(t)) return "uint32[]";
    throw new Error(`a type proposal_actions.rs writes as ${t}`);
  };
  const fields = [...block[1].matchAll(/\("(\w+)", ([^\n]+?)\),\s*$/gm)].map((m) => [m[1], ty(m[2])]);
  const x = C.TX_TYPES_PAIRS.PROPOSAL_CREATE;
  assert.deepEqual(x.body, fields);
  assert.match(src, /PAIR_TRANSFER => "BalanceTransferBody"/, "the payment pair's action is BalanceTransferBody");
  assert.match(src, /_ => \(\s*"ProposalCreate2Transfer",\s*"ProposalCreate2TransferBody",/, "the payment pair's type");
  assert.equal(x.primary, "ProposalCreate2Transfer");
  assert.deepEqual(x.pair, [0x0901, 1]);
  assert.deepEqual(x.structs.BalanceTransferBody, C.TRANSFER_BODY);
  assert.match(src, /pub const CREATE_VERSION: u16 = 2;/);
  assert.equal(x.version, 2);
});
