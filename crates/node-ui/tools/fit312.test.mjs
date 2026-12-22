// Release 0.31.2: a shared wallet's rules must fit one transaction
// (assets/fit.js). The rule for changing its members and rules, and its
// recovery rule, are each met by one transaction carrying every signature
// they need; the create and change-rules screens refuse a rule whose worst
// set of members passes the signature list's limit, the chain's largest
// transaction or its work limit, naming the limit, and build nothing.
// Each case says which limit refuses it, so a change to one limit shows in
// its own case. The figures are the page's pins and the node's (GET
// /v1/ops, `fit`), the stricter of the two; tools/fit-vectors.json holds
// what the page computes, and chain-api's fit test holds chain-tx to it.
//
//   node --test crates/node-ui/tools/fit312.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
const { store } = installDom();
const FIT = await import("../assets/fit.js");
const RL = await import("../assets/rules.js");
const V = JSON.parse(readFileSync(new URL("./fit-vectors.json", import.meta.url), "utf8"));

const F = FIT.figures(null);
const fitOf = (c) => FIT.ruleFit(c.body, c.class, c.costs, F, c.op);
const named = (name) => V.cases.find((c) => c.name === name);

test("the page's figures are its pins, which chain-api's test holds the node's to", () => {
  assert.deepEqual(F, V.pins);
  assert.deepEqual(FIT.PINS, V.pins);
});

test("the higher work limit needs the exact figure from the node", () => {
  const maxTxWork = V.rule18MaxTxWork;
  assert.equal(FIT.figures({ maxTxWork }).maxTxWork, maxTxWork);
  for (const other of [maxTxWork - 1, maxTxWork + 1, String(maxTxWork), null, undefined]) {
    assert.equal(FIT.figures({ maxTxWork: other }).maxTxWork, V.pins.maxTxWork);
  }
  assert.equal(FIT.figures({ maxTxWork: 5_900_000 }).maxTxWork, 5_900_000);
});

test("each vector: what the page computes, which chain-tx gives too (bytes and step 9's bound)", () => {
  for (const c of V.cases) {
    const fit = fitOf(c);
    assert.deepEqual(
      { unsigned: FIT.unsignedBytes(c.body), bytes: fit.bytes, step9: fit.step9, members: fit.members, work: fit.work, signatures: fit.signatures, over: fit.over },
      { unsigned: c.unsigned, bytes: c.bytes, step9: c.step9, members: c.members, work: c.work, signatures: c.signatures, over: c.over },
      c.name,
    );
    assert.equal(c.keys.length, c.signatures, `${c.name}: the worst list chain-api builds`);
  }
});

test("an ordinary 2 of 3 fits", () => {
  const c = named("an ordinary 2 of 3");
  assert.deepEqual(fitOf(c).over, []);
  assert.equal(c.limit, null);
});

test("8 members with 2 keys each, all required: 16 signatures, the most one transaction carries, so it fits", () => {
  const fit = fitOf(named("8 members with 2 keys each, all required: the edge that fits"));
  assert.equal(fit.signatures, Math.min(F.maxSignatures, 1 + F.maxCosigners));
  assert.deepEqual(fit.over, []);
});

test("refused on signatures: the same 8 and one plain member, all required, 17", () => {
  const c = named("the same 8 and one plain member, all required");
  const fit = fitOf(c);
  assert.equal(fit.signatures, 17);
  assert.deepEqual(fit.over, ["signatures"]);
  assert.equal(c.limit, "signatures");
});

test("refused on bytes: the same 8 with passkeys, and 16 passkey members all required", () => {
  for (const name of ["the same 8 with passkeys", "16 passkey members, all required"]) {
    const c = named(name);
    const fit = fitOf(c);
    assert.equal(fit.signatures, 16, name);
    assert.ok(fit.bytes > F.maxTxBytes, name);
    assert.deepEqual(fit.over, ["bytes"], `${name}: bytes alone`);
    assert.equal(c.limit, "bytes");
  }
});

test("a node's figures make the guard stricter, never looser", () => {
  const c = named("16 plain members, all required");
  assert.deepEqual(fitOf(c).over, [], "it fits by the page's figures");
  // a lower work limit from the node: refused on work
  const low = FIT.figures({ maxTxWork: 3_000_000 });
  assert.equal(low.maxTxWork, 3_000_000);
  assert.deepEqual(FIT.ruleFit(c.body, c.class, c.costs, low, c.op).over, ["work"]);
  // a node that serves room for more co-signers, a bigger transaction, more
  // work and cheaper signatures changes nothing
  const loose = FIT.figures({ maxCosigners: 40, maxSignatures: 64, maxTxBytes: 65_536, maxTxWork: 60_000_000, sigWork: { 1: 1, 5: 1, 6: 1 }, cosigner: 0, subset: 0, base: { POLICY_SET: 0, RECOVERY_START: 0 }, stateRuPerByte: 1, policyReadMax: 0 });
  assert.deepEqual(loose, F);
  const nine = named("the same 8 and one plain member, all required");
  assert.deepEqual(FIT.ruleFit(nine.body, nine.class, nine.costs, loose, nine.op).over, ["signatures"]);
  // malformed figures are the page's
  assert.deepEqual(FIT.figures({ maxTxWork: "1", maxTxBytes: -5, sigWork: null, base: "x", subset: 1.5 }), F);
});

test("each limit's words name what to change", () => {
  const nine = named("the same 8 and one plain member, all required");
  const p = named("the same 8 with passkeys");
  const r = FIT.policyFit(nine.body, nine.costs, null);
  assert.deepEqual(r.refusals, ["Changing the members and rules can need 17 signatures, and one transaction carries at most 16. Choose fewer required members."]);
  assert.deepEqual(FIT.policyFit(p.body, p.costs, null).refusals, ["Changing the members and rules can need more signatures than fit in one transaction. Choose fewer required members, or members whose wallets sign with one Ethereum key."]);
  const plain = named("16 plain members, all required");
  assert.deepEqual(FIT.policyFit(plain.body, [], { maxTxWork: 3_000_000 }).refusals, ["Changing the members and rules can need more checking than one transaction may take. Choose fewer members, or fewer required members. That limit is this validator's own figure, stricter than this app's."]);
  // a node's limit that refuses what the page's own takes is named as the node's
  const two = named("an ordinary 2 of 3");
  assert.deepEqual(FIT.policyFit(two.body, [], { maxCosigners: 0 }).refusals, ["Changing the members and rules can need 2 signatures, and one transaction carries at most 1. Choose fewer required members. That limit is this validator's own figure, stricter than this app's."]);
  // a recovery rule is checked as a recovery
  const rec = named("a recovery person alone");
  assert.deepEqual(FIT.policyFit(rec.body, [], null), { ok: true, refusals: [], close: false });
});

test("the work counts every member's wallet record read, as step 9 does (16 plain members: the chain's 3,841,572)", () => {
  const c = named("16 plain members, all required");
  const fit = fitOf(c);
  assert.equal(fit.members, 16 * F.absent);
  assert.equal(fit.work, 3_841_572);
  const nest = named("a nested rule: any 2 of (both a and b), (c or d) and e, c with 2 keys");
  const n = fitOf(nest);
  assert.equal(n.signatures, 4, "AT_LEAST 2 of [ALL(a, b), ANY(c, d), e], c's 2 keys: the worst is 2 + 2");
  assert.equal(n.members, 4 * F.absent + F.memberRecordReadMax, "c's record at its bound, the rest absent");
});

test("a shared wallet's recovery sets new rules, so it is guarded too", async () => {
  const sent = serve();
  const members = [A1, B1, C1].map((address, index) => ({ index, address, kind: 1 }));
  const tree = { op: "atLeast", k: 2, of: [0, 1, 2].map((member) => ({ op: "member", member })) };
  const policy = { members: [...members, { index: 3, address: "0x4b1d0000000000000000000000000000000077c3", kind: 1 }], rules: [{ class: "money", tree }, { class: "policy", tree }, { class: "recovery", tree: { op: "member", member: 3 } }], recovery: true };
  const acct = { account: SH, kind: "shared", policy, balance: { available: "0" }, pending: null, seq: "0" };
  const S = screenAt(`/shared/${SH}/recovery`, { maxTxWork: 400_000 }, { shared: { [SH]: acct }, wallets: {} });
  // the recovery person signs a recovery
  const person = "0x4b1d0000000000000000000000000000000077c3";
  Object.assign(S.rf, { wallet: wallet(person), account: person });
  const A = actions();
  RL.rulesPage(S, A);
  await settle();
  RL.rulesPage(S, A);
  await settle();
  const t = textOf(RL.rulesPage(S, A).main);
  assert.ok(t.includes(WORK), t);
  assert.equal(drafts(sent).length, 0, "no RECOVERY_START drafted");
  assert.ok(!signable(S, A));
  // the same recovery with the chain's figures is drafted
  const sent2 = serve();
  const S2 = screenAt(`/shared/${SH}/recovery`, null, { shared: { [SH]: acct }, wallets: {} });
  Object.assign(S2.rf, { wallet: wallet(person), account: person });
  RL.rulesPage(S2, A);
  await settle();
  RL.rulesPage(S2, A);
  await settle();
  assert.ok(drafts(sent2).some(([, b]) => b.opType === "RECOVERY_START"), "drafted where it fits");
});

test("a rule close to a limit says a member's own rules added later could take it over", () => {
  assert.equal(FIT.policyFit(named("an ordinary 2 of 3").body, [], null).close, false);
  assert.equal(FIT.policyFit(named("16 plain members, all required").body, [], null).close, true);
});

// ---------------------------------------------------------------- the screens
const NET = "0x" + "4e".repeat(32);
const A1 = "0x7a3f00000000000000000000000000000000c91e";
const B1 = "0x5eed00000000000000000000000000000000a1b2";
const C1 = "0x3c9e0000000000000000000000000000000071d4";
const SH = "0x" + "5e".repeat(32);
const P = "0x" + "a1c4".repeat(16);
const NOW = 1797000000000;
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };
function serve() {
  const sent = [];
  globalThis.fetch = async (path, o = {}) => {
    sent.push([path, o.body ? JSON.parse(o.body) : null]);
    const ok = (data) => ({ ok: true, status: 200, json: async () => ({ read: {}, data }) });
    const no = { ok: false, status: 404, json: async () => ({ read: {}, error: { code: "not_found", message: "not found" } }) };
    const noRules = { ok: false, status: 404, json: async () => ({ read: {}, error: { code: "no_rules", message: "no rules" } }) };
    let m;
    if ((m = /^\/api\/v1\/chain\/id\/policy\/wallet\/(0x[0-9a-f]{40})\?at=head$/.exec(path))) return ok({ wallet: m[1], proven: true, boundTo: null });
    if (/^\/api\/v1\/chain\/id\/wallets\/0x[0-9a-f]{40}\?at=head$/.test(path)) return noRules;
    if (path === `/api/v1/chain/id/identities/by-wallet/${A1}?at=head`) return ok({ principalId: P, handle: "sample_holder", wallets: [A1] });
    if (path === "/api/v1/chain/id/draft") return { ok: false, status: 503, json: async () => ({ read: {}, error: { code: "unavailable", message: "later" } }) };
    return no;
  };
  return sent;
}
function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method }) => { w.calls.push(method); return method === "eth_requestAccounts" ? [w.account] : "0x" + "ab".repeat(65); } };
  w.info = { name: "MetaMask", uuid: "MetaMask" };
  return w;
}
const CHAIN = { state: "live", network_id: NET, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true } };
const ops = (fit) => ({ ruleVersion: 10, currencyAsset: "0x" + "80".repeat(32), ops: ["BALANCE_TRANSFER", "POLICY_SET", "POLICY_CANCEL", "RECOVERY_START", "SHARED_CREATE"].map((name) => ({ name })), ...(fit ? { fit } : {}) });
const actions = () => ({ went: null, rerender() {}, go(p) { this.went = p; }, flash() {} });
function screenAt(path, fit, rv = { shared: {}, wallets: {} }) {
  store.clear();
  const S = { path, session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: A1 }, now: () => NOW / 1000, idv: { ops: ops(fit), tx: {} }, rulesPreMs: 0, rv };
  S.rf = { wallet: wallet(A1), account: A1, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, path };
  return S;
}
function type(S, A, i, text) {
  const input = all(RL.rulesPage(S, A).main, "input").find((x) => x.getAttribute("aria-label") === `Member ${i + 1}`);
  for (const f of input.listeners.input) f({ target: { value: text } });
}
const drafts = (sent) => sent.filter(([p]) => p === "/api/v1/chain/id/draft");
const signable = (S, A) => all(RL.rulesPage(S, A).main, "button").some((b) => /^Sign with/.test(textOf(b).trim()) && !b.hasAttribute("disabled"));
const WORK = "Changing the members and rules can need more checking than one transaction may take. Choose fewer members, or fewer required members. That limit is this validator's own figure, stricter than this app's.";

async function create(fit) {
  const sent = serve();
  const S = screenAt("/shared/create", fit);
  const A = actions();
  RL.rulesPage(S, A);
  await settle();
  type(S, A, 1, B1);
  type(S, A, 2, C1);
  RL.rulesPage(S, A);
  await settle();
  RL.rulesPage(S, A);
  await settle();
  return { sent, S, A, t: textOf(RL.rulesPage(S, A).main) };
}

test("create: a 2 of 3 that fits is drafted as before, with no refusal", async () => {
  const { sent, t } = await create(null);
  assert.ok(!t.includes(WORK));
  assert.ok(drafts(sent).length > 0, "the shared wallet is drafted");
});

test("create: a rule the node's figures say can't be met is refused in words, and nothing is drafted or offered", async () => {
  // 2 of 3 needs 508,588 of step 9's work; a node whose limit is lower
  const { sent, S, A, t } = await create({ maxTxWork: 400_000 });
  assert.ok(t.includes(WORK), t);
  assert.equal(drafts(sent).length, 0, "no SHARED_CREATE drafted");
  assert.ok(!signable(S, A), "nothing offered to sign");
});

test("change the rules: the same guard, from the shared wallet's own rules", async () => {
  const sent = serve();
  const members = [A1, B1, C1].map((address, index) => ({ index, address, kind: 1 }));
  const tree = { op: "atLeast", k: 2, of: [0, 1, 2].map((member) => ({ op: "member", member })) };
  const policy = { members, rules: [{ class: "money", tree }, { class: "policy", tree }], recovery: false };
  const acct = { account: SH, kind: "shared", policy, balance: { available: "0" }, pending: null, seq: "0" };
  const S = screenAt(`/shared/${SH}/rules`, { maxTxWork: 400_000 }, { shared: { [SH]: acct }, wallets: {} });
  const A = actions();
  RL.rulesPage(S, A);
  await settle();
  RL.rulesPage(S, A);
  await settle();
  const t = textOf(RL.rulesPage(S, A).main);
  assert.ok(t.includes(WORK), t);
  assert.equal(drafts(sent).length, 0);
  assert.ok(!signable(S, A));
});
