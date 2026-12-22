// Release 0.31.2: a shared wallet's spending preset, "Members approve over
// time; payments wait N days before they go" (rules.js). Where the chain
// runs proposals (rule version 10) the create and change-rules screens
// offer it beside members signing together: it sets a proposal-mode MONEY
// rule, the members' approvals and one DELAY of N days, under ALL. The
// screen says the whole rule in words, and that for now only wallets that
// sign with one Ethereum key can approve. tools/preset-vectors.json holds
// its bodies, which chain-api's preset test holds to chain-tx's
// Policy::check; here the page's node codes are read from chain-tx's own
// source.
//
//   node --test crates/node-ui/tools/preset312.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
const { store } = installDom();
const RL = await import("../assets/rules.js");
const CO = await import("../assets/cosign.js");
const V = JSON.parse(readFileSync(new URL("./preset-vectors.json", import.meta.url), "utf8"));
const SHARED_RS = readFileSync(new URL("../../chain-tx/src/shared.rs", import.meta.url), "utf8");

test("the page's DELAY is chain-tx's: op 6, a 4-byte argument of hours", () => {
  assert.match(SHARED_RS, /pub const DELAY: u8 = 6;/);
  assert.match(SHARED_RS, /DELAY => 4,/);
  assert.match(SHARED_RS, /DELAY: true this many hours after the proposal was queued/);
  assert.equal(RL.OP_DELAY, 6);
});

test("each vector is what policyBody builds now: approvals and the wait, under ALL", () => {
  for (const c of V.cases) {
    assert.deepEqual(RL.policyBody(c.members, c.r, c.person), c.body, c.name);
    const money = c.body.nodes.filter((x) => x.class === 1);
    const top = money[money.length - 1], wait = money[money.length - 2];
    assert.deepEqual([top.op, top.inputs], [2, [money.length - 3, money.length - 2]], `${c.name}: ALL of the approvals and the wait`);
    assert.deepEqual([wait.op, wait.inputs, parseInt(wait.arg.slice(2), 16)], [6, [], c.r.wait], `${c.name}: the wait in hours`);
    // the other rules are as ever: no wait
    assert.ok(c.body.nodes.filter((x) => x.class !== 1).every((x) => x.op !== 6), c.name);
  }
  // with no wait, the spending rule is a plain threshold, as before
  const plain = RL.policyBody(V.cases[0].members, { money: 2, policy: 2, recovery: null }, null);
  assert.ok(plain.nodes.every((x) => x.op !== 6));
});

test("the rule in words: who approves, the wait, then it goes", () => {
  const names = () => null;
  for (const [c, want] of [
    [V.cases[0], /^Any 2 of 0x7a3f…c91e, 0x5eed…a1b2 and 0x3c9e…71d4 approve a payment; after a wait of 2 days, anyone can send it before the proposal closes$/],
    [V.cases[1], /^All of 0x7a3f…c91e, 0x5eed…a1b2 and 0x3c9e…71d4 approve a payment; after a wait of 7 days, anyone can send it before the proposal closes$/],
    [V.cases[2], /^0x7a3f…c91e approves a payment; after a wait of a day, anyone can send it before the proposal closes$/],
    [V.cases[3], /^Any one of 0x7a3f…c91e or 0x5eed…a1b2 approves a payment; after a wait of 14 days, anyone can send it before the proposal closes$/],
  ]) {
    const P = RL.policyFromBody(c.body);
    const money = P.rules.find((r) => r.class === "money");
    const w = CO.ruleWords(money.tree, P.members, names);
    assert.match(w.charAt(0).toUpperCase() + w.slice(1), want, c.name);
  }
  assert.equal(CO.waitWords(36), "36 hours");
  // a wait alone, as another rule shape would show it
  assert.equal(CO.ruleWords({ op: "delay", hours: 48 }, [], names), "a wait of 2 days");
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
  globalThis.__sent = sent;
  return sent;
}
function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method }) => { w.calls.push(method); return method === "eth_requestAccounts" ? [w.account] : "0x" + "ab".repeat(65); } };
  w.info = { name: "MetaMask", uuid: "MetaMask" };
  return w;
}
const CHAIN = { state: "live", network_id: NET, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true } };
const OPS9 = ["BALANCE_TRANSFER", "POLICY_SET", "POLICY_CANCEL", "RECOVERY_START", "SHARED_CREATE"];
const ops = (proposals) => ({ ruleVersion: proposals ? 10 : 9, currencyAsset: "0x" + "80".repeat(32), ops: [...OPS9, ...(proposals ? ["PROPOSAL_CREATE", "PROPOSAL_APPROVE", "PROPOSAL_EXECUTE"] : [])].map((name) => ({ name })) });
const actions = () => ({ went: null, rerender() {}, go(p) { this.went = p; }, flash() {} });
function screenAt(path, proposals, rv = { shared: {}, wallets: {} }) {
  store.clear();
  const S = { path, session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: A1 }, now: () => NOW / 1000, idv: { ops: ops(proposals), tx: {} }, rulesPreMs: 0, rv };
  S.rf = { wallet: wallet(A1), account: A1, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, path };
  return S;
}
function type(S, A, label, text) {
  const input = all(RL.rulesPage(S, A).main, "input").find((x) => x.getAttribute("aria-label") === label);
  for (const f of input.listeners.input) f({ target: { value: text } });
}
function press(S, A, words) {
  const b = all(RL.rulesPage(S, A).main, "button").find((x) => textOf(x).trim() === words);
  assert.ok(b, `a button "${words}"`);
  b.listeners.click[0]({});
}
const drafts = (sent) => sent.filter(([p]) => p === "/api/v1/chain/id/draft").map(([, b]) => b);
const FOR_NOW = "For now, only members whose wallets sign with one Ethereum key, in a wallet app, can approve.";
const TAIL = "anyone can send it before the proposal closes";

async function created(proposals, choose) {
  const sent = serve();
  const S = screenAt("/shared/create", proposals);
  const A = actions();
  RL.rulesPage(S, A);
  await settle();
  type(S, A, "Member 2", B1);
  type(S, A, "Member 3", C1);
  RL.rulesPage(S, A);
  await settle();
  if (choose) await choose(S, A);
  RL.rulesPage(S, A);
  await settle();
  Object.assign(sent, { S, A });
  return { sent, S, A, t: textOf(RL.rulesPage(S, A).main) };
}

test("before proposals (rule version 9) there is no choice: members sign together, as before", async () => {
  const { sent, t } = await created(false);
  assert.ok(!t.includes("How payments go"));
  const d = drafts(sent);
  assert.ok(d.length > 0 && d.every((b) => b.body.nodes.every((x) => x.op !== 6)));
});

test("the preset: the whole rule in words, the words for now, and the body with the wait", async () => {
  const { sent, t } = await created(true, async (S, A) => {
    press(S, A, "Members approve over time");
    await settle();
  });
  assert.ok(t.includes("How payments go"), t);
  assert.ok(t.includes("Any 2 of 0x7a3f…c91e (this validator), 0x5eed…a1b2 and 0x3c9e…71d4 approve a payment; after a wait of 2 days, anyone can send it before the proposal closes."), t);
  assert.ok(t.includes(FOR_NOW), t);
  // who starts and sends (anyone), what the wait is for and who cancels,
  // that both must finish before it closes, and what it can't sign
  assert.ok(t.includes("Once enough have approved, anyone can start its wait; when the wait is over, anyone can send it."), t);
  assert.ok(t.includes("During the wait, any 2 of 0x7a3f…c91e (this validator), 0x5eed…a1b2 and 0x3c9e…71d4 can cancel it."), t);
  assert.ok(t.includes(RL.BOTH_BEFORE_CLOSE) && t.includes(RL.NO_AWARDS), t);
  assert.ok(t.includes("A member who later adds signing rules to its own wallet can no longer approve."), t);
  const d = drafts(sent);
  assert.ok(d.length > 0, "drafted");
  const body = d[d.length - 1].body;
  assert.equal(d[d.length - 1].opType, "SHARED_CREATE");
  assert.deepEqual(body, RL.policyBody([A1, B1, C1], { money: 2, policy: 2, recovery: null, wait: 48 }, null));
});

test("the wait: a number of days from 1 to 14, else nothing more is drafted", async () => {
  for (const [days, ok] of [["7", true], ["14", true], ["0", false], ["15", false], ["2.5", false]]) {
    let before = 0;
    const { sent, t } = await created(true, async (S, A) => {
      press(S, A, "Members approve over time");
      RL.rulesPage(S, A);
      await settle();
      before = drafts(globalThis.__sent).length;
      type(S, A, "Payments wait: days", days);
      await settle();
    });
    const d = drafts(sent);
    if (ok) {
      assert.ok(t.includes(`after a wait of ${days} days, ${TAIL}`), days);
      assert.equal(parseInt(d[d.length - 1].body.nodes.find((x) => x.op === 6).arg.slice(2), 16), Number(days) * 24, days);
    } else {
      assert.ok(t.includes("A whole number of days, 1 to 14."), days);
      assert.equal(d.length, before, `${days}: nothing drafted after it`);
      assert.ok(!all(RL.rulesPage(sent.S, sent.A).main, "button").some((b) => /^Sign with/.test(textOf(b).trim()) && !b.hasAttribute("disabled")), `${days}: nothing to sign`);
    }
  }
});

test("change the rules of a wallet that pays by proposal: the form starts with its approvals and its wait", async () => {
  const sent = serve();
  const members = [A1, B1, C1].map((address, index) => ({ index, address, kind: 1 }));
  const k2 = { op: "atLeast", k: 2, of: [0, 1, 2].map((member) => ({ op: "member", member })) };
  const money = { op: "all", of: [k2, { op: "delay", hours: 72 }] };
  const policy = { members, rules: [{ class: "money", tree: money, direct: false }, { class: "policy", tree: k2 }], recovery: false };
  const acct = { account: SH, kind: "shared", policy, balance: { available: "0" }, pending: null, seq: "0" };
  const S = screenAt(`/shared/${SH}/rules`, true, { shared: { [SH]: acct }, wallets: {} });
  const A = actions();
  RL.rulesPage(S, A);
  await settle();
  RL.rulesPage(S, A);
  await settle();
  const t = textOf(RL.rulesPage(S, A).main);
  assert.ok(t.includes(`after a wait of 3 days, ${TAIL}`), t);
  assert.equal(S.rf.form.overTime, true);
  assert.equal(S.rf.form.waitDays, 3);
  const d = drafts(sent);
  assert.ok(d.length > 0);
  assert.deepEqual(d[d.length - 1].body, RL.policyBody([A1, B1, C1], { money: 2, policy: 2, recovery: null, wait: 72 }, null));
});

// ---------------------------------------------------------------- the longest wait
test("the longest wait: 14 days, and a week under a proposal's longest window", () => {
  const at = (maxProposalMs) => RL.waitDaysMax({ idv: { ops: { maxProposalMs } } });
  assert.equal(at(String(30 * 86_400_000)), 14);
  assert.equal(at(String(10 * 86_400_000)), 3);
  assert.equal(at(undefined), 14, "the page's own with no figure");
  assert.equal(at(String(5 * 86_400_000)), 0, "no room at all: no wait is offered");
});

// A shared wallet whose spending rule is any 2 of 3, then `hours`, or
// another `money` tree; its rules any 2 of 3.
function walletWith(money, proposals = true, fit = null) {
  const members = [A1, B1, C1].map((address, index) => ({ index, address, kind: 1 }));
  const k2 = { op: "atLeast", k: 2, of: [0, 1, 2].map((member) => ({ op: "member", member })) };
  const policy = { members, rules: [{ class: "money", tree: money(k2), direct: false }, { class: "policy", tree: k2 }], recovery: false };
  const acct = { account: SH, kind: "shared", policy, balance: { available: "0" }, pending: null, seq: "0" };
  const S = screenAt(`/shared/${SH}/rules`, proposals, { shared: { [SH]: acct }, wallets: {} });
  if (fit) S.idv.ops.fit = fit;
  return S;
}
const waitOf = (hours) => (k2) => ({ op: "all", of: [k2, { op: "delay", hours }] });
async function opened(S) {
  const A = actions();
  RL.rulesPage(S, A);
  await settle();
  RL.rulesPage(S, A);
  await settle();
  return { A, t: textOf(RL.rulesPage(S, A).main) };
}
const lastBody = () => { const d = drafts(globalThis.__sent); return d.length ? d[d.length - 1].body : null; };
const delayOf = (b) => { const n = b && b.nodes.find((x) => x.op === 6); return n ? parseInt(n.arg.slice(2), 16) : null; };

test("proposals that close within 8 days leave no wait to offer: no choice, never a range of 1 to 0", async () => {
  const short = String(5 * 86_400_000);
  const sent = serve();
  const S = screenAt("/shared/create", true);
  S.idv.ops.maxProposalMs = short;
  const A = actions();
  RL.rulesPage(S, A);
  await settle();
  type(S, A, "Member 2", B1);
  type(S, A, "Member 3", C1);
  RL.rulesPage(S, A);
  await settle();
  RL.rulesPage(S, A);
  await settle();
  const t = textOf(RL.rulesPage(S, A).main);
  assert.ok(!t.includes("How payments go") && !t.includes("Members approve over time"), t);
  assert.ok(!t.includes("1 to 0"), t);
  const d = drafts(sent);
  assert.ok(d.length > 0 && d.every((b) => b.body.nodes.every((x) => x.op !== 6)), "members sign together");
  // a wallet that has a wait keeps it, and says why it can't be set here
  serve();
  const W = walletWith(waitOf(72));
  W.idv.ops.maxProposalMs = short;
  const { t: t2 } = await opened(W);
  assert.ok(!t2.includes("How payments go"), t2);
  assert.ok(t2.includes("Payments wait 3 days now. Proposals on this validator close too soon for a wait to be set here, so this screen keeps that as it is."), t2);
  assert.equal(delayOf(lastBody()), 72);
});

test("a wait that isn't whole days is kept as it is, never dropped", async () => {
  serve();
  const { t } = await opened(walletWith(waitOf(36)));
  assert.ok(t.includes("Payments wait 36 hours now. That stays as it is unless you set whole days above."), t);
  assert.equal(delayOf(lastBody()), 36, "the change keeps the 36-hour wait");
});

test("where this validator runs no proposals, a wallet's wait is kept as it is, never dropped", async () => {
  serve();
  const { t } = await opened(walletWith(waitOf(72), false));
  assert.ok(!t.includes("How payments go"), "no choice offered");
  assert.ok(t.includes("Payments wait 3 days now. This validator doesn't run proposals, so this screen keeps that as it is."), t);
  assert.equal(delayOf(lastBody()), 72);
});

test("a wait longer than the form offers is kept, with what it means", async () => {
  serve();
  const { t } = await opened(walletWith(waitOf(30 * 24)));
  assert.ok(t.includes("Payments wait 30 days now. That stays as it is unless you set whole days above. A wait this long can leave no time to send a payment before its proposal closes."), t);
  assert.equal(delayOf(lastBody()), 720);
});

test("a time or weight condition the form can't keep: no change of the rules at all", async () => {
  serve();
  const after = (k2) => ({ op: "all", of: [k2, { op: "after", ms: "1900000000000" }] });
  const { A, t } = await opened(walletWith(after));
  assert.ok(t.includes("This shared wallet's spending rule has a time or weight condition this screen can't keep. So it doesn't change these rules: the rules stay as they are."), t);
  assert.equal(lastBody(), null, "nothing drafted");
  const S = walletWith(after);
  assert.ok(!all(RL.rulesPage(S, A).main, "button").some((b) => /^Sign with/.test(textOf(b).trim()) && !b.hasAttribute("disabled")));
});

test("no proposals on this node: choosing over time can't put a wait in", async () => {
  serve();
  const S = screenAt("/shared/create", false);
  const A = actions();
  RL.rulesPage(S, A);
  await settle();
  type(S, A, "Member 2", B1);
  type(S, A, "Member 3", C1);
  S.rf.form.overTime = true;
  S.rf.form.waitDays = 3;
  RL.rulesPage(S, A);
  await settle();
  RL.rulesPage(S, A);
  await settle();
  const b = lastBody();
  assert.ok(b, "drafted as members signing together");
  assert.equal(delayOf(b), null);
});

test("a change that adds a wait says changes to a rule with a wait take the chain's delay, not that it is looser", () => {
  const body = RL.policyBody([A1, B1, C1], { money: 2, policy: 2, recovery: null, wait: 48 }, null);
  const d = { typedData: { message: { body } }, effect: { kind: "policy_set", first: false, atOnce: false, delayMs: 172_800_000, appliesAtMs: 1_797_172_800_000 } };
  const lines = CO.effectLines(d, {});
  assert.ok(lines.some((x) => x.startsWith("Changes to a rule with a wait take 2 days")), lines.join(" | "));
  assert.ok(!lines.some((x) => /looser/.test(x)));
  const plain = RL.policyBody([A1, B1, C1], { money: 2, policy: 2, recovery: null }, null);
  assert.ok(CO.effectLines({ ...d, typedData: { message: { body: plain } } }, {}).some((x) => /looser/.test(x)), "a plain change still reads as looser");
});


// The propose screen of a wallet whose payments wait `hours`.
async function propose(hours) {
  serve();
  const members = [A1, B1, C1].map((address, index) => ({ index, address, kind: 1 }));
  const k2 = { op: "atLeast", k: 2, of: [0, 1, 2].map((member) => ({ op: "member", member })) };
  const policy = { members, rules: [{ class: "money", tree: waitOf(hours)(k2), direct: false }, { class: "policy", tree: k2 }], recovery: false };
  const acct = { account: SH, kind: "shared", policy, balance: { available: "0" }, pending: null, seq: "0" };
  const S = screenAt(`/shared/${SH}/propose`, true, { shared: { [SH]: acct }, wallets: {} });
  S.idv.ops.maxProposalMs = String(30 * 86_400_000);
  const A = actions();
  RL.rulesPage(S, A);
  await settle();
  const main = RL.rulesPage(S, A).main;
  const chips = all(main, "button").map((b) => textOf(b).trim()).filter((x) => /^\d+ days?$/.test(x));
  const on = all(main, "button").filter((b) => b.getAttribute("aria-pressed") === "true").map((b) => textOf(b).trim()).filter((x) => /^\d+ days?$/.test(x));
  return { chips, on, t: textOf(main) };
}

test("propose: only windows the approvals and the wait both fit in, the default one of them", async () => {
  const two = await propose(48);
  assert.deepEqual(two.chips, ["7 days", "14 days", "30 days"], "a 2-day wait and a day to approve: more than 3 days");
  assert.deepEqual(two.on, ["7 days"]);
  const fortnight = await propose(336);
  assert.deepEqual(fortnight.chips, ["30 days"]);
  assert.deepEqual(fortnight.on, ["30 days"]);
  const month = await propose(720);
  assert.deepEqual(month.chips, []);
  assert.ok(month.t.includes("This shared wallet's payments wait 30 days, so no proposal can stay open long enough for the approvals and the wait. Change its spending rule to pay from it."), month.t);
});
