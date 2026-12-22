// The waves and decisions family on the Transactions page (assets/settle.js,
// the hooks txfamilies.js lists): the node reads it needs, the entry to the
// Waves screen while a result is due, one item for Waiting for you per due
// result this computer's wallet can settle now (the screen's own lane and
// hold rules), each with its own address, and the decisions' record
// sentences, moved out of records.js. Every id and figure is made up.
//
//   node --test crates/node-ui/tools/settlefamily313.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/\s+/g, " ").replace(/ ([,.;])/g, "$1");
const { store } = installDom();
const L = await import("../assets/lib.js");
const W = await import("../assets/settle.js");
const T = await import("../assets/transactions.js");
const F = await import("../assets/txfamilies.js");
const WT = await import("../assets/waiting.js");
const R = await import("../assets/records.js");

const src = (f) => readFileSync(new URL(f, import.meta.url), "utf8");
const NOW = Math.floor(Date.now() / 1000) * 1000;
const ME = "0x7a3f00000000000000000000000000000000c91e";
const OTHER = "0x5eed00000000000000000000000000000000a1b2";
// D1 and D2 share a lane; D3 is on another (settle.js laneOf)
const D1 = "0x" + "d1".repeat(32), D2 = "0x" + "d2".repeat(32), D3 = "0x" + "d3".repeat(32);
const WV1 = "0x" + "e1".repeat(32);
const OPS = { ops: [{ name: "SETTLEMENT_REQUEST" }, { name: "BALANCE_TRANSFER" }] };
const CHAIN = { state: "live", rule_version: 9, network_id: "0x" + "4e".repeat(32), currency: { symbol: "$fake6529" } };
const row = (id, o = {}) => ({ decisionId: id, due: true, occurrence: 3, resultTime: NOW - 3600000, activeEntries: o.entries ?? 0, count: null, maxEntriesPerRequest: o.fit === undefined ? 27 : o.fit });
const dueAnswer = (rows) => ({ read: {}, data: { at: NOW, count: rows.length, decisions: rows } });
const state = (o = {}) => ({ path: "/transactions", session: { admin: true, mode: "node" }, chain: CHAIN, chainMe: { wallet: ME }, idv: { ops: OPS, tx: {} }, now: () => NOW / 1000, ...o });
const reads = (rows, more = {}) => ({ "waves.due": dueAnswer(rows), ...more });
const fresh = () => store.clear();

// ---------------------------------------------------------------- reads
test("its reads: the due list while the chain runs SETTLEMENT_REQUEST, then the numbers that name each due decision and its wave", () => {
  fresh();
  assert.deepEqual(W.txReads(state({ idv: { ops: { ops: [] }, tx: {} } })), [], "a chain that doesn't run it: nothing");
  assert.deepEqual(W.txReads(state({ idv: {} })), [], "ops unread: nothing");
  assert.deepEqual(W.txReads(state()), [{ key: "waves.due", url: "/api/v1/chain/id/decisions/due?at=head" }]);
  // the due list names two decisions of one wave: each decision once, the wave once
  const S = state({ txReads: reads([row(D1), row(D3)], {
    [`waves.decision.${D1}`]: { data: { decisionId: D1, number: 12, waveId: WV1 } },
    [`waves.decision.${D3}`]: { data: { decisionId: D3, number: 13, waveId: WV1 } },
  }) });
  const xs = W.txReads(S);
  assert.deepEqual(xs.map((x) => x.key), ["waves.due", `waves.decision.${D1}`, `waves.wave.${WV1}`, `waves.decision.${D3}`]);
  assert.ok(xs.every((x) => /^[a-z][a-z0-9]*(\.[A-Za-z0-9_-]+)+$/.test(x.key) && x.url.startsWith("/api/v1/chain/id/") && x.url.endsWith("?at=head") && (x.every === undefined || x.every >= 60000)));
  assert.equal(new Set(xs.map((x) => x.key)).size, xs.length, "no key twice");
  // a long list: the first NAMED decisions are named, each once; on
  // Waiting for you, past them, one item for the rest, to the screen
  const many = Array.from({ length: W.NAMED + 3 }, (_, i) => row("0x" + (0xa0 + i).toString(16).repeat(32)));
  const long = W.txReads(state({ txReads: reads([many[0], ...many]) }));
  assert.deepEqual(long.map((x) => x.key), ["waves.due", ...many.slice(0, W.NAMED).map((r) => `waves.decision.${r.decisionId}`)]);
  const waiting = (n) => { const S2 = state({ txReads: reads(many.slice(0, n)) }); return W.txWaiting(S2, T.familyReadsOf(S2, W, T.readPlan(S2))); };
  assert.deepEqual(waiting(W.NAMED).map((x) => x.route), many.slice(0, W.NAMED).map((r) => `/waves/${r.decisionId}/settle`));
  assert.deepEqual(waiting(W.NAMED + 1).at(-1), { key: "settle.more", count: 1, words: "1 more result is ready to settle.", route: "/waves" });
  const at13 = waiting(W.NAMED + 3);
  assert.deepEqual(at13.at(-1), { key: "settle.more", count: 3, words: "3 more results are ready to settle.", route: "/waves" });
  assert.deepEqual(at13.slice(0, -1).map((x) => x.route), many.slice(0, W.NAMED).map((r) => `/waves/${r.decisionId}/settle`));
  // the rest counts only what this wallet can settle now: one sent past
  // the tenth, waiting for its block, isn't counted
  const S3 = state({ txReads: reads(many) });
  W.st(S3).flows[W.rowKey(many.at(-1))] = { phase: "waiting", req: 1, hold: null };
  assert.deepEqual(W.txWaiting(S3, T.familyReadsOf(S3, W, T.readPlan(S3))).at(-1), { key: "settle.more", count: 2, words: "2 more results are ready to settle.", route: "/waves" });
  // the page's plan: no clash with any family, and the due list read once
  const plan = T.readPlan(S);
  assert.deepEqual(plan.clashes, []);
  assert.equal(plan.reads.filter((r) => r.url === "/api/v1/chain/id/decisions/due?at=head").length, 1);
});

// ---------------------------------------------------------------- the entry
test("its entry: Settle a result under Waves and decisions, only while a result is due and the chain runs it", () => {
  fresh();
  assert.equal(W.txEntries(state(), {}), null);
  assert.equal(W.txEntries(state(), { reads: reads([]) }), null);
  const g = W.txEntries(state(), { reads: reads([row(D1), row(D3)]) });
  assert.deepEqual(g, { key: "waves", label: "Waves and decisions", entries: [{ route: "/waves", glyph: "check", name: "Settle a result", line: "2 results are ready. Anyone in the wave can settle one; your wallet signs and pays the fee.", op: "SETTLEMENT_REQUEST" }] });
  // on the page: after the other groups, gated by GET ops
  const draw = (S) => all(T.transactionsPage(S, null, () => true).main, "section.txp-group").map((s) => [textOf(all(s, "h2")[0]), all(s, ".txp-row").map((r) => r.getAttribute("href"))]);
  const on = draw(state({ txReads: reads([row(D1)]) }));
  assert.deepEqual(on.at(-1), ["Waves and decisions", ["/waves"]]);
  assert.ok(!draw(state({ txReads: reads([row(D1)]), idv: { ops: { ops: [{ name: "BALANCE_TRANSFER" }] }, tx: {} } })).some(([g]) => g === "Waves and decisions"));
});

// ---------------------------------------------------------------- Waiting for you
test("Waiting for you: one item per due result this wallet can settle, named by the chain's numbers, at the result's own address", () => {
  fresh();
  const S = state({ txReads: reads([row(D1), row(D3)], {
    [`waves.decision.${D1}`]: { data: { decisionId: D1, number: 12, waveId: WV1 } },
    [`waves.wave.${WV1}`]: { data: { waveId: WV1, number: 4 } },
  }) });
  const items = WT.waitingItems(S);
  assert.deepEqual(items, [
    { key: `settle.${D1}`, count: 1, words: "Decision 12 in wave 4 is ready to settle.", route: `/waves/${D1}/settle` },
    { key: `settle.${D3}`, count: 1, words: "A wave's result is ready to settle.", route: `/waves/${D3}/settle` },
  ]);
  // each route a plain path of this app, which the server serves
  const served = (p) => /^\/(?![\/\\])[A-Za-z0-9._~\-\/]*$/.test(p) && !p.includes("?");
  assert.ok(items.every((x) => served(x.route) && W.isWavesPath(x.route)));
  assert.match(src("../src/routes.rs"), /strip_prefix\("\/waves\/"\)\.and_then\(\|r\| r\.strip_suffix\("\/settle"\)\)/);
  // nothing while unread, with nothing due, on a page that can only look, with no wallet, or a chain that doesn't run it
  assert.deepEqual(W.txWaiting(state(), undefined), []);
  assert.deepEqual(W.txWaiting(state(), reads([])), []);
  assert.deepEqual(W.txWaiting(state({ session: { admin: false, mode: "node" } }), reads([row(D1)])), []);
  assert.deepEqual(W.txWaiting(state({ chainMe: { wallet: null } }), reads([row(D1)])), []);
  assert.deepEqual(W.txWaiting(state({ idv: { ops: { ops: [] }, tx: {} } }), reads([row(D1)])), []);
  // a result the node can't size a request for yet: not one to act on
  assert.deepEqual(W.txWaiting(state(), reads([row(D1, { fit: null })])), []);
});

test("Waiting for you keeps the screen's lane and hold rules: a held lane, a request in flight, or one entry too much for this wallet", () => {
  fresh();
  const S = state();
  const R2 = reads([row(D1), row(D2), row(D3)]);
  const keys = () => W.txWaiting(S, R2).map((x) => x.key);
  assert.deepEqual(keys(), [`settle.${D1}`, `settle.${D2}`, `settle.${D3}`]);
  assert.equal(W.laneOf(D1), W.laneOf(D2));
  // D1 pressed (its lane held from the press): D1 in flight, D2 waits on the lane, D3 goes
  const T1 = W.st(S);
  T1.flows[W.rowKey(row(D1))] = { phase: "signing", req: 1, hold: { payer: ME, lane: W.laneOf(D1) } };
  assert.deepEqual(keys(), [`settle.${D3}`]);
  // sent and waiting for a block: the same
  T1.flows[W.rowKey(row(D1))] = { phase: "waiting", req: 1, hold: null, txId: "0x" + "ab".repeat(32) };
  T1.sent["0x" + "ab".repeat(32)] = { key: W.rowKey(row(D1)), payer: ME, lane: W.laneOf(D1), at: Date.now(), until: NOW + 600000 };
  assert.deepEqual(keys(), [`settle.${D3}`]);
  // another wallet's request on that lane holds nothing of this wallet's
  T1.sent["0x" + "ab".repeat(32)].payer = OTHER;
  T1.flows[W.rowKey(row(D1))] = { phase: "idle", req: 1 };
  assert.deepEqual(keys(), [`settle.${D1}`, `settle.${D2}`, `settle.${D3}`]);
  // one entry too much work for this wallet's request: none for it
  T1.sizes[`${D3}:${ME}:1`] = { lo: null, hi: 1, none: true };
  assert.deepEqual(keys(), [`settle.${D1}`, `settle.${D2}`]);
});

// ---------------------------------------------------------------- the result's own address
test("a due result's own address opens Waves with that result first, or says it isn't waiting now", () => {
  fresh();
  const S = { path: `/waves/${D3}/settle`, session: { admin: true, mode: "node" }, chain: CHAIN, chainMe: { wallet: ME }, now: () => NOW / 1000 };
  W.st(S).due = { decisions: [row(D1), row(D3)] };
  const cards = () => all(W.settlePage(S, { rerender() {} }).main, "li.wv-card").map((li) => [li.getAttribute("data-decision"), li.getAttribute("class")]);
  assert.deepEqual(cards(), [[D3, "card wv-card wv-this"], [D1, "card wv-card"]]);
  S.path = `/waves/${D2}/settle`;
  assert.match(textOf(W.settlePage(S, { rerender() {} }).main), /That result isn't waiting now: someone settled it, or its time hasn't come\./);
  S.path = "/waves";
  assert.doesNotMatch(textOf(W.settlePage(S, { rerender() {} }).main), /isn't waiting now/);
  // the addresses
  assert.equal(W.isWavesPath(`/waves/${D1}/settle`), true);
  assert.equal(W.isWavesPath(`/waves/${D1.toUpperCase().replace("0X", "0x")}/settle`), true);
  for (const p of ["/waves/", "/waves/x/settle", `/waves/${D1}`, `/waves/${D1}/settle/x`, `/waves/${D1.slice(0, 65)}/settle`, `/waves/${D1}/settle?x=1`]) assert.equal(W.isWavesPath(p), false, p);
  assert.equal(W.settlePath(D1.toUpperCase().replace("0X", "0x")), `/waves/${D1}/settle`);
  assert.equal(L.backParent(`/waves/${D1}/settle`), "/waves");
  assert.equal(L.backParent("/waves"), "/transactions");
});

// ---------------------------------------------------------------- records
test("the decisions' records: the family's own, out of records.js, each defined once, in the words records.js had", () => {
  const TYPES_SRC = src("../assets/records.js");
  for (const c of ["0x0601", "0x0602", "0x0603", "0x0604", "0x0605", "0x0606", "0x0607", "0x0608", "0x0609", "0x060a", "0x0610", "0x0611"]) {
    assert.ok(c in W.txRecords, c);
    assert.doesNotMatch(TYPES_SRC, new RegExp(`"${c}":`), `${c} left records.js`);
  }
  assert.deepEqual(Object.keys(W.txRecords).sort(), ["0x0601", "0x0602", "0x0603", "0x0604", "0x0605", "0x0606", "0x0607", "0x0608", "0x0609", "0x060a", "0x0610", "0x0611"]);
  assert.deepEqual(R.recordClashes(), []);
  // the family's words reach the lists that ask for them (sponsor.js's
  // choice of what an allowance pays for)
  assert.equal(R.askWords("0x0606"), "vote on a submission");
  assert.equal(R.askWords("0x0609"), "ask for a decision's count");
  // records29's context: "you" where this computer's account signed
  const ctx = { unit: "$fake6529", mine: (a, own) => own === true, name: () => null };
  const said = (t) => R.sentence(R.txRecord(t, ctx), ctx);
  const tx = (kind, o = {}) => ({ kind, from: ME, state: "final", result: { ok: true, code: "0x0000" }, ...o });
  assert.equal(said(tx("0x0606")), "0x7a3f…c91e voted on a submission.");
  assert.equal(said(tx("0x0609")), "0x7a3f…c91e asked for a decision's count.");
  assert.equal(said(tx("0x0609", { own: "out" })), "You asked for a decision's count.");
  assert.equal(R.txRecord(tx("0x0609"), ctx).label, "Decision");
  // no refusal words of their own: a refused one reads as any type's
  for (const T2 of Object.values(W.txRecords)) assert.equal(T2.refused, undefined);
  assert.equal(said(tx("0x0609", { result: { ok: false, code: "0x261B" } })), "0x7a3f…c91e tried to ask for a decision's count.");
});

// ---------------------------------------------------------------- the list
test("the family is on the one list, last, and its file imports none of the page's lists", () => {
  assert.equal(F.FAMILIES.at(-1), W);
  const s = src("../assets/settle.js");
  assert.doesNotMatch(s, /from "\.\/(txfamilies|transactions|waiting|records)\.js"/);
  assert.deepEqual(Object.keys(W).filter((k) => /^tx_?(entr|record|wait|read)/i.test(k)).sort(), ["txEntries", "txReads", "txRecords", "txWaiting"]);
  // no rule version number decides an entry; GET ops does
  const hooks = s.slice(s.indexOf("// ---------------------------------------------------------------- the Transactions page's family"));
  assert.doesNotMatch(hooks, /rule_?[vV]ersion|ruleVersion|rulesV\d/);
});
