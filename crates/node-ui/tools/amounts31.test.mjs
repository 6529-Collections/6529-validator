// 0.31.0, amounts on the Account page (assets/awards.js, account.js,
// explorer.js; a tester on 0.30.0): right after an identity's name and
// picture change, whose fee was 0.0028104 $fake6529, the Account page
// failed whole with `not a whole number of base units:
// "-2810400000000000"`. No amount the node sends is below zero (node-api
// Amount is a u128). The node's totals left that fee out (chain-api
// awards.rs counts only transfers' fees), so released and earned came back
// one fee short, and the page, walking released back day by day, reached
// 0 less the fee before the oldest day's release; the Each day table's
// Still vesting turned that into a string for units(), which refuses it.
// Now the walk stays in BigInt, a row whose walked-back figure is below
// zero shows the node's own figure, and one line that can't be read is
// marked so while the rest of the page shows. Every figure is made up.
//
//   node --test crates/node-ui/tools/amounts31.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { actions } from "./fixtures.mjs";

installDom();
const W = await import("../assets/awards.js");
const AC = await import("../assets/account.js");
const C = await import("../assets/chain.js");
const L = await import("../assets/lib.js");
const E = await import("../assets/explorer.js");

// The tester's figure: the identity change's fee, as a negative.
const NEG = "-2810400000000000";
const FEE = 2810400000000000n;
const UNREAD = "This line couldn't be read";

const B = 10n ** 18n;
const u = (x) => ((BigInt(Math.round(x * 100)) * B) / 100n).toString();
const less = (x, by) => (BigInt(x) - by).toString();
const T0 = 20777;
const NOW = (T0 + 20) * 86400000 + 14 * 3600000 + 32 * 60000;

const chain = () => ({
  state: "live", reason: null, network_id: "0x" + "4e".repeat(32), proposes: true, proposes_why: null, start_day: T0 - 2, start_date: "2026-11-20",
  head: { height: 59214, slot: 59300, time: NOW }, finalized: { height: 59190, slot: 59276, time: NOW - 600000, epoch: 7412, tdh_day: T0 + 19 },
  catch_up: null, slot_ms: 30000, epoch_slots: 8, final_after_ms: 600000,
  currency: { symbol: "$fake6529", asset_id: "0x805b", decimals: 18, test: true },
  switch: { day: 20819, date: "2027-01-01", to_symbol: "$6529" },
  rules: { vest_divisor: 91, vest_dust: B.toString() },
  fees: { transfer_estimate: u(0.22), transfer_most: u(0.568) },
});
// Three days of 100 each, released 0, 1 and 2 the mornings after: 297
// still vesting. The node's totals as 0.30.0 sends them after the wallet
// paid the identity change's fee: released and earned one fee short, and
// still adding up (earned - vesting = released = the balance).
const days = () => [
  { day: T0 + 19, award: u(100), released: u(2), vesting_after: u(297) },
  { day: T0 + 18, award: u(100), released: u(1), vesting_after: u(199) },
  { day: T0 + 17, award: u(100), released: "0", vesting_after: u(100) },
].map((d) => ({ day: d.day, date: "", award: { total: d.award, blocks_part: "0", votes_part: d.award }, blocks: 0, released: d.released, fees: "0", forfeited: "0", credit_fees: "0", vesting_after: d.vesting_after, settled_height: 59000, final: true, off_ms: 0, paid_day: d.day + 1 }));
const awards = (o = {}) => ({
  account: "0x7a3f00000000000000000000000000000000c91e", kind: "address", role: "signer",
  spendable: less(u(3), FEE), vesting: u(297),
  next_payout: { day: T0 + 21, date: "2026-12-11", time: NOW + 9.5 * 3600000, amount: u(3), first_day: T0 + 20, last_day: T0 + 20, expected: false },
  today: { day: T0 + 20, date: "2026-12-10", blocks: 0, votes: 1738, estimate: u(100), settles_at: NOW + 9.5 * 3600000 },
  totals: { earned: less(u(300), FEE), released: less(u(3), FEE), fees_earned: "0", received: "0", sent: "0", fees_paid: "0", forfeited: "0" },
  incident: null, as_of: { height: 59214, time: NOW, final: false }, keys: [{ code: "9f3a2c71", name: "Mac mini", share: "1.0000" }],
  ...o,
});
const transfers = (list = []) => ({ transfers: list, more: false });
const sent = (id, amount) => ({ id, dir: "out", counterparty: "0x91c2000000000000000000000000000000004b2e", amount, fee: u(0.2201), max_fee: u(0.568), state: "final", height: 52000, time: NOW - 2 * 86400000, final_time: NOW - 2 * 86400000 + 600000, final_eta: null, error: null, result_recorded: true });
const state = (o = {}) => ({ chain: chain(), awards: awards(), awardsDays: { account: "0x7a3f", days: days() }, transfers: transfers(), status: { mode: "home", tor: { use: "READY" } }, awardsAllDays: true, ...o });
const page = (S) => AC.accountPage(S, null);
const dayRows = (v) => all(all(all(v.main, "table.daytable")[0], "tbody")[0], "tr").map(textOf);

// ---------------------------------------------------------------- the tester's case
test("0.30.0's totals one fee short: the walk back reaches -2810400000000000 and stays a number", () => {
  const S = state();
  const T = W.timelineSeries(S, days());
  // released by the morning after the first day: 0 less the fee
  assert.equal(T.R[T0 + 18], BigInt(NEG));
  assert.equal(T.R[T0 + 17], BigInt(NEG));
  assert.equal(T.E[T0 + 17], BigInt(NEG), "earned is short by the same fee");
  assert.equal(typeof T.R[T0 + 18], "bigint");
});

test("the Account page with -2810400000000000 walked back: it shows, every row read, the oldest row the node's own figure", () => {
  const v = page(state());
  const t = textOf(v.main);
  assert.doesNotMatch(t, /not a whole number/);
  assert.ok(!t.includes(UNREAD), "nothing the node sent is unreadable");
  const rows = dayRows(v);
  const of = (d) => rows.find((r) => r.startsWith(L.dayDate(d)));
  // Still vesting after each day: 297, 199, then 100, the node's figure for
  // the day where the page's own walk is below zero
  assert.match(of(T0 + 19), /297\.00$/);
  assert.match(of(T0 + 18), /199\.00$/);
  assert.match(of(T0 + 17), /100\.00 0\.00 0\.00 100\.00$/, "earned 100, released 0, fees 0, still vesting 100");
  assert.doesNotMatch(rows.join(" "), /-|−\d/, "no amount drawn below zero");
});

// The timeline (awards.js tlSvg, svg.tl at four widths): its axis is at
// y = 50 + the plot's height, and a figure below zero would draw under it.
// A shortfall of 30 $fake6529, released 40, 30 and 0 the mornings after
// three days of 100: walked back from totals 30 short, earned and released
// by the first morning read -30, about 19 px under the axis unclamped.
const PLOT_H = { w: 326, l: 290, m: 260, n: 236 };
test("the timeline never draws a walked-back figure under its axis", () => {
  const SHORT = 30n * B;
  const d = [
    { day: T0 + 19, award: u(100), released: u(40), vesting_after: u(230) },
    { day: T0 + 18, award: u(100), released: u(30), vesting_after: u(170) },
    { day: T0 + 17, award: u(100), released: "0", vesting_after: u(100) },
  ].map((x) => ({ day: x.day, date: "", award: { total: x.award, blocks_part: "0", votes_part: x.award }, blocks: 0, released: x.released, fees: "0", forfeited: "0", credit_fees: "0", vesting_after: x.vesting_after, settled_height: 59000, final: true, off_ms: 0, paid_day: x.day + 1 }));
  const a = awards({ spendable: less(u(70), SHORT), vesting: u(230) });
  a.totals = { ...a.totals, earned: less(u(300), SHORT), released: less(u(70), SHORT) };
  const S = state({ awards: a, awardsDays: { account: "0x7a3f", days: d } });
  assert.equal(W.timelineSeries(S, d).R[T0 + 18], -SHORT, "the walk back reads -30");
  const v = page(S);
  const charts = all(v.main, "svg.tl");
  assert.ok(charts.length >= 1, "the timeline is drawn");
  let points = 0;
  for (const svg of charts) {
    const size = /fig-(\w)/.exec(svg.getAttribute("class"))[1];
    const base = 50 + PLOT_H[size];
    // the figures' lines and areas; the axis break's mark crosses the axis by design
    for (const p of all(svg, "path").filter((x) => /^tl-(earn|rel|gap)\b/.test(x.getAttribute("class") || ""))) {
      for (const m of (p.getAttribute("d") || "").matchAll(/(-?\d+(?:\.\d+)?),(-?\d+(?:\.\d+)?)/g)) {
        points++;
        assert.ok(Number(m[2]) <= base, `fig-${size} ${p.getAttribute("class")}: y ${m[2]} under the axis at ${base}`);
      }
    }
  }
  assert.ok(points > 0, "the timeline's lines were read");
  // the rows: the node's own figure where the walk is below zero
  const rows = dayRows(v);
  assert.match(rows.find((r) => r.startsWith(L.dayDate(T0 + 17))), /100\.00$/);
  assert.match(rows.find((r) => r.startsWith(L.dayDate(T0 + 18))), /170\.00$/);
});

// ---------------------------------------------------------------- must fail
test("must fail: units() refuses -2810400000000000; the node's amounts stay unsigned", () => {
  assert.throws(() => C.units(NEG), /not a whole number of base units: "-2810400000000000"/);
  assert.throws(() => C.amount(NEG), /not a whole number of base units/);
  assert.throws(() => C.vestingCents(u(1), NEG, "0"), /not a whole number of base units/, "a string below zero is still refused");
  // the page's own BigInt passes through, its sign kept
  assert.equal(C.units(BigInt(NEG)), -FEE);
  assert.equal(C.vestingCents(u(1), 0n, 0n), 100n);
});

// ---------------------------------------------------------------- one line that can't be read
test("a day the node sent -2810400000000000 for: that row says it couldn't be read, the rest shows", () => {
  const bad = days();
  bad[1].released = NEG;
  const v = page(state({ awardsDays: { account: "0x7a3f", days: bad } }));
  const rows = dayRows(v);
  const of = (d) => rows.find((r) => r.startsWith(L.dayDate(d)));
  assert.equal(of(T0 + 18), `${L.dayDate(T0 + 18)} ${UNREAD}`);
  assert.match(of(T0 + 19), /100\.00 2\.00 0\.00 297\.00$/);
  assert.match(of(T0 + 17), /100\.00 0\.00 0\.00 100\.00$/);
  assert.equal(rows.filter((r) => r.includes(UNREAD)).length, 1, "one line marked");
  // the series start after it, and the payout rows keep it apart
  assert.equal(W.timelineSeries(state(), bad).first, T0 + 19);
  const g = W.payoutRows(bad);
  assert.deepEqual(g.map((x) => !!x.unread), [false, true, false]);
  assert.equal(W.readDay(bad[1]), null);
});

test("a transfer the node sent -2810400000000000 for: that row is marked, the other shows", () => {
  const v = page(state({ transfers: transfers([sent("0xa3d9", NEG), sent("0xb4e1", u(5000))]) }));
  const items = all(all(v.main, "ul.txlist")[0], "li").map(textOf);
  assert.equal(items.length, 2);
  assert.equal(items[0], UNREAD);
  assert.match(items[1], /Sent to 0x91c2…4b2e .*−5,000\.00 Done/);
});

test("a ledger line the node sent -2810400000000000 for: that line is marked, the others show on their own", () => {
  const a = awards();
  a.totals = { ...a.totals, fees_paid: NEG };
  const v = page(state({ awards: a }));
  const ledger = textOf(all(v.main, "dl.ledger")[0]);
  assert.match(ledger, new RegExp(`Fees paid ${UNREAD}`));
  assert.match(ledger, /Still vesting 297\.00/);
  assert.match(ledger, /Received 0\.00/);
  assert.equal(ledger.split(UNREAD).length - 1, 1, "one line marked");
  assert.ok(all(v.main, "dl.ledger.nosigns").length, "without the sums' signs, as when the totals don't add up");
});

test("lineOr: make's result, else instead's", () => {
  assert.equal(L.lineOr(() => 1, () => 2), 1);
  assert.equal(L.lineOr(() => C.units(NEG), () => L.UNREAD), UNREAD);
});

// ---------------------------------------------------------------- the explorer's account page
const FAKE = JSON.parse(readFileSync(new URL("./fakechain.json", import.meta.url), "utf8"));
const X = FAKE.stories.awards.explorer;
const clone = (x) => JSON.parse(JSON.stringify(x));
function explorerView(acct) {
  const S = { path: `/chain/account/${acct.account}`, search: "" };
  const get = (name, url, ms, ok, bad) => {
    const p = new URL(url, "http://x").pathname;
    const body = p === "/api/v1/chain" ? FAKE.stories.awards.chain : p === "/api/v1/awards" ? FAKE.stories.awards.awards : p === `/api/v1/chain/account/${acct.account}` ? acct : p === `/api/v1/chain/account/${acct.account}/transfers` ? X.account_transfers : null;
    if (body) ok(clone(body)); else if (bad) bad({ status: 404 });
  };
  E.explorerReads(S, get);
  E.explorerReads(S, get);
  return E.explorerPage(S, actions());
}

test("the explorer's account page: a day the node sent -2810400000000000 for is marked, the page shows", () => {
  const a = clone(X.account.validator);
  const i = a.days.findIndex((x) => x.award);
  assert.ok(i >= 0, "the fake has a paid day");
  a.days[i].award.total = NEG;
  const v = explorerView(a);
  const t = textOf(v.main);
  assert.doesNotMatch(t, /not a whole number/);
  const table = all(v.main, "section.exsec").find((s) => /Awards by day/.test(textOf(s)));
  assert.ok(table, "the awards by day still show");
  const rows = all(all(table, "tbody")[0], "tr").map(textOf);
  assert.equal(rows.filter((r) => r.includes(UNREAD)).length, 1, "the one day marked");
  assert.ok(rows.some((r) => !r.includes(UNREAD) && /\d\.\d\d$/.test(r)), "the other days with their figures");
  assert.ok(all(v.main, "section.exsec").some((s) => /^Keys/.test(textOf(s))), "the keys still show");
});

// Nits on c90251262: the guard on the page's own Still vesting
// (awards.js vestAfter: its figure below zero, every input at or above
// zero), and a day that can't be read logged once, not on every draw.
test("Still vesting below zero from inputs at or above zero: the node's own figure", () => {
  // earned walked back to 50 by the first morning, released to 70: both
  // at or above zero, still vesting -20 by the page's rule
  const d = [
    { day: T0 + 19, award: u(100), released: u(40), vesting_after: u(230) },
    { day: T0 + 18, award: u(100), released: u(30), vesting_after: u(170) },
    { day: T0 + 17, award: u(100), released: "0", vesting_after: u(100) },
  ].map((x) => ({ day: x.day, date: "", award: { total: x.award, blocks_part: "0", votes_part: x.award }, blocks: 0, released: x.released, fees: "0", forfeited: "0", credit_fees: "0", vesting_after: x.vesting_after, settled_height: 59000, final: true, off_ms: 0, paid_day: x.day + 1 }));
  const a = awards({ spendable: u(140), vesting: u(110) });
  a.totals = { ...a.totals, earned: u(250), released: u(140) };
  const S = state({ awards: a, awardsDays: { account: "0x7a3f", days: d } });
  const T = W.timelineSeries(S, d);
  assert.ok(T.E[T0 + 18] >= 0n && T.R[T0 + 18] >= 0n && T.Fo[T0 + 18] >= 0n, "every input at or above zero");
  assert.ok(C.vestingCents(T.E[T0 + 18], T.R[T0 + 18], T.Fo[T0 + 18]) < 0n, "the page's own figure below zero");
  const rows = dayRows(page(S));
  // must fail without the guard: "-20.00"
  assert.match(rows.find((r) => r.startsWith(L.dayDate(T0 + 17))), /100\.00$/);
  assert.doesNotMatch(rows.join(" "), /-\d/);
});

test("a day that can't be read is logged once, however often the page is drawn", () => {
  const bad = days();
  bad[2].fees = "-1";
  const seen = [];
  const was = console.error;
  console.error = (...x) => seen.push(String(x[0]));
  try {
    for (let i = 0; i < 3; i++) page(state({ awardsDays: { account: "0x7a3f", days: bad.map((x) => ({ ...x })) } }));
  } finally {
    console.error = was;
  }
  assert.equal(seen.filter((x) => x.startsWith(UNREAD)).length, 1, seen.join(" | "));
});
