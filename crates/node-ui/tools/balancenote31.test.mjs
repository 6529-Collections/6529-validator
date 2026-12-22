// Balance after 0.31.1's fix (amounts31): what the node's totals leave out,
// said plainly, and no figure that blanks a screen or a part of one
// (0.31.2).
// - The node's Fees paid counts the wallet's transfer fees and its award
//   payouts' credit fees only, so it leaves out a fee paid for its
//   identity's change, and Earned and Released read that much lower
//   (chain-api awards.rs): a plain line under the ledger says so.
// - Where Each day's Still vesting is the node's own figure, not the one
//   the page works out (the walk back from the totals passes zero, or can't
//   be built), a line says so.
// - A headline, timeline or balance figure the page can't read is a dash
//   in its place, and the rest of the page draws (0.31.1 still went blank
//   on a malformed spendable, earned or vesting); a part that can't be
//   drawn at all says so in its place. The same for the Identity screen's
//   balance for fees and the Wallet screen's balance.
// - The Wallet home and its pay page: a daily limit lowered below what was
//   spent today leaves 0, never less (it took the home down).
// - A ledger that starts late (totals_from_day) keeps each day's Still
//   vesting right, since the totals' earned less released and forfeited is
//   the state's vesting; a figure below zero is never printed as one.
//
//   node --test crates/node-ui/tools/balancenote31.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const AC = await import("../assets/account.js");
const W = await import("../assets/awards.js");
const L = await import("../assets/lib.js");
const X = await import("../assets/identity.js");
const WL = await import("../assets/wallet.js");
const Wd = await import("../assets/wallet-words.js");
const R = await import("../assets/wallet-rules.js");

const E = 10n ** 18n;
// an amount in base units from a decimal string, exactly
const u = (x) => { const [a, b = ""] = String(x).split("."); return (BigInt(a) * E + BigInt((b + "0".repeat(18)).slice(0, 18))).toString(); };
const sub = (a, b) => (BigInt(a) - BigInt(b)).toString();
const T0 = 20777;
const NOW = (T0 + 20) * 86400000 + 14 * 3600000 + 32 * 60000;
const ME = "0x7a3f00000000000000000000000000000000c91e";
// a fee the wallet paid for its identity's change: 0.0038728, and a node
// figure below zero by as much (one the node never sends)
const FEE = u("0.0038728");
const BAD = "-" + FEE;

function chain(o = {}) {
  return {
    state: "live", reason: null, rule_version: 6, network_id: "0x" + "4e".repeat(32), proposes: true, proposes_why: null, start_day: T0 - 2, start_date: "2026-11-20",
    head: { height: 59214, slot: 59300, time: NOW }, finalized: { height: 59190, slot: 59276, time: NOW - 600000, epoch: 7412, tdh_day: T0 + 19 },
    catch_up: null, slot_ms: 30000, epoch_slots: 8, final_after_ms: 600000,
    currency: { symbol: "$fake6529", asset_id: "0x805b", decimals: 18, test: true },
    switch: { day: 20819, date: "2027-01-01", to_symbol: "$6529" },
    rules: { vest_divisor: 91, vest_dust: E.toString() },
    fees: { transfer_estimate: u("0.22"), transfer_most: u("0.568") },
    ...o,
  };
}
const awards = (o = {}, totals = {}) => ({
  account: ME, kind: "address", role: "signer",
  spendable: u("21620.81"), vesting: u("247518.65"),
  next_payout: { day: T0 + 21, date: "2026-12-11", time: NOW + 9.5 * 3600000, amount: u("2719.99"), first_day: T0 + 20, last_day: T0 + 20, expected: false },
  today: { day: T0 + 20, date: "2026-12-10", blocks: 0, votes: 1738, estimate: u("8200"), settles_at: NOW + 9.5 * 3600000 },
  totals: { earned: u("274608.29"), released: u("27089.64"), fees_earned: u("31.61"), received: u("500"), sent: u("6000"), fees_paid: u("0.44"), forfeited: "0", ...totals },
  incident: null, as_of: { height: 59214, time: NOW, final: false }, keys: [{ code: "9f3a2c71", name: "Mac mini", share: "1.0000" }],
  ...o,
});
// day k back from T0 + 19, each paid the next morning
const day = (k, o = {}) => ({ day: T0 + 19 - k, date: "", award: { total: u("13482.84"), blocks_part: "0", votes_part: u("13482.84") }, blocks: 0, released: u("2600.40"), fees: u("1.37"), forfeited: "0", credit_fees: "0", vesting_after: u("247518.65"), settled_height: 59000 - k * 2880, final: true, off_ms: 0, paid_day: T0 + 20 - k, ...o });
const days = (n, change = {}) => ({ account: "0x7a3f", days: Array.from({ length: n }, (_, k) => day(k, change[k])) });
const transfers = { transfers: [], more: false };
const S0 = (a, d = days(3), c = chain()) => ({ session: { admin: true, mode: "node" }, chain: c, awards: a, awardsDays: d, transfers });
// the table's body rows (dom.mjs takes no descendant selectors): every row but the head's
const tableRows = (v) => all(all(v.main, "table.daytable")[0], "tr").slice(1).map(textOf);
const ledgerOf = (v) => textOf(all(v.main, "dl.ledger")[0]);
// figures to the cent as the page writes them
const cents = (x) => { const c = BigInt(x) / 10n ** 16n; return `${(c / 100n).toLocaleString("en-US")}.${(c % 100n).toString().padStart(2, "0")}`; };
const endsWith = (s) => new RegExp(`${s.replace(/[.]/g, "\\.")}$`);
// the console's errors, counted and kept from the test's output
function errors(run) {
  const said = [];
  const was = console.error;
  console.error = (...x) => said.push(x.map(String).join(" "));
  try {
    return { value: run(), said };
  } finally {
    console.error = was;
  }
}
// Balance drawn: it throws on 0.31.1 where a figure blanked the screen
// (app.js brokenView, "This screen couldn't be shown", catches that throw)
const draw = (S) => errors(() => AC.accountPage(S, null)).value;

test("a plain line under the ledger: Fees paid counts transfer and payout fees, so Earned and Released read lower", () => {
  const v = AC.accountPage(S0(awards()), null);
  const notes = all(v.main, "p.acshort");
  assert.equal(notes.length, 1);
  assert.equal(textOf(notes[0]), AC.SHORT_NOTE);
  assert.equal(AC.SHORT_NOTE, "Fees paid counts the fees of this wallet's transfers and its award payouts. A fee it paid for anything else, such as an identity change, leaves Earned and Released that much lower. A later update shows those fees on their own line.");
  // in the ledger's card, after Send, which stays right under the sum
  const ledger = all(v.main, "dl.ledger")[0];
  const card = ledger.parentNode;
  assert.equal(notes[0].parentNode, card);
  assert.ok(card.children.indexOf(notes[0]) > card.children.indexOf(ledger) + 1, "after Send");
  assert.doesNotMatch(AC.SHORT_NOTE, /\byou\b|\byour\b/i, "it names no one");
});

test("Each day: where a row's Still vesting is the node's own figure, a line says so", () => {
  // the whole history listed and the totals one fee short (the 0.30.0 and
  // 0.31.0 case): the first day released nothing, so walking back reaches
  // minus the fee on the morning after it, and that day's row shows the
  // node's own figure
  const a = awards({ spendable: sub(u("5200.80"), FEE), vesting: u("35247.72") },
    { earned: sub(u("40448.52"), FEE), released: sub(u("5200.80"), FEE), fees_earned: "0", received: "0", sent: "0", fees_paid: "0" });
  const v = AC.accountPage(S0(a, days(3, { 2: { released: "0", vesting_after: u("13482.84") } })), null);
  assert.match(textOf(v.main), /Still vesting on earlier days is as this validator recorded it that day\./);
  assert.equal(W.OWN_RECORD, "Still vesting on earlier days is as this validator recorded it that day.");
  assert.match(tableRows(v)[3], endsWith("13,482.84"));
  assert.match(tableRows(v)[1], endsWith("35,247.72"), "the newest row: the page's own, what the headline says");
  // every row the page's own: no such line
  assert.doesNotMatch(textOf(AC.accountPage(S0(awards()), null).main), /as this validator recorded/);
  // no series at all (a total it can't read): every row the node's own, and the line says so
  const nv = draw(S0(awards({}, { earned: BAD }), days(3, { 0: { vesting_after: u("1") } })));
  assert.match(tableRows(nv)[1], endsWith("1.00"));
  assert.match(textOf(nv.main), /Still vesting on earlier days is as this validator recorded it that day\./);
  // the one row that fell back can't read the node's figure either: that
  // row says so, and no line claims the node's record
  const both = awards({ spendable: sub(u("5200.80"), FEE), vesting: u("35247.72") },
    { earned: sub(u("40448.52"), FEE), released: sub(u("5200.80"), FEE), fees_earned: "0", received: "0", sent: "0", fees_paid: "0" });
  const bv = draw(S0(both, days(3, { 2: { released: "0", vesting_after: BAD } })));
  assert.match(tableRows(bv)[3], /This line couldn't be read/);
  assert.doesNotMatch(textOf(bv.main), /as this validator recorded/);
});

test("a negative or malformed spendable, earned, vesting or estimate from the node: a dash or a line in its place, the rest of Balance draws", () => {
  // spendable: Balance draws (0.31.1 threw); the ledger's line says so, the
  // headline's balance is a dash, Earned so far and the timeline still show
  for (const bad of [BAD, "12.5", "x"]) {
    let v;
    assert.doesNotThrow(() => { v = draw(S0(awards({ spendable: bad }))); }, `${bad}`);
    assert.match(ledgerOf(v), /Balance ?This line couldn't be read$/, `${bad}`);
    assert.equal(tableRows(v).length, 4, "today and the 3 days");
    const hero = textOf(all(v.main, "section.tlhero")[0]);
    assert.match(hero, /Earned so far ?274,608\.29/);
    assert.match(hero, /Balance ?–/);
    assert.match(hero, /Still vesting ?247,518\.65/);
    assert.ok(all(v.main, "svg.tl").length || all(v.main, "svg").length > 2, "the timeline draws");
  }
  // under rule version 7 the headline shows Your balance, not spendable:
  // Earned so far and Still vesting show, the ledger's line says so
  const S7 = { ...S0(awards({ spendable: BAD }), days(3), chain({ rule_version: 7 })), hold: { for: ME, principal: "0x" + "1d".repeat(32), holdings: { total: u("21620.81"), identity: "0", wallets: [{ address: ME, amount: u("21620.81") }] } } };
  const v7 = draw(S7);
  assert.match(textOf(all(v7.main, "section.tlhero")[0]), /Earned so far ?274,608\.29/);
  assert.match(ledgerOf(v7), /In this wallet ?This line couldn't be read$/);
  // earned: a dash for Earned so far; the timeline, which walks back from
  // it, gives way in its part, keeping the eyebrow and the page's h1; the
  // table and the ledger draw
  const ve = draw(S0(awards({}, { earned: BAD })));
  const te = textOf(ve.main);
  assert.match(te, /Earned so far ?– ?\$fake6529 ?These figures couldn't be read\./);
  assert.equal(W.PART_UNREAD, "These figures couldn't be read.");
  assert.match(te, /^Wallet 0x7a3f…c91e/, "the eyebrow");
  assert.equal(all(all(ve.main, "section.tlhero")[0], "h1").length, 1, "the page's h1");
  assert.equal(tableRows(ve).length, 4);
  assert.match(ledgerOf(ve), /Balance ?21,620\.81$/);
  assert.equal(all(ve.main, "p.acshort").length, 1);
  // vesting: the same
  const vv = draw(S0(awards({ vesting: BAD })));
  assert.equal(tableRows(vv).length, 4);
  // the timeline can't be built, but Earned reads fine: it shows
  assert.match(textOf(all(vv.main, "section.tlhero")[0]), /Earned so far ?274,608\.29 ?\$fake6529 ?These figures couldn't be read\./);
  assert.match(ledgerOf(vv), /Balance ?21,620\.81$/);
  // today's estimate: the headline and Each day both draw, without it
  const vt = draw(S0(awards({ today: { day: T0 + 20, date: "2026-12-10", blocks: 0, votes: 1738, estimate: BAD, settles_at: NOW } })));
  assert.match(textOf(all(vt.main, "section.tlhero")[0]), /Earned so far ?274,608\.29/);
  assert.doesNotMatch(textOf(vt.main), /These figures couldn't be read/);
  assert.equal(tableRows(vt).length, 4);
  // no listed days at all, and a balance or vesting it can't read: the page
  // still draws (the first-days check, awards.js)
  for (const o of [{ spendable: BAD }, { vesting: BAD }]) {
    assert.doesNotThrow(() => draw(S0(awards(o), days(0))), JSON.stringify(o));
  }
  // and the console hears of each figure once, however often it draws
  const S = S0(awards({ spendable: "9" + BAD.slice(1) + "x" }));
  const first = errors(() => AC.accountPage(S, null)).said;
  assert.ok(first.length >= 1, `${first}`);
  assert.deepEqual(errors(() => AC.accountPage(S, null)).said, []);
});

test("a ledger that starts late keeps each day's Still vesting right, and nothing below zero prints", () => {
  // The node counts released, forfeits and fees only from its ledger's
  // start (totals_from_day), but its earned is released plus the state's
  // vesting plus the forfeits it counted, so earned less released less
  // forfeited is the state's vesting, whatever the start. Walking back
  // through the listed rows gives each morning's vesting.
  const V = BigInt(u("32647.32")), A = BigInt(u("13482.84")), Rel = BigInt(u("2600.40"));
  const rel = sub(u("7801.20"), u("2600.40"));
  const a = awards({ totals_from_day: T0 + 19, spendable: rel, vesting: V.toString() },
    { earned: (BigInt(rel) + V).toString(), released: rel, fees_earned: "0", received: "0", sent: "0", fees_paid: "0" });
  // the node's own figure set apart, so the page's shows where it's used
  const v = AC.accountPage(S0(a, days(3, { 0: { vesting_after: "1" }, 1: { vesting_after: "1" }, 2: { vesting_after: "1" } })), null);
  const rows = tableRows(v);
  assert.match(rows[1], endsWith(cents(V)), "the newest row: what the headline says");
  assert.match(rows[2], endsWith(cents(V - (A - Rel))));
  assert.match(rows[3], endsWith(cents(V - 2n * (A - Rel))));
  assert.doesNotMatch(textOf(v.main), /as this validator recorded/);
  // a walked-back vesting below zero is never printed: the node's own figure
  const low = awards({ vesting: u("100") }, { earned: (BigInt(u("27089.64")) + BigInt(u("100"))).toString() });
  const lv = AC.accountPage(S0(low, days(3)), null);
  assert.doesNotMatch(tableRows(lv).join(" "), /-\d|\.-/, "no figure below zero");
  assert.match(tableRows(lv)[2], endsWith("247,518.65"));
  assert.match(textOf(lv.main), /Still vesting on earlier days is as this validator recorded it that day\./);
});

test("Identity: a balance for fees the page can't read says so, the screen draws", () => {
  const P = "0x" + "a1c4".repeat(16);
  const CHAIN = { state: "live", network_id: "0x" + "4e".repeat(32), currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true } };
  const OPS6 = { ruleVersion: 6, currencyAsset: "0x" + "80".repeat(32), rejoinWaitMs: 86400000, ops: ["BALANCE_TRANSFER", "IDENTITY_CREATE", "HANDLE_CLAIM", "IDENTITY_JOIN", "IDENTITY_REMOVE", "DELEGATION_SET", "DELEGATION_REVOKE"].map((name) => ({ name })) };
  const MB = { import: { fileHash: "0x" + "4f".repeat(32), count: 4096, next: 4096, startMs: NOW - 3600000, doneHeight: 900, completed: true } };
  const ID = { principalId: P, kind: "person", status: "active", handle: "sample_holder", anchor: ME, primary: ME, primarySource: "delegation", wallets: [ME], rep: { total: "0", raters: 0 }, nic: { total: "0", raters: 0 }, level: { level: 1, raw: "0", rep: "0", tdh: "0", tdhDay: 20777 } };
  const SI = (balance) => ({ idPreMs: 0, path: "/identity", session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: ME }, awards: { account: ME }, now: () => NOW / 1000,
    idv: { ops: OPS6, membership: MB, mine: ID, mineFor: ME, balance, tx: {} } });
  const A = { rerender() {}, go() {}, flash() {} };
  assert.match(textOf(X.identityPage(SI({ available: u("3.2") }), A).main), /Balance for fees ?3\.20/);
  const ti = errors(() => textOf(X.identityPage(SI({ available: BAD }), A).main)).value;
  assert.match(ti, /Balance for fees ?This line couldn't be read/);
  assert.match(ti, /sample_holder/);
  assert.equal(L.UNREAD, "This line couldn't be read");
});

test("Wallet: its home and pay page with a daily limit lowered below today's spending, and a balance it can't read", () => {
  const A0 = "0x" + "a1".repeat(20), B0 = "0x" + "b2".repeat(20), R0 = "0x" + "c3".repeat(20);
  const NOWMS = Date.UTC(2026, 11, 3, 12, 0, 0);
  const mem = { address: A0, handle: "alice", signers: [{ keyType: 6, keyAddress: A0, label: "This computer" }, { keyType: 5, keyAddress: B0, label: "Recovery code" }], codeCheckedMs: NOWMS };
  // 140 spent today, then the limit lowered from 200 to 100 ("Lower it:
  // happens at once"): nothing left, not minus 40
  const policy = R.defaultPolicy([A0], B0, R0);
  assert.equal(BigInt(policy.dailyLimit), 100n * R.BASE);
  const read = { known: true, balance: (142n * R.BASE).toString(), policy, lock: null, pending: null, everyday: { used: (140n * R.BASE).toString(), atMs: NOWMS } };
  const bucket = { dailyLimit: BigInt(policy.dailyLimit), used: 140n * R.BASE, atMs: NOWMS };
  assert.equal(R.leftNow(bucket, NOWMS), 0n);
  assert.equal(R.leftNow(bucket, NOWMS + 6 * 3600000), 0n, "a quarter of the limit refilled, 15 still over");
  assert.equal(R.leftNow({ ...bucket, used: 40n * R.BASE }, NOWMS), 60n * R.BASE, "under the limit: as before");
  // the home: its ring and its limit card say 0 left (0.31.1 threw on minus 40)
  const m = Wd.homeModel(read, mem, NOWMS, { utc: true });
  assert.match(m.ringWords, /^0 left of 100\./);
  assert.match(m.cards.find((c) => c.key === "limit").words, /^100 a day\. 0 left now; it refills over 24 hours\.$/);
  // the pay page: more than is left today, with 0 left
  const over = Wd.overLimit({ amount: (5n * R.BASE).toString(), bucket, now: NOWMS, backup: { isCode: true }, o: { utc: true } });
  assert.match(over.lead, /^You have 0 left today\. This payment is 5\.$/);
  // the figure's middle: a dash where the balance can't be read
  const g = errors(() => WL.graphic({ nodes: [{ name: "This computer" }], balance: BAD })).value;
  assert.equal(textOf(all(g, "text.wlbal")[0]), "–");
  assert.equal(textOf(all(WL.graphic({ nodes: [{ name: "This computer" }], balance: u("12.5") }), "text.wlbal")[0]), "12.50");
  // the home before its rules are read, with a balance it can't read: the
  // line says so, and the screen draws
  const S = { path: "/wallet", chain: { currency: { asset_id: "0x" + "0".repeat(64) } }, session: { wallets: { wallets: [mem] } } };
  WL.resetWallet(S);
  WL.walletPage(S, { rerender() {}, go() {}, flash() {} });
  S.wl.reads[A0] = { known: false, balance: BAD };
  const home = errors(() => textOf(WL.walletPage(S, { rerender() {}, go() {}, flash() {} }).main)).value;
  assert.match(home, /This line couldn't be read/);
  assert.match(home, /Your 6529 wallet/);
});
