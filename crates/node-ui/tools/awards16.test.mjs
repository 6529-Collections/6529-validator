// rc.16, Awards (assets/awards.js): every state from the node's answers in
// the node's own shapes,
// the headline from its one switch, and the numbers adding up.
//
//   node --test crates/node-ui/tools/awards16.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const W = await import("../assets/awards.js");
// the Account tab: the earnings (awards.js) and the balance under them
const AC = await import("../assets/account.js");
const C0 = await import("../assets/chain.js");
const CSS = readFileSync(new URL("../assets/app.css", import.meta.url), "utf8");
const Q = await import("../assets/chainauth.js");
// the follow-up release's first-signature screens; rc.16's at the end
Q.setChainSigning(true);

const E = 10n ** 18n;
const u = (x) => (BigInt(Math.round(x * 100)) * E / 100n).toString();
const T0 = 20777; // Fri 20 Nov 2026, the chain's first day, as a day number
const NOW = (T0 + 20) * 86400000 + 14 * 3600000 + 32 * 60000; // Thu 10 Dec, 14:32 UTC

function chain(o = {}) {
  return {
    state: "live", reason: null, network_id: "0x" + "4e".repeat(32), proposes: true, proposes_why: null, start_day: T0 - 2, start_date: "2026-11-20",
    head: { height: 59214, slot: 59300, time: NOW }, finalized: { height: 59190, slot: 59276, time: NOW - 600000, epoch: 7412, tdh_day: T0 + 19 },
    catch_up: null, slot_ms: 30000, epoch_slots: 8, final_after_ms: 600000,
    currency: { symbol: "$fake6529", asset_id: "0x805b", decimals: 18, test: true },
    switch: { day: 20819, date: "2027-01-01", to_symbol: "$6529" },
    rules: { vest_divisor: 91, vest_dust: E.toString() },
    fees: { transfer_estimate: u(0.22), transfer_most: u(0.568) },
    ...o,
  };
}
function awards(o = {}) {
  return {
    account: "0x7a3f00000000000000000000000000000000c91e", kind: "address", role: "signer",
    spendable: u(21620.81), vesting: u(247518.65),
    next_payout: { day: T0 + 21, date: "2026-12-11", time: NOW + 9.5 * 3600000, amount: u(2719.99), first_day: T0 + 20, last_day: T0 + 20, expected: false },
    today: { day: T0 + 20, date: "2026-12-10", blocks: 0, votes: 1738, estimate: u(8200), settles_at: NOW + 9.5 * 3600000 },
    totals: { earned: u(274608.29), released: u(27089.64), fees_earned: u(31.61), received: u(500), sent: u(6000), fees_paid: u(0.44), forfeited: "0" },
    incident: null, as_of: { height: 59214, time: NOW, final: false }, keys: [{ code: "9f3a2c71", name: "Mac mini", share: "1.0000" }],
    ...o,
  };
}
const days = (n) => ({ account: "0x7a3f", days: Array.from({ length: n }, (_, i) => ({ day: T0 + 19 - i, date: "", award: { total: u(13482.84 - i * 10), blocks_part: "0", votes_part: u(13482.84 - i * 10) }, blocks: 0, released: u(2600.4 - i * 100), fees: u(1.37), forfeited: "0", credit_fees: "0", vesting_after: u(247518.65 - i * 10000), settled_height: 59000 - i * 2880, final: true, off_ms: i === 3 ? 6 * 3600000 : 0 })) });
const transfers = { transfers: [{ id: "0xa3d9", dir: "out", counterparty: "0x91c2000000000000000000000000000000004b2e", amount: u(5000), fee: u(0.2201), max_fee: u(0.568), state: "final", height: 52000, time: NOW - 2 * 86400000, final_time: NOW - 2 * 86400000 + 600000, final_eta: null, error: null }], more: false };
const page = (S) => AC.accountPage(S, null);
const text = (S) => textOf(page(S).main);

// A home's status as the pages read it: Tor its way out.
const HOME_TOR = { mode: "home", tor: { use: "READY" } };

test("Account (Awards until 14 Nov), a home over Tor on the test currency", async () => {
  const S = { chain: chain(), awards: awards(), awardsDays: days(17), transfers, status: HOME_TOR };
  const v = page(S);
  // the holder's money is the Account tab (14 Nov 2026)
  assert.equal(v.top.on, "account");
  assert.equal(v.tab, "account");
  assert.equal(v.title, "Balance");
  const t = textOf(v.main);
  assert.match(t, /^Wallet 0x7a3f…c91e Test currency/, "whose balance this is: this wallet's");
  // direction A (14 Nov 2026: "why is the earned small and the
  // spend large, also i am not necessarily encouraging them to spend"):
  // what was earned is the headline, today so far beside it
  assert.match(t, /Earned so far 274,608\.29 \$fake6529 Today so far · About 8,200 Earliest settlement Fri 11 Dec, 00:02 UTC/);
  assert.match(textOf(all(v.main, "section.tlhero")[0]), /The network’s daily award budget For votes 50% For blocks 50%/);
  assert.match(t, /Your validator can earn by voting without making a block\./);
  assert.ok(all(v.main, "a").some((a) => a.getAttribute("href") === "/help/awards#earn"));
  assert.match(textOf(all(v.main, "div.dayhead")[0]), /Each day's award starts vesting at 00:04 UTC the next morning\./);
  assert.equal(textOf(all(v.main, "h1")[0]), "274,608.29 $fake6529", "the page's heading is what was earned");
  // the balance and still vesting: the smaller figures, the next payout
  // under them; "Balance" for what the wallet can send (15 Nov)
  assert.match(t, /Balance 21,620\.81 Still vesting 247,518\.65 2,719\.99 of it is released tomorrow after 00:04 UTC\./);
  assert.match(CSS, /\.tl-big \{[^}]*font-size: 60px;/);
  assert.match(CSS, /\.tl-figs dd \{[^}]*font-size: 22px;/);
  assert.doesNotMatch(t, /to spend|spend it/i, "never a call to spend");
  // one graphic: the timeline, from the oldest listed day to the switch
  const card = all(v.main, "figure.tl-card")[0];
  assert.match(textOf(card), /^Every morning, about 1\.1% of what's still vesting is released to you\./);
  assert.deepEqual(all(card, "svg.tl").map((x) => x.getAttribute("class")), ["tl fig-w", "tl fig-l", "tl fig-m", "tl fig-n"]);
  const wide = textOf(all(card, "svg.tl")[0]);
  assert.match(wide, /Today/);
  assert.match(wide, /Earned/);
  assert.match(wide, /Still vesting 247,518\.65/, "the hero's figure");
  assert.match(wide, /Released to you 27,089\.64 so far/, "the node's released, rounded down");
  // the end: the switch, and what is deleted then
  const T1 = W.timelineSeries(S, days(17).days);
  assert.equal(T1.kind, "cut");
  assert.equal(T1.end, 20819, "it ends at the switch, Fri 1 Jan");
  assert.equal(T1.E[T1.today], BigInt(awards().totals.earned), "earned by this morning is the node's total");
  assert.equal(T1.R[T1.today], BigInt(awards().totals.released));
  const del = /Deleted Fri 1 Jan ([\d,]+\.\d\d)/.exec(wide)[1];
  const cents = (x) => BigInt(x.replace(/[,.]/g, ""));
  assert.equal(cents(del) + T1.relBy / 10n ** 16n, cents("247,518.65"), "released by the switch and deleted then add up to what's vesting");
  assert.ok(!/(Feb|Mar|Apr|May|Jun)/.test(wide), "no month past the switch");
  // "Earned" by its own steps at every width, left of Today's rule, never
  // beside "Today" (the design review, 15 Nov 2026)
  for (const svg of all(card, "svg.tl")) {
    const name = all(svg, "text").find((x) => x.getAttribute("class") === "tl-name");
    const now = all(svg, "line").find((x) => x.getAttribute("class") === "tl-now");
    assert.ok(name && now, svg.getAttribute("class"));
    assert.ok(Number(name.getAttribute("x")) < Number(now.getAttribute("x1")) - 4, `${svg.getAttribute("class")}: Earned at ${name.getAttribute("x")}, Today at ${now.getAttribute("x1")}`);
  }
  assert.match(t, /On Fri 1 Jan all \$fake6529 is deleted, both the balance and what's still vesting\./, "the switch said plainly, for all of it");
  assert.doesNotMatch(t, /\bAvailable\b|available and/, "one word for what the wallet can send: Balance");
  const G = await import("../assets/explain.js");
  assert.ok(G.glossaryTerms().includes("Balance"), "the glossary's word");
  assert.ok(!G.glossaryTerms().includes("Available"));
  // a home over Tor makes blocks as any validator does (W10): that, and
  // what someone watching its line can learn, is the Chain page's to say
  // (chainpage18.test.mjs); Account says what was earned
  assert.ok(!/for its votes|Why not for blocks|Blocks over Tor/.test(t), "no votes-only words, and Tor's are Chain's");
  assert.match(t, /About 63% of an award is released after 3 months\./, "the vesting words stay exact");
  assert.match(t, /This computer off 6 h/, "a low day says what this computer recorded");
  assert.match(t, /Show all 17 days/);
  assert.match(t, /Thu 10 Dec · Today so far · Votes 1,738 · Blocks 0/);
  assert.match(t, /Held by 0x7a3f…c91e/);
  assert.ok(!/daily TDH roots/.test(t));
  // Send is a small secondary button by the balance, never the hero's
  // (14 Nov 2026: no Send call to action on Account; 29 Nov: Send
  // lives on Transactions, and may also sit by the balance)
  const sends = [...all(v.main, "a")].filter((a) => a.getAttribute("href") === "/transactions/send");
  assert.equal(sends.length, 1);
  assert.match(textOf(sends[0]), /^Send \$fake6529$/);
  assert.ok(sends[0].classList.contains("btn-ghost") && sends[0].classList.contains("btn-sm") && !sends[0].classList.contains("btn-primary"));
  assert.equal(all(all(v.main, "section.tlhero")[0], "a.btn").length, 0, "no button in the hero");
  // the page sets no style attribute (the Content Security Policy)
  assert.equal([...all(v.main, "[style]")].length, 0);
});

test("Balance shows the network split with or without an estimate", () => {
  const S = { chain: chain(), awards: awards(), awardsDays: days(3), transfers };
  const today = S.awards.today;
  const estimate = () => textOf(all(page(S).main, "p.tl-today")[0]);
  for (const blocks of [0, 2]) {
    S.awards.today = { ...today, blocks };
    assert.match(estimate(), /Today so far · About 8,200/);
    assert.match(text(S), /For votes 50% For blocks 50%/);
    assert.ok(text(S).includes("Votes 1,738 · Blocks " + blocks));
  }
  for (const value of ["0", null, undefined]) {
    S.awards.today = { ...today, estimate: value };
    assert.equal(estimate(), "");
    assert.match(text(S), /For votes 50% For blocks 50%/);
  }
  S.awards.today = { ...today, estimate: u(0.25), settles_at: 0 };
  assert.equal(estimate(), "Today so far · About 0.25");
  S.awards.today.estimate = "1";
  assert.equal(estimate(), "Today so far · About 0.000000000000000001");
});

test("Your awards uses both recorded amounts from the latest final day, separate from today's estimate and the network budget", () => {
  const a = awards();
  const d = days(2);
  d.account = a.account;
  const S = { chain: chain(), awards: a, awardsDays: d, transfers };
  const detail = () => textOf(all(page(S).main, ".award-detail")[0]);
  const [latest, prior] = d.days;
  latest.award = { votes_part: u(8), blocks_part: "0", total: u(8) };
  assert.equal(detail(), "Your awards · Wed 9 Dec · $fake6529 For votes 8.00 For blocks 0.00 Total 8.00");
  latest.award = { votes_part: "8000000000000000001", blocks_part: "1999999999999999999", total: u(10) };
  assert.equal(detail(), "Your awards · Wed 9 Dec · $fake6529 For votes 8.000000000000000001 For blocks 1.999999999999999999 Total 10.00");
  assert.match(text(S), /Earned so far 274,608\.29 \$fake6529 Today so far · About 8,200/);
  latest.final = false;
  prior.award = { votes_part: "0", blocks_part: u(5), total: u(5) };
  assert.equal(detail(), "Your awards · Tue 8 Dec · $fake6529 For votes 0.00 For blocks 5.00 Total 5.00");
  prior.final = false;
  assert.equal(detail(), "");
  latest.final = true;
  latest.currency = "$6529";
  assert.equal(detail(), "");
  latest.currency = "$fake6529";
  d.account = "another wallet";
  assert.equal(detail(), "");
  d.account = a.account;
  for (const value of [undefined, "-1", "0"]) {
    latest.award.votes_part = value;
    assert.equal(detail(), "");
    assert.match(text(S), /For votes 50% For blocks 50%/);
    assert.match(text(S), /Each day's award starts vesting/);
  }
});

test("Balance keeps the existing notices when the chain is stale or the validator is inactive", () => {
  for (const state of ["no_peers", "stalled"]) {
    const t = text({ chain: chain({ state }), awards: awards(), awardsDays: days(3), transfers });
    assert.match(t, /As of/);
    assert.doesNotMatch(t, /daily award budget/);
  }
  for (const change of [{ role: "excluded" }, { roster: { on: false } }]) {
    const t = text({ chain: chain(), awards: awards(change), awardsDays: days(3), transfers });
    assert.doesNotMatch(t, /daily award budget/);
  }
});

test("the ledger adds up to the headline", () => {
  const a = awards();
  const t = a.totals;
  const sum = BigInt(t.earned) - BigInt(a.vesting) + BigInt(t.fees_earned) + BigInt(t.received) - BigInt(t.sent) - BigInt(t.fees_paid);
  assert.equal(BigInt(t.released), BigInt(t.earned) - BigInt(a.vesting), "the fixture's earned less vesting is its released");
  assert.equal(sum, BigInt(a.spendable));
  const tx = text({ chain: chain(), awards: a, awardsDays: days(3), transfers });
  assert.match(tx, /Earned 274,608\.29/);
  assert.match(tx, /Balance 21,620\.81/);
  assert.doesNotMatch(tx, /To spend/);
  const ledger = all(page({ chain: chain(), awards: a, awardsDays: days(3), transfers }).main, "dl.ledger")[0];
  assert.equal(ledger.getAttribute("class"), "ledger");
  // direction A's rule (14 Nov 2026): earned and released
  // rounded down, still vesting their difference, so a cent the rounding
  // drops shows in still vesting, a cent above the node's, and every sum
  // keeps its signs; the headline, the timeline and the newest row say the same
  const odd = awards({ vesting: (BigInt(a.vesting) + 5n * 10n ** 15n).toString(), totals: { ...t, released: (BigInt(t.released) - 5n * 10n ** 15n).toString() }, spendable: (BigInt(a.spendable) - 5n * 10n ** 15n).toString() });
  const L = C0.accountLines({ ...odd.totals, vesting: odd.vesting, spendable: odd.spendable });
  assert.equal(L.vesting, BigInt(odd.totals.earned) / 10n ** 16n - BigInt(odd.totals.released) / 10n ** 16n);
  assert.equal(L.vesting, BigInt(odd.vesting) / 10n ** 16n + 1n, "a cent above the node's own, rounded down");
  assert.ok(L.first && L.second);
  const S2 = { chain: chain(), awards: odd, awardsDays: days(3), transfers };
  const card = all(page(S2).main, "dl.ledger")[0];
  assert.equal(card.getAttribute("class"), "ledger");
  assert.deepEqual(all(card, "span.op").map((x) => textOf(x)), ["", "\u2212", "=", "+", "+", "\u2212", "\u2212", "="]);
  const shown = C0.centsText(L.vesting), t2 = text(S2);
  assert.match(t2, new RegExp(`Still vesting ${shown.replace(/[.]/g, "\\.")}`), "the hero's");
  assert.match(t2, new RegExp(`Still vesting ${shown.replace(/[.]/g, "\\.")}.*Still vesting ${shown.replace(/[.]/g, "\\.")}`), "and the timeline's");
  assert.ok(t2.split("Fees earned Still vesting")[1].includes(shown), "and the newest row's");
});

test("a day the node's record of running doesn't cover says nothing of this computer's hours", () => {
  const d = days(4);
  d.days[3].off_ms = null;
  const t = text({ chain: chain(), awards: awards(), awardsDays: d, transfers });
  assert.ok(!/This computer off/.test(t), "unknown is never shown as off, nor as on");
  d.days[3].off_ms = 6 * 3600000;
  assert.match(text({ chain: chain(), awards: awards(), awardsDays: d, transfers }), /This computer off 6 h/);
  // a payout of several days keeps the longest the node recorded
  const g = W.payoutRows([{ ...days(1).days[0], day: 20780, paid_day: 20781, off_ms: null }, { ...days(1).days[0], day: 20779, paid_day: 20781, off_ms: 2 * 3600000 }]);
  assert.equal(g[0].off_ms, 2 * 3600000);
});

test("a ledger complete only from a later day says so in its label", () => {
  const t = text({ chain: chain(), awards: awards({ totals_from_day: T0 + 14 }), awardsDays: days(3), transfers });
  assert.match(t, /Since Fri 4 Dec ?Earned/);
  assert.match(text({ chain: chain(), awards: awards({ totals_from_day: null }), awardsDays: days(3), transfers }), /Since Wed 18 Nov ?Earned/);
});

test("Account's headline is what was earned, blocks or votes alike; Tor's words are Chain's", () => {
  for (const status of [undefined, HOME_TOR, { ...HOME_TOR, net: { bootstrap_service: true } }, { ...HOME_TOR, net: { hide_block_turns: true } }]) {
    const t = text({ chain: chain(), awards: awards(), awardsDays: days(3), transfers, status });
    assert.match(t, /Earned so far 274,608\.29 \$fake6529/);
    assert.ok(!/for its votes|Why not for blocks|Blocks over Tor|earned 13,482\.84 yesterday/.test(t), JSON.stringify(status));
  }
});

test("after the switch: the currency's name comes from the node, with no test tag or cut", () => {
  const t = text({ chain: chain({ currency: { symbol: "$6529", asset_id: "0x34c9", decimals: 18, test: false }, switch: null }), awards: awards(), awardsDays: days(3), transfers });
  assert.match(t, /Earned so far 274,608\.29 \$6529/);
  assert.match(t, /Balance 21,620\.81/);
  assert.ok(!/Test currency|fake6529|Deleted/.test(t));
  // no switch: six months of vestRule 1, which never quite ends
  assert.match(t, /Released by \w{3} \d+ Jun [\d,]+\.\d\d/);
});

test("the other states", () => {
  assert.match(text({ chain: undefined }), /Reading the 6529 chain…/);
  assert.match(text({ chain: null }), /The 6529 chain isn't here yet\./);
  assert.match(text({ chain: chain({ state: "stopped", reason: "release_too_old" }) }), /Update to follow the chain\..*Daily TDH signing goes on\./);
  assert.match(text({ chain: chain({ state: "off", reason: "config" }) }), /The chain isn't running here\. It's turned off in config\.toml\./);
  const cu = text({ chain: chain({ state: "catching_up", catch_up: { have: 51880, target: 59300, seconds_left: 170 } }) });
  assert.match(cu, /Catching up with the chain\./);
  assert.match(cu, /in about 3 minutes/);
  assert.match(cu, /Block 51,880 of about 59,300/);
  const na = text({ chain: chain({ state: "before_start", start_day: 20777 }), awards: awards({ role: "watcher" }) });
  assert.match(na, /Authorize your key to earn awards\./);
  assert.match(na, /The 6529 chain starts Fri 20 Nov\. To vote on its blocks and earn \$fake6529, your wallet signs once more\./);
  assert.match(na, /How an award is released/);
  // no chain announced: nothing to sign for, and the plain example from Day 1
  const no = text({ chain: chain({ state: "before_start", start_day: null, network_id: null, head: null }), awards: awards({ role: "watcher" }) });
  assert.match(no, /The 6529 chain hasn't started\. ?Signing for it opens when a release announces the chain\. ?Nothing to do\./);
  assert.ok(!/Authorize for the chain/.test(no), "no button to a page with nothing to sign");
  const ex = no.split("How an award is released")[1];
  assert.match(ex, /Day 1/);
  assert.ok(!/is deleted/.test(ex), "nothing about balances that don't exist yet");
  // announced, its first day not set: signing is open
  assert.match(text({ chain: chain({ state: "before_start", start_day: null, head: null }), awards: awards({ role: "watcher" }) }), /The 6529 chain hasn't started\. To vote on its blocks/);
  // once it has started, the lede names the chain itself
  assert.match(text({ chain: chain(), awards: awards({ role: "watcher" }) }), /To vote on the 6529 chain's blocks and earn/);
  const stale = text({ chain: chain({ state: "no_peers" }), awards: awards(), awardsDays: days(3), transfers });
  assert.match(stale, /As of 14:32 UTC: no other validator is connected\./);
  assert.match(text({ chain: chain({ state: "stalled" }), awards: awards(), awardsDays: days(3), transfers }), /no block has become final since/);
});

test("before any award settles: when the key joins and the first part to spend", () => {
  const empty = awards({ spendable: "0", vesting: "0", next_payout: null, totals: { earned: "0", released: "0", fees_earned: "0", received: "0", sent: "0", fees_paid: "0", forfeited: "0" } });
  const c = chain({ head: { height: 300, slot: 300, time: T0 * 86400000 + 14 * 3600000 }, start_day: T0 });
  const t = text({ chain: c, awards: empty, awardsDays: days(0), transfers: { transfers: [] }, chainAuth: { joins_day: T0 + 1, first_spendable_day: T0 + 3 } });
  assert.match(t, /Your key joins the chain tomorrow, Sat 21 Nov\./);
  assert.doesNotMatch(t, /daily award budget|earn by voting/);
  assert.match(t, /No \$fake6529 yet\./);
  assert.match(t, /Your key joins the chain tomorrow, Sat 21 Nov\..*It earns from that day\. Your first \$fake6529 is available Mon 23 Nov after 00:04 UTC\./, "as the authorization's done screen says it");
  assert.match(t, /Why not the first day/);
  // the example stops at the switch too, as its caption says
  const ex = t.split("How an award is released")[1].split("Each day, 1/91")[0];
  assert.match(ex, /Released by Thu 31 Dec/);
  assert.match(ex, /Deleted Fri 1 Jan/);
  assert.ok(!/After 6 months/.test(ex));
});

test("the headline's one switch", () => {
  assert.equal(W.HEADLINE, "earned");
  assert.match(W.SWITCH_WORDS.deleted, /deleted/, "the deletion said plainly");
});

test("the last day before the switch: nothing more is released, and all of it is deleted", () => {
  const sw = 20819; // Fri 1 Jan 2027
  const c = chain({ head: { height: 1, slot: 1, time: (sw - 1) * 86400000 + 12 * 3600000 } });
  const a = awards({ next_payout: { day: sw, date: "2027-01-01", time: sw * 86400000 + 240000, amount: u(2719.99), first_day: sw - 1, last_day: sw - 1, expected: false } });
  const t = text({ chain: c, awards: a, awardsDays: days(3), transfers });
  assert.ok(!/released tomorrow/.test(t), "no release the chain won't make");
  assert.match(t, /On Fri 1 Jan all \$fake6529 is deleted, both the balance and what's still vesting\./);
  const fig = textOf(all(page({ chain: c, awards: a, awardsDays: days(3), transfers }).main, "svg.tl")[0]);
  assert.ok(!/Released by/.test(fig), "nothing is released by the switch from here");
  assert.match(fig, /Deleted Fri 1 Jan 247,518\.65/, "all of what's vesting");
});

test("two days before the switch: the one release left is the lede's, to the cent", () => {
  const sw = 20819; // 30 Dec, one release left (31 Dec at 00:04)
  const c = chain({ head: { height: 1, slot: 1, time: (sw - 2) * 86400000 + 14 * 3600000 } });
  // a next release whose cents round up in a split, but read 2,521.30 in the lede
  const V = 229438674519779420354567n, next = (V + 90n) / 91n;
  const a = awards({ vesting: V.toString(), next_payout: { day: sw - 1, date: "2026-12-31", time: (sw - 1) * 86400000 + 240000, amount: next.toString(), first_day: sw - 2, last_day: sw - 2, expected: false } });
  const t = text({ chain: c, awards: a, awardsDays: days(3), transfers });
  const lede = /([\d,]+\.\d\d) of it is released tomorrow/.exec(t)[1];
  const fig = textOf(all(page({ chain: c, awards: a, awardsDays: days(3), transfers }).main, "svg.tl")[0]);
  const vest = /Still vesting ([\d,]+\.\d\d)/.exec(t)[1];
  const del = /Deleted Fri 1 Jan ?([\d,]+\.\d\d)/.exec(fig)[1];
  const cents = (x) => BigInt(x.replace(/[,.]/g, ""));
  assert.equal(cents(lede) + cents(del), cents(vest), "the one release left, the payout the node names, and what's deleted add up to what's vesting");
});

test("the transfer list: fees with two decimals, kept with their dot", () => {
  const v = page({ chain: chain(), awards: awards(), awardsDays: days(3), transfers });
  const t = textOf(v.main);
  assert.match(t, /· fee 0\.22/);
  assert.ok(!/fee 0\.2201/.test(t));
  const keep = [...all(v.main, "span")].find((s) => (s.getAttribute("class") || "").split(" ").includes("nowrap") && /fee/.test(textOf(s)));
  assert.ok(keep, "the dot and the fee wrap together");
  assert.match(t, /Where fees earned come from/);
});

test("the timeline's dates keep clear of each other, at every width", () => {
  for (const day of [20793, 20797, 20801, 20805, 20817]) {
    const v = page({ chain: chain({ head: { height: 1, slot: 1, time: day * 86400000 + 14 * 3600000 } }), awards: awards(), awardsDays: days(3), transfers });
    for (const svg of all(v.main, "svg.tl")) {
      const xs = [...all(svg, "text")].filter((x) => (x.getAttribute("class") || "") === "tl-ax").map((x) => Number(x.getAttribute("x"))).sort((p, q) => p - q);
      for (let i = 1; i < xs.length; i++) assert.ok(xs[i] - xs[i - 1] >= 20, `day ${day}, ${svg.getAttribute("class")}: dates at ${xs[i - 1]} and ${xs[i]}`);
    }
  }
});

test("after the switch: only the $6529 days, and yesterday only when it was", () => {
  const sw = 20819;
  const after = chain({ currency: { symbol: "$6529", asset_id: "0x34c9", decimals: 18, test: false }, switch: { day: sw, date: "2027-01-01", to_symbol: "$6529" }, head: { height: 1, slot: 1, time: (sw + 3) * 86400000 + 9 * 3600000 } });
  const mixed = { account: "0x7a3f", days: [sw + 1, sw, sw - 1, sw - 2].map((d, i) => ({ ...days(1).days[0], day: d, award: { total: u(100 + i), blocks_part: "0", votes_part: u(100 + i) } })) };
  const t = text({ chain: after, awards: awards(), awardsDays: mixed, transfers });
  // the timeline starts at the oldest $6529 day
  assert.equal(W.timelineSeries({ chain: after, awards: awards() }, W.inCurrency(after, mixed.days)).first, sw);
  assert.ok(!/Thu 31 Dec|Wed 30 Dec/.test(t.split("Each day")[1].split("Sent and received")[0]), "no $fake6529 day in the $6529 table");
});

test("after the switch: each day's own currency decides, as the node marks it", () => {
  const sw = 20819;
  const after = chain({ currency: { symbol: "$6529", asset_id: "0x34c9", decimals: 18, test: false }, switch: { day: sw, date: "2027-01-01", to_symbol: "$6529" }, head: { height: 1, slot: 1, time: (sw + 2) * 86400000 + 9 * 3600000 } });
  const marked = { account: "0x7a3f", days: [[sw + 1, "$6529"], [sw, "$6529"], [sw - 1, "$fake6529"]].map(([d, cur], i) => ({ ...days(1).days[0], day: d, currency: cur, award: { total: u(200 + i), blocks_part: "0", votes_part: u(200 + i) } })) };
  assert.deepEqual(W.inCurrency(after, marked.days).map((d) => d.day), [sw + 1, sw]);
  const t = text({ chain: after, awards: awards(), awardsDays: marked, transfers });
  assert.equal(W.timelineSeries({ chain: after, awards: awards() }, W.inCurrency(after, marked.days)).first, sw);
  assert.ok(!/Thu 31 Dec/.test(t.split("Each day")[1].split("Sent and received")[0]), "the $fake6529 day stays out");
  // before the switch every day is $fake6529, and all of them count
  const before = days(3).days.map((d) => ({ ...d, currency: "$fake6529" }));
  assert.equal(W.inCurrency(chain(), before).length, 3);
});

test("the table's vesting says what the card and the lede say", () => {
  const t = text({ chain: chain(), awards: awards(), awardsDays: days(3), transfers });
  const hero = /Still vesting ([\d,]+\.\d\d)/.exec(t)[1];
  const firstRow = t.split("Fees earned Still vesting")[1];
  assert.ok(firstRow.includes(hero), "the newest row's still vesting is the hero's figure");
});

// ---------------------------------------------------------------- payouts that hold several days
// The spec's own cases (P61 7.4 and 7.5, vectors section 7,
// offRosterLog's nextPayout): X on the roster, paid day 20779 for 20778;
// Z5 off the roster, paid around 20781 for 20774 to 20780 by the
// best-effort walk; Z3 rejoined, paid 20783 for 20776 to 20782.
const at = (day, h = 14) => chain({ head: { height: 1, slot: 1, time: day * 86400000 + h * 3600000 } });
// the settled days before an account left the roster on `leftDay`, each
// paid the morning after: the days since aren't listed until a payout
// settles them (P61 7.4; API-SAMPLES 3)
const walked = (today, leftDay) => ({ account: "0x7a3f", days: Array.from({ length: 7 }, (_, i) => {
  const day = leftDay - 1 - i;
  return { ...days(1).days[0], day, award: { total: "0", blocks_part: "0", votes_part: "0" }, released: u(380 - i), paid_day: day + 1 };
}) });

test("off the roster: the walk's estimate said as expected, why, and the way back", () => {
  const np = { day: 20781, date: "2026-11-24", time: 20781 * 86400000 + 240000, amount: u(2650.11), first_day: 20774, last_day: 20780, expected: true };
  const t = text({ chain: at(20780), awards: awards({ next_payout: np }), awardsDays: walked(20780, 20774), transfers });
  assert.match(t, /About 2,650 of it should reach you around Tue 24 Nov\./, "the walk's estimate, rounded as 'about' says");
  assert.ok(!/released tomorrow/.test(t), "never a fixed date off the roster");
  // without the node's roster days, what happened in general
  // the next release (signing on): it rejoins by its own key
  assert.match(t, /Your validator isn't validating on the chain\. It rejoins by itself once it's up to date\./);
  assert.match(t, /Why not every morning/);
  assert.ok(!/Authorize again/.test(t), "a lapse needs nothing from the holder");
  assert.match(t, /While it isn't validating, each day's release reaches you at the next payout\./);
  // with them, the days themselves
  const roster = { on: false, since_day: null, last_vote_day: 20767, left_day: 20774 };
  assert.match(text({ chain: at(20780), awards: awards({ next_payout: np, roster }), awardsDays: walked(20780, 20774), transfers }),
    /Your validator last voted on Tue 10 Nov and left the chain's validators on Tue 17 Nov\. It rejoins by itself once it's up to date\./);
  const v = page({ chain: at(20780), awards: awards({ next_payout: np }), awardsDays: walked(20780, 20774), transfers });
  assert.ok(![...all(v.main, "a")].some((a) => /Authorize again/.test(textOf(a))), "a lapse rejoins by itself: nothing to sign");
  // the days the next payout holds: one row from next_payout, a running
  // total since the day it left, the walk's estimate
  assert.match(t, /Since Tue 17 Nov ?Since 17 Nov ?not paid yet ?– ?about 2,650/);
  assert.equal((t.match(/not paid yet/g) || []).length, 1);
  assert.match(t, /today: not validating, so your validator earns nothing\./);
  assert.match(t, /Each day's award starts vesting/);
  assert.doesNotMatch(t, /daily award budget/);
});

test("off the roster, a payout later than expected says so and that it is still coming", () => {
  const np = { day: 20781, date: "2026-11-24", time: 0, amount: u(2650.11), first_day: 20774, last_day: 20780, expected: true };
  const t = text({ chain: at(20783), awards: awards({ next_payout: np }), awardsDays: walked(20783, 20774), transfers });
  assert.match(t, /About 2,650 of it was expected around Tue 24 Nov and is still coming\./);
});

test("on the roster: one day, or the span of a walk that caught up", () => {
  const one = { day: 20779, date: "2026-11-22", time: 0, amount: u(2719.99), first_day: 20778, last_day: 20778, expected: false };
  assert.match(text({ chain: at(20778), awards: awards({ next_payout: one }), awardsDays: days(3), transfers }), /2,719\.99 of it is released tomorrow after 00:04 UTC\./);
  // rejoined: its pending days are paid at its next settle
  const rejoined = { day: 20783, date: "2026-11-26", time: 0, amount: u(2719.99), first_day: 20776, last_day: 20782, expected: false };
  const t = text({ chain: at(20782), awards: awards({ next_payout: rejoined }), awardsDays: days(3), transfers });
  assert.match(t, /2,719\.99 of it, for Thu 19 to Wed 25 Nov, reaches you tomorrow after 00:04 UTC\./);
  assert.match(t, /Thu 19 to Wed 25 Nov ?19 to 25 Nov ?paid tomorrow ?– ?2,719\.99/, "the pending week as one row");
  assert.ok(!/not validating|isn't validating/.test(t), "back on the roster, no off-roster line");
  // with the node's roster days, the day it earns from again
  const back = text({ chain: at(20782), awards: awards({ next_payout: rejoined, roster: { on: true, since_day: 20782, last_vote_day: 20781, left_day: null } }), awardsDays: days(3), transfers });
  assert.match(back, /Your validator is validating again and earning from Wed 25 Nov\./);
  // its newest settled day was off the roster and earned nothing: no earn line
  const zero = { account: "0x7a3f", days: [{ ...days(1).days[0], day: 20775, award: { total: "0", blocks_part: "0", votes_part: "0" } }] };
  assert.ok(!/Your validator earned 0\.00/.test(text({ chain: at(20782), awards: awards({ next_payout: rejoined }), awardsDays: zero, transfers })));
  // a day later than tomorrow names its day
  assert.match(text({ chain: at(20777), awards: awards({ next_payout: one }), awardsDays: days(3), transfers }), /is released Sun 22 Nov after 00:04 UTC\./);
});

test("a payout that paid several days: one row that says when, and a bracket under them in the chart", () => {
  const week = [20782, 20781, 20780, 20779, 20778, 20777, 20776].map((day) => ({ ...days(1).days[0], day, paid_day: 20783 }));
  const before = [20775, 20774].map((day) => ({ ...days(1).days[0], day, paid_day: day + 1 }));
  const one = { day: 20784, date: "2026-11-27", time: 0, amount: u(812.4), first_day: 20783, last_day: 20783, expected: false };
  const today = { ...awards().today, day: 20783, date: "2026-11-26" };
  const v = page({ chain: at(20783), awards: awards({ next_payout: one, today }), awardsDays: { account: "0x7a3f", days: [...week, ...before] }, transfers });
  const t = textOf(v.main);
  assert.match(t, /Thu 19 to Wed 25 Nov ?19 to 25 Nov ?paid today/);
  assert.match(t, /Tue 17 Nov 0\.00|Tue 17 Nov [\d,]+\.\d\d/, "a day paid the morning after keeps its own row");
  assert.ok(!/Tue 17 Nov ?paid/.test(t), "and no paid mark");
  const brackets = [...all(v.main, ".dc-pay")];
  assert.equal(brackets.length, 3, "one in each chart width: wide, mid and narrow");
  assert.match(textOf(brackets[0]), /Paid together on Thu 26 Nov/);
  assert.match(t, /Paid together/, "the legend names it");
  // daily payouts draw no bracket
  const daily = page({ chain: at(20783), awards: awards({ next_payout: one, today }), awardsDays: { account: "0x7a3f", days: before }, transfers });
  assert.equal([...all(daily.main, ".dc-pay")].length, 0);
  assert.ok(!/Paid together/.test(textOf(daily.main)));
});

test("a listed day with nothing to pay reads as paid, never pending", () => {
  const list = [{ ...days(1).days[0], day: 20780, released: "0", fees: "0", paid_day: null }, { ...days(1).days[0], day: 20779, paid_day: 20780 }];
  const t = text({ chain: at(20781), awards: awards(), awardsDays: { account: "0x7a3f", days: list }, transfers });
  assert.ok(!/not paid yet/.test(t));
  assert.equal(W.payoutRows(list).length, 2);
});

test("the day rows group only days one payout paid together", () => {
  const list = [20780, 20779, 20778].map((day) => ({ ...days(1).days[0], day, paid_day: day + 1 }));
  assert.equal(W.payoutRows(list).length, 3, "a daily payout keeps a row a day");
  const week = [20780, 20779, 20778].map((day) => ({ ...days(1).days[0], day, released: u(10), paid_day: 20781 }));
  const g = W.payoutRows(week);
  assert.equal(g.length, 1);
  assert.equal(g[0].first, 20778);
  assert.equal(g[0].released, 3000n * 10n ** 16n, "the released of the three days, summed");
  assert.equal(W.spanWords(20778, 20780), "Sat 21 to Mon 23 Nov");
  assert.equal(W.spanWords(20784, 20788), "Fri 27 Nov to Tue 1 Dec");
});


test("rc.16: Awards for a validator not on the chain says it joins with the next update, with no signing button", () => {
  Q.setChainSigning(false);
  try {
    const reg = text({ chain: chain(), awards: awards({ role: "watcher" }), status: { keys: [{ key: {}, granted_for: "0x7a3f" }] } });
    assert.match(reg, /Your validator joins with the next update\./);
    assert.match(reg, /From then it earns \$fake6529 on the 6529 chain\. Until then, daily TDH signing goes on as before\./);
    assert.ok(!/Authorize for the chain/.test(reg));
    const unreg = text({ chain: chain(), awards: awards({ role: "watcher" }), status: { keys: [{ key: {}, granted_for: null }] } });
    assert.match(unreg, /Authorize your validator first\./);
    assert.match(unreg, /Open Keys/);
    // left out of the first roster for signing no daily TDH that week: Open
    // Network while it still doesn't, "Nothing to do." once it does
    const quiet = (last, weight) => text({ chain: chain(), awards: awards({ role: "watcher" }), status: { today: 20779, keys: [{ key: {}, granted_for: "0x7a3f", last_signed_day: last, weight }] }, chainAuth: { state: "none", keys: [], left_out: { reason: "not_on_daily_roster", tdh_day: 20768 } } });
    const off = quiet(20760, null), on = quiet(20778, 5000);
    assert.match(off, /Your validator isn't on the chain\./);
    assert.match(off, /It signed no daily TDH in the week to Thu 12 Nov\. Once it signs, it joins with the next update\./);
    assert.match(off, /Check that it's online and connected to other validators, on Network\./);
    assert.match(off, /Open Network/);
    assert.doesNotMatch(off, /Nothing to do|Open Keys/);
    assert.match(on, /It does now, so it joins with the next update\./);
    assert.match(on, /Nothing to do\./);
    assert.doesNotMatch(on, /Open Network/);
  } finally { Q.setChainSigning(true); }
});

test("off the roster in rc.16: it rejoins with the next update; the holder's own leave and a rejoin with no vote are their own states", () => {
  const np = { day: 20781, date: "2026-11-24", time: 20781 * 86400000 + 240000, amount: u(2650.11), first_day: 20774, last_day: 20780, expected: true };
  const roster = { on: false, since_day: null, last_vote_day: 20773, left_day: 20774 };
  const base = { chain: at(20780), awards: awards({ next_payout: np, roster }), awardsDays: walked(20780, 20774), transfers };
  Q.setChainSigning(false);
  try {
    const t = text(base);
    assert.match(t, /Your validator last voted on Mon 16 Nov and left the chain's validators on Tue 17 Nov\. It rejoins the chain with the next update\./);
    assert.ok(!/Authorize again/.test(t));
    // the holder took it off the chain: an authorization naming no keys
    const left = text({ ...base, chainAuth: { state: "left", auth_version: 1795300000000, keys: [], left_day: 20774 } });
    assert.match(left, /Your wallet took your validator off the chain on Tue 17 Nov\. Your wallet can't authorize it again from this version\./);
  } finally { Q.setChainSigning(true); }
  // the next release: the leave asks for the wallet; a rejoin with no vote says what to check
  const left2 = text({ ...base, chainAuth: { state: "left", auth_version: 1795300000000, keys: [], left_day: 20774 } });
  assert.match(left2, /It stays off until your wallet authorizes it again\./);
  assert.match(left2, /Authorize again/);
  const relapse = text({ ...base, awards: awards({ next_payout: np, roster: { on: false, since_day: null, last_vote_day: 20770, left_day: 20779, rejoined_day: 20772 } }) });
  assert.match(relapse, /Your validator rejoined on Sun 15 Nov but none of its votes reached the chain, so it left again\./);
  assert.match(relapse, /Check that it's online and connected to other validators, on Network\./);
});

test("a replaced payment's row says it wasn't sent", () => {
  const S = { chain: chain(), awards: awards(), transfers: { transfers: [{ ...transfers.transfers[0], state: "replaced", fee: null }], more: false } };
  assert.match(text(S), /−5,000\.00\s*Replaced, not sent/);
});

test("a waiting row the validator's queue dropped says it wasn't sent, not waiting", () => {
  const row = (error) => ({ ...transfers.transfers[0], state: "waiting_for_block", fee: null, height: null, final_time: null, error });
  const at = (error) => text({ chain: chain(), awards: awards(), transfers: { transfers: [row(error)], more: false } });
  assert.match(at({ code: "0x0305", detail: 0x010d0000, words: "Fees rose past the most it was signed for before a block took it." }), /−5,000\.00\s*Dropped, not sent/);
  assert.match(at({ code: "0x0303", detail: 0, words: "No block took it within its hour." }), /−5,000\.00\s*Expired, not sent/);
  assert.match(at(null), /−5,000\.00\s*Waiting for a block/);
});

test("a final row rebuilt from stored blocks says its result wasn't kept", () => {
  const S = { chain: chain(), awards: awards(), transfers: { transfers: [{ ...transfers.transfers[0], fee: null, result_recorded: false }], more: false } };
  assert.match(text(S), /−5,000\.00\s*Final, result not kept/);
  assert.doesNotMatch(text(S), /fee 0\./);
});

// Rule version 3's linear vesting (vestRule 2) from a node that gives no
// schedule, one before rc.18: no curve, the next payout as "—", one plain
// line; the blocks line says who makes blocks; rule version 1's page is as
// it was.
const rv3 = (o = {}) => chain({ rule_version: 3, proposes: true, proposes_why: null, rules: { vest_divisor: 90, vest_dust: E.toString(), vest_rule: 2 }, ...o });
// What the node gives under vestRule 2: from today (T0 + 20), what is
// released by each day, 90 of them, ending on all of `vesting`, as a run of
// equal awards a day leaves it. Its first figure is the next payout.
const V = BigInt(u(247518.65));
const linear = (o = {}) => {
  const released = Array.from({ length: 90 }, (_, n) => (V * BigInt(n + 1) * BigInt(179 - n) / 8100n).toString());
  return awards({ projection: { from_day: T0 + 20, released }, next_payout: { ...awards().next_payout, amount: released[0] }, ...o });
};

test("Awards under vestRule 2: the fallback for a node that gives no linear schedule", () => {
  const S = { chain: rv3(), awards: awards(), awardsDays: days(17), transfers };
  const t = text(S);
  assert.match(t, /Still vesting 247,518\.65 Next payout: —\./, "no rule version 1 figure for the next payout");
  assert.match(t, /Awards now release in equal parts over 90 days\. This page can't show the schedule of what's vesting right now\./);
  assert.match(t, /Each award is released in equal parts over 90 days, one part each day at 00:04 UTC\./);
  assert.doesNotMatch(t, /1\/91|63%|about half of it in 9 weeks|2,719\.99/, "none of rule version 1's vesting words or figures");
  const fig = textOf(all(page(S).main, "svg.tl")[0]);
  assert.doesNotMatch(fig, /Deleted|All released|Released by/, "no end the page can't work out");
  assert.match(textOf(all(page({ chain: chain(), awards: awards(), awardsDays: days(17), transfers }).main, "svg.tl")[0]), /Deleted Fri 1 Jan/, "rule version 1 draws it");
  // the pending row of a payout of several days: "—" too
  const several = awards({ next_payout: { ...awards().next_payout, first_day: T0 + 17, last_day: T0 + 20 } });
  assert.match(text({ chain: rv3(), awards: several, awardsDays: days(17), transfers }), /paid tomorrow ?– ?—/);
  // Once the node gives the schedule, the fallback is off.
  assert.doesNotMatch(text({ ...S, awards: linear() }), /Next payout: —|shows the new schedule in the next update/);
  // Rule version 1: the page as it was.
  const v1 = text({ chain: chain(), awards: awards(), awardsDays: days(17), transfers });
  assert.match(v1, /2,719\.99 of it is released tomorrow after 00:04 UTC\./);
  assert.match(v1, /1\/91 of what's vesting is released to you, rounded up\. About 63% of an award is released after 3 months\./);
  assert.doesNotMatch(v1, /Next payout: —|Each slot's block goes/);
});

// Rule version 3's linear vesting with the node's schedule (GET /awards
// `projection`): the curve is the node's, the marks and the caption are
// vestRule 2's, and the next payout is the node's, its first figure.
const C = await import("../assets/chain.js");
// an amount as a regular expression: its points and commas literal
const esc = (s) => s.replace(/[.,]/g, "\\$&");

test("Awards under vestRule 2: the node's schedule, to the switch", () => {
  const S = { chain: rv3(), awards: linear(), awardsDays: days(17), transfers };
  const v = page(S);
  const t = textOf(v.main);
  const rel = S.awards.projection.released;
  assert.match(t, new RegExp(`Still vesting 247,518\.65 ${esc(C.amount(rel[0]))} of it is released tomorrow after 00:04 UTC\.`));
  assert.equal(all(v.main, ".tl-rel.f").length, 4, "the dashed release, at each width");
  // the switch on Fri 1 Jan: the last release paid before it is the 21st,
  // and the rest is deleted then
  const fig = textOf(all(v.main, "svg.tl")[0]);
  const cents = (x) => BigInt(x.replace(/[,.]/g, ""));
  const del = /Deleted Fri 1 Jan ?([\d,]+\.\d\d)/.exec(fig)[1];
  assert.equal(cents(C.amount(rel[20])) + cents(del), cents("247,518.65"), "released by the switch and deleted add up to what's vesting");
  assert.match(t, /Each day's award is released to you in equal parts over 90 days\./);
  assert.match(t, /On Fri 1 Jan all \$fake6529 is deleted/);
  assert.match(t, /Each award is released in equal parts over 90 days, one part each day at 00:04 UTC\./);
  assert.doesNotMatch(t, /1\/91|63%|9 weeks|After 3 months|Next payout: —/, "none of rule version 1's words");
});

test("Account under vestRule 2 after the switch: the day all of it is released", () => {
  const after = rv3({ currency: { symbol: "$6529", asset_id: "0x34c9", decimals: 18, test: false }, switch: null });
  const figs = (a) => all(page({ chain: after, awards: a, awardsDays: days(3), transfers }).main, "svg.tl").map((x) => textOf(x));
  const figure = (a) => figs(a)[0];
  const rel = linear().projection.released;
  assert.match(figure(linear()), /All released by Wed 10 Mar/, "the last release, 90 days on");
  // the end's words have room at every width
  for (const f of figs(linear())) assert.match(f, /All released by Wed 10 Mar/);
  assert.doesNotMatch(figure(linear()), /Apr|May|Jun/, "the timeline ends when all of it is released");
  assert.match(text({ chain: after, awards: linear(), awardsDays: days(3), transfers }), /Each day's award is released to you in equal parts over 90 days\./);
  // all of it released sooner: the end comes sooner
  const ends = (n) => linear({ projection: { from_day: T0 + 20, released: [...rel.slice(0, n - 1), V.toString()] } });
  assert.match(figure(ends(40)), /All released by Tue 19 Jan/);
  assert.match(figure(ends(20)), /All released by Wed 30 Dec/);
  // nothing vesting: no end to name
  assert.doesNotMatch(figure(linear({ vesting: "0", projection: { from_day: T0 + 20, released: [] } })), /All released/);
  // the node's day a day ahead of the page's (around midnight): the
  // timeline runs a day longer, so it still reaches all of it; a day
  // behind, it ends a day sooner
  assert.match(figure(linear({ projection: { from_day: T0 + 21, released: rel } })), /All released by Thu 11 Mar/);
  assert.match(figure(linear({ projection: { from_day: T0 + 19, released: rel } })), /All released by Tue 9 Mar/);
});

test("under vestRule 2 the end's words have room at every width, wherever the end falls", () => {
  const after = rv3({ currency: { symbol: "$6529", asset_id: "0x34c9", decimals: 18, test: false }, switch: null });
  const rel = linear().projection.released;
  for (const n of [31, 37, 38, 45, 60, 73, 90]) {
    const a = linear({ projection: { from_day: T0 + 20, released: [...rel.slice(0, n - 1), V.toString()] } });
    for (const svg of all(page({ chain: after, awards: a, awardsDays: days(3), transfers }).main, "svg.tl")) {
      assert.match(textOf(svg), /All released by /, `end on day ${n}, ${svg.getAttribute("class")}`);
      assert.match(textOf(svg), /Still vesting 247,518\.65/, `end on day ${n}, ${svg.getAttribute("class")}`);
    }
  }
});

test("the node's schedule, read from the day it counts from", () => {
  const p = { from_day: 100, released: ["5", "9", "12"] };
  const totals = (q, today, n) => C.nodeProjection(q, today, n).map((x) => x.total);
  assert.deepEqual(totals(p, 100, 5), [5n, 9n, 12n, 12n, 12n], "nothing more after its last figure");
  assert.deepEqual(totals(p, 101, 3), [9n, 12n, 12n], "the node's head a day behind the page's");
  assert.deepEqual(totals(p, 99, 3), [0n, 5n, 9n], "a day ahead");
  assert.deepEqual(totals({ from_day: 100, released: [] }, 100, 2), [0n, 0n]);
  assert.equal(C.linearFallback(rv3(), linear()), false);
  assert.equal(C.linearFallback(rv3(), awards()), true, "an older node's answer");
  assert.equal(C.linearFallback(chain(), awards()), false, "vestRule 1");
  // one award's equal parts: 10 over 3 days is 3, 3 and the 4 left
  assert.deepEqual(C.linearProjection("10", 4, 3).map((x) => x.total), [3n, 6n, 10n, 10n]);
});

test("the example under vestRule 2: one award in equal parts over 90 days, from any node", () => {
  // no chain announced: the plain example, from its Day 1
  const S = { chain: rv3({ state: "before_start", start_day: null, network_id: null, head: null }), awards: awards({ role: "watcher" }) };
  const t = text(S);
  const ex = t.split("How an award is released")[1];
  assert.match(ex, /After 1 month 3,333\.33/);
  assert.match(ex, /All of it after 90 days: ?10,000\.00/);
  assert.match(ex, /1 month.*2 months.*90 days/);
  assert.match(ex, /Every morning at 00:04 UTC a part of each award is released to you, all of it 90 days after it starts vesting\./);
  assert.doesNotMatch(ex, /3 months|6 months|9 weeks|next update/);
  assert.ok(all(page(S).main, ".rf-line").length > 0, "drawn: it needs nothing from the node");
  // with the chain under way, it stops at the switch as the holder's does
  const run = text({ chain: rv3(), awards: awards({ role: "watcher" }) }).split("How an award is released")[1];
  assert.match(run, /Released by Thu 31 Dec: ?2,333\.33/);
  assert.match(run, /Deleted Fri 1 Jan ?7,666\.67/, "10,000.00 less the 2,333.33 released");
});

// Before rule version 3's day, while it is pending: one line says the day
// vesting moves to equal parts; rule version 1's figures stay until then.
test("Awards before rule version 3's day: the change is named", () => {
  const pending = [{ rule_version: 3, day: T0 + 25, date: "2026-12-15", slot: 0, time: 0 }];
  const t = text({ chain: chain({ switch: null, currency: { symbol: "$6529", asset_id: "0x6529", decimals: 18, test: false }, pending }), awards: awards(), awardsDays: days(17), transfers });
  assert.match(t, /From Tue 15 Dec, what's vesting then and each new award are released in equal parts over 90 days\./);
  assert.match(t, /2,719\.99 of it is released tomorrow after 00:04 UTC\./, "rule version 1's figures until then");
  const none = text({ chain: chain({ switch: null, currency: { symbol: "$6529", asset_id: "0x6529", decimals: 18, test: false }, pending: [] }), awards: awards(), awardsDays: days(17), transfers });
  assert.doesNotMatch(none, /each award is released in equal parts/);
});

// "Roster" is the chain's word, not the holder's (14 Nov 2026:
// "wtf does on the roster mean"): Account says what's true in plain words
// in every state the page draws.
test("Account never says roster", () => {
  const np = { day: 20781, date: "", time: 0, amount: u(4100), first_day: 20774, last_day: 20780, expected: true };
  for (const S of [
    { chain: chain(), awards: awards(), awardsDays: days(17), transfers },
    { chain: at(20780), awards: awards({ next_payout: np, roster: { on: false, since_day: null, last_vote_day: 20767, left_day: 20774 } }), awardsDays: walked(20780, 20774), transfers },
    { chain: at(20782), awards: awards({ roster: { on: true, since_day: 20782, last_vote_day: 20781, left_day: null } }), awardsDays: days(3), transfers },
  ]) assert.doesNotMatch(text(S), /roster/i);
});
