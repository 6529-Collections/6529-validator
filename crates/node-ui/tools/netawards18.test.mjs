// rc.18, network awards (assets/netawards.js): every kind of day from the
// node's answers in API-READ.md's shapes (tools/netawards-stories.mjs), the
// figures exactly the node's paid ones, the calculation's lines shown only
// where they give the paid figure, the marks for days paid together, part
// paid and not recorded, the way to every day, and nothing read from
// anywhere but this validator.
//
//   node --test crates/node-ui/tools/netawards18.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const N = await import("../assets/netawards.js");
const { amount } = await import("../assets/chain.js");
const X = await import("./netawards-stories.mjs");
const { STORIES, readAll, dayAnswer, DAYS, MINE, SETTLED, TODAY, LUMP, BEFORE, ODD, F } = X;

const went = [];
const actions = { go: (p) => went.push(p), rerender() {} };
async function page(name, extra = {}) {
  const st = STORIES[name];
  const S = await readAll(st.path, st.o || {});
  Object.assign(S, extra);
  const v = N.netAwardsPage(S, actions);
  return { S, v, main: v.main, t: words(v.main) };
}
const words = (n) => textOf(n).replace(/\s+/g, " ").trim();
const section = (main, cls) => all(main, `section.${cls}`)[0];
// all() with descendants: "details.na-pick a.na-pc" (dom.mjs matches one
// selector at a time)
const q = (root, sel) => sel.replace(/>/g, " ").split(/\s+/).filter(Boolean).reduce((roots, s) => roots.flatMap((r) => [...all(r, s)]).filter((x, i, a) => a.indexOf(x) === i), [root]);
const sum = (xs) => xs.reduce((a, b) => a + BigInt(b), 0n);
const re = (t) => new RegExp(t.replace(/[.*+?^${}()|[\]\\$]/g, "\\$&"));
const ME = F.account;
// accounts as the page shortens them: yours, and the one with the most keys
const G = await import("./netawards-gen.mjs");
const sh = (a) => `${a.slice(0, 6)}…${a.slice(-4)}`;
const YOU = sh(ME), BIG = sh(G.addressOf("big"));
const mineOf = (j) => j.keys.filter((k) => k.account === ME && k.paid && k.key_id != null);

test("the paths: a day, or the newest settled day", () => {
  assert.equal(N.dayOfPath("/awards/network/20798"), 20798);
  assert.equal(N.dayOfPath("/awards/network"), null);
  assert.equal(N.dayOfPath("/awards/network/x"), null);
  assert.ok(N.isPage("/awards/network") && N.isPage("/awards/network/20798"));
  assert.ok(!N.isPage("/awards") && !N.isPage("/awards/network/") && !N.isPage("/awards/network/1234567890"));
  assert.equal(N.API.day(20798, null), "/api/v1/awards/network/day/20798?limit=1000");
  assert.equal(N.API.blocks(20798, 5), "/api/v1/awards/network/day/20798/blocks?limit=60&after_slot=5");
  assert.equal(N.API.days(20770), "/api/v1/awards/network/days?limit=64&to=20770");
  assert.equal(N.API.mine(20770, 20790), "/api/v1/awards/days?from=20770&to=20790");
  // app.js shows the page there, and reads its own for it
  const app = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
  assert.match(app, /if \(isNetPage\(p\)\) return netAwardsPage\(S, A\);/);
  assert.match(app, /if \(node && netPath\) netReads\(S, get\);/);
  const routes = readFileSync(new URL("../src/routes.rs", import.meta.url), "utf8");
  assert.match(routes, /"\/awards\/network",/);
  assert.match(routes, /strip_prefix\("\/awards\/network\/"\)/);
});

test("accounts gather their keys: the node's paid figures summed, ranked by what was paid", () => {
  const j = dayAnswer(SETTLED);
  const v = N.readDay(j);
  const keysOf = (acct) => j.keys.filter((k) => k.account.toLowerCase() === acct.toLowerCase() && k.key_id != null);
  for (const a of v.accounts.slice(0, 20)) {
    assert.equal(a.paid.total, sum(keysOf(a.account).map((k) => k.paid.award.total)), a.account);
    assert.equal(a.paid.blocks, sum(keysOf(a.account).map((k) => k.paid.award.blocks_part)));
    assert.equal(a.blocks, keysOf(a.account).reduce((x, k) => x + k.blocks, 0));
    assert.equal(a.keys.length, keysOf(a.account).length, "the own bucket's row is no key");
  }
  for (let i = 1; i < v.accounts.length; i++) assert.ok(v.accounts[i - 1].paid.total >= v.accounts[i].paid.total);
  assert.deepEqual(v.accounts.map((a) => a.rank), v.accounts.map((_, i) => i + 1));
  assert.equal(v.accounts.length, j.earners.accounts);
  assert.equal(sum(v.accounts.map((a) => a.paid.total)), BigInt(j.paid.award.total), "every account's pay is the day's");
});

test("an account is one whatever the letters' case, and an identity's 64-hex ID is an account", () => {
  const id = "0x" + "ab".repeat(32);
  const paid = (n) => ({ award: { total: `${n}000000000000000000`, blocks_part: `${n}000000000000000000`, votes_part: "0" }, parts: {}, released: "0", fees: "0", forfeited: "0", credit_fees: "0", unvested: "0" });
  const v = N.readDay({ day: 1, state: "settled", final: true, recorded: { awards: "all", blocks: "all", votes: "all" }, paid: paid(10), paid_for: { first_day: 1, last_day: 1 }, paid_with: [],
    keys: [{ key_id: "0x01", key_code: "00000001", account: "0xAbCd000000000000000000000000000000000001", blocks: 2, votes: 1, vote_weight: "5", paid: paid(3) },
      { key_id: "0x02", key_code: "00000002", account: "0xabcd000000000000000000000000000000000001", blocks: 1, votes: 1, vote_weight: "5", paid: paid(2) },
      { key_id: "0x03", key_code: "00000003", account: id, blocks: 3, votes: 1, vote_weight: "9", paid: paid(6) }] });
  assert.equal(v.accounts.length, 2);
  assert.equal(v.accounts[0].account, id);
  assert.equal(v.accounts[1].paid.total, 5n * 10n ** 18n);
  assert.equal(v.accounts[1].keys.length, 2);
});

test("a settled day: the network's paid figure is the headline, you at the right", async () => {
  const { main, t } = await page("settled");
  const j = dayAnswer(SETTLED);
  assert.equal(words(all(main, ".na-big")[0]), `${amount(j.paid.award.total)} $fake6529`);
  assert.match(t, re(`The network earned ${amount(j.paid.award.total)} $fake6529 1,755 blocks in 2,880 slots · ${j.earners.accounts} wallets earned`));
  assert.match(words(all(main, ".na-chips")[0]), /^Settled$/);
  const you = words(all(main, ".na-you")[0]);
  assert.match(you, re(`You ${YOU} ${amount(sum(mineOf(j).map((k) => k.paid.award.total)).toString())}`));
  assert.match(you, /2nd of 156 · 25\.4% of the day How it was calculated/);
  // the one graphic: what was paid for blocks and for votes, a tile an account
  const fig = all(main, "figure.na-fig")[0];
  const ft = words(fig);
  assert.match(ft, re(`Who earned it You Other wallets For making blocks ${amount(j.paid.award.blocks_part)}`));
  assert.match(ft, re(`For voting ${amount(j.paid.award.votes_part)}`));
  assert.equal(q(fig, "svg.na-tmsvg.fig-w rect.tm-me").length, 2, "your tile in each field");
  const v = N.readDay(j);
  const others = (f) => v.accounts.filter((a) => a.paid[f] > 0n && a.account !== ME).length;
  assert.equal(q(fig, "svg.na-tmsvg.fig-w rect.tm-o").length, others("blocks") + others("votes"), "every other account paid has a tile");
  assert.equal(q(fig, "svg.na-tmsvg.fig-n rect.tm-me").length, 2, "and on a phone");
});

test("the calculation: your share of the blocks and of the vote weight, and the node's paid figures as results", async () => {
  const { main } = await page("settled");
  const j = dayAnswer(SETTLED);
  const calc = all(main, "details#calc")[0];
  const mine = mineOf(j);
  const bp = sum(mine.map((k) => k.paid.award.blocks_part)), vp = sum(mine.map((k) => k.paid.award.votes_part)), tot = sum(mine.map((k) => k.paid.award.total));
  const blocks = mine.reduce((x, k) => x + k.blocks, 0), w = sum(mine.map((k) => k.vote_weight));
  assert.equal(bp + vp, tot);
  assert.match(words(calc), re(`How your ${amount(tot.toString())} was calculated`));
  const steps = q(calc, "ol.na-steps li");
  assert.equal(steps.length, 4);
  const r = (i) => textOf(all(steps[i], ".na-sr")[0]);
  assert.equal(r(0), amount(j.paid.award.total), "what the network was paid");
  assert.equal(r(1), amount(bp.toString()), "your blocks part, as paid");
  assert.equal(r(2), amount(vp.toString()), "your votes part, as paid");
  assert.equal(r(3), amount(tot.toString()), "you earned, as paid");
  assert.match(words(steps[1]), re(`${blocks} of 1,755 blocks × ${amount(j.paid.award.blocks_part)}`));
  assert.match(words(steps[2]), re(`${w.toLocaleString("en-US")} of ${BigInt(j.votes.weight).toLocaleString("en-US")} vote weight × ${amount(j.paid.award.votes_part)}`));
  // the line shown gives the paid figure to the cent
  assert.ok(N.lineHolds(blocks, j.blocks, BigInt(j.paid.award.blocks_part), bp));
  assert.ok(N.lineHolds(w, BigInt(j.votes.weight), BigInt(j.paid.award.votes_part), vp));
  assert.match(words(calc), /The same rule for every wallet/);
});

test("a share line shows only where it gives the paid figure: an account paid off its share shows its pay alone", async () => {
  const { main } = await page("settled", { netAllAccounts: true });
  const S2 = (await page("settled")).S;
  S2.netAllAccounts = true;
  const rows = q(section(N.netAwardsPage(S2, actions).main, "na-earners"), "details.na-acct");
  const odd = rows.find((r) => r.getAttribute("data-key") === `na:acct:${ODD.toLowerCase()}`);
  const v = N.readDay(dayAnswer(SETTLED));
  const a = v.accounts.find((x) => x.account === ODD);
  assert.match(words(odd), re(amount(a.paid.total)), "its paid figure");
  assert.match(words(odd), /Votes: /, "its votes line holds");
  assert.doesNotMatch(words(odd), /Blocks: /, "its blocks part isn't its share of the blocks, so no line");
  assert.ok(!N.lineHolds(a.blocks, v.blocks, v.paid.blocks, a.paid.blocks));
  // a line the page shows always holds
  let seen = 0;
  for (const r of rows) {
    const m = /Blocks: ([\d,]+) of ([\d,]+) × ([\d,.]+) ([\d,.]+)/.exec(words(r));
    if (!m) continue;
    seen++;
    const n = (x) => Number(x.replace(/,/g, ""));
    assert.ok(Math.abs((n(m[1]) / n(m[2])) * n(m[3]) - n(m[4])) <= 0.011, words(r));
  }
  assert.ok(seen > 100, `${seen} lines checked`);
  assert.ok(main);
});

test("who earned: every account by what it was paid, each opening to its keys under its columns", async () => {
  const { main, S } = await page("settled");
  const sec = section(main, "na-earners");
  const t = words(sec);
  assert.match(t, re(`Who earned 156 wallets, ${dayAnswer(SETTLED).earners.keys} keys`));
  const rows = all(sec, "details.na-acct");
  assert.equal(rows.length, 8, "the first eight");
  assert.ok(rows[1].classList.contains("me"), "yours marked");
  assert.match(textOf(rows[0]), re(BIG));
  assert.match(words(rows[0]), /Blocks: 573 of 1,755 × 2,704,213\.67 882,914\.20/);
  assert.equal(rows[0].getAttribute("data-key"), `na:acct:${N.readDay(dayAnswer(SETTLED)).accounts[0].account.toLowerCase()}`, "an open row stays open across reads");
  assert.ok(all(rows[0], "div.na-krow").every((k) => k.classList.contains("na-arow")), "a key's row takes its account's columns");
  assert.match(t, /Show all 156/);
  S.netAllAccounts = true;
  assert.equal(all(section(N.netAwardsPage(S, actions).main, "na-earners"), "details.na-acct").length, 156);
});

test("the day's blocks: one line to Chain's table for this day (14 Nov 2026)", async () => {
  const { main } = await page("settled");
  assert.equal(all(main, "section.na-blocks").length, 0, "no second list of blocks");
  const link = all(all(main, "p.na-blocklink")[0], "a")[0];
  assert.equal(textOf(link), "This day's blocks");
  assert.equal(link.getAttribute("href"), "/chain/day/20798#blocks");
  assert.equal(link.getAttribute("data-nav"), "");
});


test("today: not paid yet, so blocks and vote weight so far, and no amount for the day", async () => {
  const { main, t } = await page("today");
  const j = dayAnswer(TODAY);
  assert.equal(j.paid, null);
  assert.match(words(all(main, ".na-chips")[0]), /^So far$/);
  assert.match(t, re(`Today so far ${j.blocks.toLocaleString("en-US")} blocks ${j.votes.count.toLocaleString("en-US")} votes · paid at 00:04 UTC tomorrow`));
  assert.match(words(all(main, ".na-you")[0]), re(`You ${YOU} 264 blocks 864 votes so far · 25.5% of vote weight`));
  assert.match(t, /Who is earning today/);
  assert.equal(all(main, "details#calc").length, 0, "nothing to calculate before the day is paid");
  assert.doesNotMatch(words(all(main, ".na-hero")[0]), /\d\.\d\d/, "no amount");
  assert.match(t, /Who is earning 154 wallets, \d+ keys so far/);
  assert.match(words(q(main, "table.na-daytable tbody")[0]), /^Sat 12 Dec today Not paid yet – 1,052 so far Fri 11 Dec/);
});

test("a day being settled: what is paid so far, said so, and no share line", async () => {
  const { main, t } = await page("closing");
  assert.match(words(all(main, ".na-chips")[0]), /^Settling$/);
  assert.match(t, /The network earned so far/);
  // your keys' turn hasn't come: not "nothing", and no 0.00
  assert.equal(words(all(main, ".na-you")[0]), `You ${YOU} Not paid yet 442 blocks · 1,429 votes`);
  assert.match(words(all(main, "figure.na-fig")[0]), /Who is paid so far Wallets/, "no You in the legend with no tile of yours");
  const calc = words(all(main, "details#calc")[0]);
  assert.match(calc, /^How the [\d,.]+ was shared/);
  assert.match(calc, /What the network was paid so far/);
  assert.match(calc, /Not all of the day is paid yet, so this shows only what was paid so far\./);
  assert.match(t, /Who is paid so far/);
  // the list of days says the same
  assert.match(words(q(main, "table.na-daytable tbody")[0]), /Fri 11 Dec [\d,]+\.\d\d so far – /);
  assert.doesNotMatch(calc, / of 1,755 blocks/);
  assert.doesNotMatch(words(section(main, "na-earners")), /Blocks: |Share/);
});

test("days paid together: the lump on its last day, said plainly; a day inside it points there", async () => {
  const lump = await page("lump");
  const j = dayAnswer(LUMP.last);
  assert.match(lump.t, /Paid together for Tue 8 to Thu 10 Dec/);
  assert.match(lump.t, re(`Settled Paid together for Tue 8 to Thu 10 Dec The network earned ${amount(j.paid.award.total)} $fake6529`));
  assert.match(lump.t, /of those days/);
  const calc = words(all(lump.main, "details#calc")[0]);
  assert.match(calc, /Tue 8 to Thu 10 Dec were paid together, so this shows only what was paid\./);
  assert.doesNotMatch(calc, / of 1,755 blocks/, "no share of one day's blocks against three days' pay");
  const who = words(section(lump.main, "na-earners"));
  assert.doesNotMatch(who, /Blocks: |# Account Blocks/, "one day's counts aren't set beside three days' pay");
  const inside = await page("inlump");
  assert.match(inside.t, /The network's award for Wed 9 Dec Paid with Thu 10 Dec/);
  // the chip names the lump's days; the headline's "See" is the way there
  assert.equal(words(all(inside.main, ".na-chips")[0]), "Settled Paid together, 8 to 10 Dec");
  const link = q(inside.main, ".na-hero a").find((a) => /See Thu 10 Dec/.test(textOf(a)));
  assert.equal(link.getAttribute("href"), `/awards/network/${LUMP.last}`);
  assert.doesNotMatch(words(all(inside.main, ".na-hero")[0]), /\d\.\d\d/, "no amount for a day inside a lump");
  assert.match(inside.t, /Who made blocks and voted/);
  const table = words(q(inside.main, "table.na-daytable")[0]);
  assert.match(table, /Wed 9 Dec Paid with Thu 10 Dec/);
  assert.match(table, /Thu 10 Dec paid for 8 to 10 Dec 16,270,/);
});

test("days not recorded, part recorded, and before blocks and votes were recorded", async () => {
  const none = await page("unrecorded");
  assert.match(none.t, /The network's award for Mon 16 Nov Not recorded This validator has no record of it\./);
  assert.equal(all(none.main, "figure.na-fig").length, 0);
  assert.equal(all(none.main, "details#calc").length, 0);
  assert.equal(all(none.main, "section.na-earners").length, 0);
  const before = await page("before");
  const calc = words(all(before.main, "details#calc")[0]);
  assert.match(calc, /This day's blocks and votes weren't recorded, so this shows only what was paid\./);
  assert.doesNotMatch(calc, / of 1,755 blocks/);
  assert.equal(all(all(before.main, "p.na-blocklink")[0], "a")[0].getAttribute("href"), "/chain/day/20780#blocks");
  before.S.netAllAccounts = true;
  assert.match(words(section(N.netAwardsPage(before.S, actions).main, "na-earners")), /Key code not recorded/, "a key that made no block that day");
  const part = await page("part");
  assert.match(words(all(part.main, ".na-chips")[0]), /Blocks partly recorded/);
  assert.equal(all(part.main, "p.na-blocklink").length, 1);
  assert.match(words(all(part.main, "details#calc")[0]), /weren't all recorded, so this shows only what was paid\./);
  assert.doesNotMatch(words(section(part.main, "na-earners")), /Blocks: /, "a part count beside the day's whole would mislead");
  // a day from before this validator kept blocks isn't `final` (every
  // recorded mark must be "all"), yet its settle is final: Settled, and the
  // marks say what wasn't recorded
  assert.equal(dayAnswer(BEFORE).final, false);
  assert.equal(words(all(before.main, ".na-chips")[0]), "Settled Blocks not recorded");
  assert.match(words(all(part.main, ".na-chips")[0]), /^Settled Blocks partly recorded$/);
  assert.match(words(section(part.main, "na-earners")), /# Wallet Blocks recorded For blocks/);
  const earlier = await page("earlier");
  assert.match(earlier.t, /May include earlier days/);
});

test("a settled day not final yet says so in its chip", async () => {
  const { main } = await page("notfinal");
  assert.equal(words(all(main, ".na-chips")[0]), "Settled, not final yet");
  assert.equal(all(main, ".na-chip.final").length, 0);
});

test("on a node with no account: the network's figures, and no You anywhere", async () => {
  const { t, main } = await page("watcher");
  assert.match(t, /The network earned 5,423,399\.39/);
  assert.equal(all(main, ".na-you").length, 0);
  assert.doesNotMatch(t, /\bYou\b|Your awards/);
  assert.match(t, /Who earned it Wallets For making blocks/);
  assert.match(words(all(main, "details#calc")[0]), /How the 5,423,399\.39 was shared/);
});

test("a node without the routes, one not ready, a chain with no days, a day out of range, a day with no paid figure", async () => {
  assert.match((await page("older")).t, /Network awards aren't here yet\. This validator's release doesn't keep the network's awards\. An update brings them\./);
  const down = await readAll("/awards/network", { down: true });
  assert.match(words(N.netAwardsPage(down, actions).main), /Reading the network's awards…/, "a 503 is a read to come, not an error");
  const empty = await readAll("/awards/network", { days: { ...DAYS, days: [] } });
  assert.match(words(N.netAwardsPage(empty, actions).main), /The 6529 chain hasn't started yet\./);
  const { S } = await page("settled");
  assert.match(words(N.netAwardsPage({ ...S, path: "/awards/network/20900" }, actions).main), /No such day on the chain\. Its days run from Fri 13 Nov to Sat 12 Dec\./);
  const nothing = { ...dayAnswer(SETTLED), paid: null, paid_for: null, earners: null };
  nothing.keys = nothing.keys.map((k) => ({ ...k, paid: null, paid_for: null }));
  const t = words(N.netAwardsPage({ ...S, netDay: { [SETTLED]: nothing } }, actions).main);
  assert.match(t, /The network's award for Fri 11 Dec No paid figure 1,755 blocks in 2,880 slots/);
  assert.doesNotMatch(t, /The network's award for Fri 11 Dec No paid figure[^·]*0\.00/, "no zero made up from nothing");
});

test("lists read a page at a time: every day, every key once", async () => {
  const S = await readAll(`/awards/network/${SETTLED}`, { paged: true });
  assert.deepEqual(S.netDays.days.map((x) => x.day), DAYS.days.map((x) => x.day));
  assert.equal(S.netDay[SETTLED].keys.length, dayAnswer(SETTLED).keys.length, "a row repeated across pages counts once");
  assert.equal(S.netMine.days.length, MINE.days.length);
  // your own ledger, older than 64 days: windows of at most 64 days (the
  // route refuses a wider one), every day read
  const long = Array.from({ length: 200 }, (_, i) => ({ ...MINE.days[0], day: 20799 - i, date: "" }));
  const L = await readAll(`/awards/network/${SETTLED}`, { days: { ...DAYS, first_day: 20600 }, mine: { ...MINE, days: long } });
  assert.equal(L.netMine.days.length, 200);
  assert.equal(new Set(L.netMine.days.map((x) => x.day)).size, 200);
});

test("the way to every day: the day before and after, the picker, the chart and the list", async () => {
  const first = DAYS.days[DAYS.days.length - 1].day;
  const { main, S } = await page("settled");
  const arrows = all(main, ".na-arrow");
  assert.equal(arrows[0].getAttribute("href"), `/awards/network/${SETTLED - 1}`);
  assert.equal(arrows[1].getAttribute("href"), `/awards/network/${SETTLED + 1}`);
  // the calendar shows the day's month, and turns to the month before
  assert.equal(q(main, "details.na-pick a.na-pc").length, 12, "1 to 12 Dec");
  const turn = q(main, "details.na-pick .na-mo");
  assert.equal(turn[0].getAttribute("aria-label"), "Month before");
  assert.ok(turn[1].classList.contains("dis"), "no month after");
  turn[0].click();
  assert.equal(S.netPickMonth, 20758, "1 Nov");
  assert.equal(q(N.netAwardsPage(S, actions).main, "details.na-pick a.na-pc").length, 18, "13 to 30 Nov");
  assert.equal(q(main, "details.na-pick a.na-pc.on")[0].getAttribute("href"), `/awards/network/${SETTLED}`);
  // The one quiet Close (lib.js closeButton), as on Today.
  assert.equal(q(main, "details.na-pick button.xbtn").length, 1, "it closes");
  const bars = q(main, "svg.na-dc.fig-w a.dc-day");
  assert.equal(bars.length, DAYS.days.length);
  went.length = 0;
  bars[0].click();
  assert.deepEqual(went, [`/awards/network/${first}`], "a bar opens its day");
  // the axis names the day shown under its ring; today at the right edge
  // when that doesn't touch it
  const axis = (m) => q(m, "svg.na-dc.fig-w text.dc-ax").map((x) => [textOf(x), x.getAttribute("class"), x.getAttribute("text-anchor")]);
  const ax = axis(main);
  assert.ok(ax.some(([t, c]) => t === "11 Dec" && /\bon\b/.test(c)), JSON.stringify(ax));
  assert.ok(!ax.some(([t]) => t === "Today"), "yesterday's label would touch it");
  const far = axis(N.netAwardsPage({ ...S, path: `/awards/network/${BEFORE}`, netDay: { [BEFORE]: dayAnswer(BEFORE) } }, actions).main);
  assert.ok(far.some(([t, c]) => t === "23 Nov" && /\bon\b/.test(c)), JSON.stringify(far));
  assert.ok(far.some(([t, c, a]) => t === "Today" && /\bnow\b/.test(c) && a === "end"), JSON.stringify(far));
  const table = q(main, "table.na-daytable tbody tr");
  assert.equal(table.length, 7);
  assert.ok(table.some((r) => r.classList.contains("on")));
  // the first day has no day before; today none after
  const firstPage = N.netAwardsPage({ ...S, path: `/awards/network/${first}`, netDay: { [first]: dayAnswer(first) } }, actions);
  assert.ok(all(firstPage.main, ".na-arrow")[0].classList.contains("dis"));
  assert.ok(all((await page("today")).main, ".na-arrow")[1].classList.contains("dis"));
  // the table keeps the day shown in view
  const old = N.netAwardsPage({ ...S, path: `/awards/network/${BEFORE}`, netDay: { [BEFORE]: dayAnswer(BEFORE) } }, actions);
  assert.ok(q(old.main, "table.na-daytable tbody tr").some((r) => r.classList.contains("on") && /Mon 23 Nov/.test(textOf(r))));
  assert.match((await page("newest")).t, /Fri 11 Dec/, "the newest settled day by default");
});

test("each day uses this computer's ledger for You and the network list for the network total", async () => {
  const { main } = await page("settled");
  const fri = q(main, "table.na-daytable tbody tr").find((r) => /Fri 11 Dec/.test(textOf(r)));
  const want = MINE.days.find((x) => x.day === SETTLED).award.total;
  assert.match(words(fri), re(`${amount(DAYS.days.find((x) => x.day === SETTLED).paid.award.total)} ${amount(want)}`));
  assert.equal(want, sum(mineOf(dayAnswer(SETTLED)).map((k) => k.paid.award.total)).toString(), "the two routes agree");
});

test("the made-up accounts are their public labels' addresses, as the fake node's are", () => {
  // "0x" and the last 20 bytes of keccak256("fake 6529 chain: netawards account ...")
  assert.equal(G.labelText("me"), "fake 6529 chain: netawards account me");
  assert.equal(G.addressOf("me"), "0x7cbba1bb966f4996d328e950e70ee29ffdfd44dc", "checked against another keccak-256");
  assert.equal(G.addressOf("1"), "0x30d4c5121aabace38947aeb82228382aeb699069");
  assert.equal(ME, G.addressOf("me"), "this computer's account");
  // the file is already what the rule makes of it, and the rule covers every
  // 40-hex value in it
  const text = readFileSync(G.FILE, "utf8");
  const { text: again, labels, seen } = G.rename(JSON.parse(text));
  assert.equal(again, text);
  assert.equal(labels.size, 196);
  assert.equal(seen.size, 196);
  assert.equal(new Set(text.match(/0x[0-9a-f]{40}(?![0-9a-f])/g)).size, 196);
});

test("it reads only this validator, and words stay plain", () => {
  const src = readFileSync(new URL("../assets/netawards.js", import.meta.url), "utf8");
  assert.doesNotMatch(src, /https?:\/\//, "no address off this machine");
  for (const m of src.matchAll(/getJson\(([^)]*)\)/g)) assert.match(m[1], /^API\./, m[0]);
  for (const u of [N.API.days(null), N.API.day(1, null), N.API.blocks(1, null), N.API.mine(1, null)]) assert.ok(u.startsWith("/api/v1/awards/"), u);
  // the page's words: no filler, no exclamation, no em dash, no release name
  const said = [...src.matchAll(/"([^"\n]*[a-z][^"\n]*)"|`([^`\n]*)`/g)].map((m) => m[1] || m[2]).join(" ");
  for (const w of ["seamless", "robust", "leverage", "unlock", "empower", "effortless", "journey", "—", "rc.1"]) assert.ok(!said.toLowerCase().includes(w), w);
  assert.doesNotMatch(said, /[a-z]!(\s|$)/i, "no exclamation");
});
