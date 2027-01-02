import { tr, language } from "./language.js";
// Awards (rc.16): what this wallet's validator earned on the 6529 chain,
// and what is vesting and when it is released.
// Every number comes from the node (GET /api/v1/chain,
// /awards, /awards/days, /transfers). The Account tab draws it with the
// balance under it (account.js): the ledger, Send and every transfer. Awards
// itself offers no Send (29 Nov: Send lives on Transactions, and by the
// balance as a second way in); the transfers' rows are drawn here
// (transfersCard).
// Under vestRule 1 the curve is computed here with the chain's own rule
// (chain.js); under vestRule 2 the node gives it.

import { h, s, icon, btn, howBox, helpLink, nothingToDo, dayDate, here, whenHere, lineOnce, UNREAD } from "./lib.js";
import { units, amount, feeAmount, projection, nodeProjection, linearProjection, vestsLinearly, linearFallback, accountLines, vestingCents, centsText } from "./chain.js";
import { chainSigning, selfJoin, joinRules, tdhApplied, notVotingNext, joinsWhen, rejoinsLine, cantRejoin, inLine, IN_LINE_KEY, dailyRegistered, waitLine, leftByChoice, rejoinNoVote, leftOut, leftOutWords, checkNetwork, startsAt, chainSeat, seatedAccount, authUnknown, switchWords, takesOver, seatLine, ON_CHAIN, SEAT_H1 } from "./chainauth.js";
import { dailyGoesOn } from "./views.js";
import { BALANCE_TAB } from "./nav.js";
import { holdingsShown } from "./holdings.js";
import { DONE, finalNote, rowAfterBlock, afterWords, memo } from "./txstate.js";

const DAY_MS = 86400000;
const dayOf = (ms) => Math.floor(ms / DAY_MS);
const sec = (ms) => Math.floor(ms / 1000);
const short = (a) => (typeof a === "string" && a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : a);

// ---------------------------------------------------------------- three answers, one switch each
// 1. The headline is what was earned (14 Nov 2026, direction A:
//    "why is the earned small and the spend large, also i am not
//    necessarily encouraging them to spend"): everything earned so far,
//    today's award so far beside it, and one timeline under it. What is
//    the balance and what is still vesting are the smaller figures.
export const HEADLINE = "earned";
// 2. The words about the switch to $6529: said plainly, keyed by the node's
//    `switch`. Softer words would change this table only.
export const SWITCH_WORDS = {
  tag: "Test currency",
  cut: (d) => tr`${d}: ${"$fake6529"} ends`,
  deleted: "Still vesting then, and deleted",
  deletedOn: (d) => `Deleted ${d}`,
  released: (d) => `Released by ${d}`,
  // "Balance" is what a wallet can send (15 Nov), so the switch
  // names the whole of it: the balance and what's still vesting
  caption: (d) => tr`On ${d} all ${"$fake6529"} is deleted, both the balance and what's still vesting.`,
  how: (d) => `$fake6529 is the 6529 chain's test currency. On ${d}, all $fake6529 is deleted and awards start in $6529. None converts.`,
};
// 3. One Account tab (14 Nov 2026: the holder's money is Account,
//    and Send a quiet action in it, never its call to action): the tab is
//    nav.rs's entry, /awards its old address. Since 29 Nov Send is a
//    Transactions screen (/transactions/send), and Account's balance part
//    (account.js) holds its secondary button; these earnings hold none.

// ---------------------------------------------------------------- the page
// `more(S, A, cur)`: what the Account tab draws under the earnings once
// there are any (account.js, the balance part); none here.
export function awardsPage(S, A, more = null) {
  const c = S.chain, a = S.awards;
  const top = { on: "account" };
  const wrap = (...kids) => ({ top, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap", kids)), tab: "account", title: BALANCE_TAB });
  // The node answers 503 until its first read of the chain, which leaves
  // the awards unread (undefined): a waiting state, never a guess at the
  // holder's place (C2's fix, 13 Nov).
  const unread = !!c && a === undefined && ["live", "no_peers", "stalled"].includes(c.state);
  if (c === undefined || unread) return wrap(h("p.loading", tr("Reading the 6529 chain…")));
  if (c === null) return wrap(heroOnly(S, null, tr("The 6529 chain isn't here yet."), tr("This release of the validator doesn't run the chain. An update brings it."), btn(tr("See updates"), { href: "/update", cls: "btn-ghost" })));
  const cur = c.currency.symbol;
  // Before T0 with a network announced, and nothing read yet: when it starts
  if (c.state === "before_start" && c.network_id && a === undefined) return wrap(heroOnly(S, cur, startsAt(c) ? tr`The 6529 chain starts ${startsAt(c)}.` : tr("The 6529 chain hasn't started yet."), tr("This page shows what your validator earns once the chain runs."), null));
  if (c.state === "stopped") return wrap(heroOnly(S, cur, tr("Update to follow the chain."), tr`The chain's rules changed, and this release can't follow its blocks. ${dailyGoesOn(S)}`, btn(tr("See the update"), { href: "/update" })));
  if (c.state === "off") return wrap(heroOnly(S, cur, tr("The chain isn't running here."), `${c.reason === "config" ? "It's turned off in config.toml." : "It stopped after an error."} ${dailyGoesOn(S)}`, null));
  if (c.state === "catching_up") return wrap(catchingUp(S, cur));
  // A watcher's account the chain seats (rc.24, chainauth.js chainSeat):
  // its figures are the account's, so the page shows them, with this
  // computer's key named or the seat on another computer's key.
  const seat = chainSeat(S);
  if (!a || (a.role === "watcher" && !seatedAccount(S, a))) {
    // the chain's record of the wallet unknown (asked, or its read failed):
    // reading, never a guess that it joins
    if (!seat && authUnknown(S)) return wrap(h("p.loading", tr("Reading the 6529 chain…")));
    return wrap(notAuthorized(S, cur));
  }
  const days = (S.awardsDays && S.awardsDays.days) || [];
  const live = inCurrency(c, days);
  if (!live.length && lineOnce(() => units(a.spendable) === 0n && units(a.vesting) === 0n, () => false)) return wrap(a.role === "watcher" && !seat.mine ? notAuthorized(S, cur) : firstDays(S, cur));
  return wrap(...normal(S, A, cur, days), more ? part(BALANCE_TAB, () => more(S, A, cur)) : null);
}

// A part of the page drawn on its own: where one of its figures can't be
// read, the part says so in its place and the rest of the page shows
// (lib.js lineOnce; 0.31.1's Balance still went blank on a headline figure).
// Each figure is guarded where it's shown too, so this is the last resort.
export const PART_UNREAD = "These figures couldn't be read.";
function part(label, make, instead = null) {
  return lineOnce(make, () => (instead ? instead() : h("section.section", h("span.label", label), h("div.card", h("p.cap.dim", PART_UNREAD)))));
}
// A figure on the headline or the timeline that can't be read: a dash in
// its place, as the explorer shows one (explorer.js).
const DASH = "–";
const figure = (make) => lineOnce(make, () => DASH);

// Today, by the chain's newest block, or by this computer's clock before
// the chain has one (its `head` is null until the first block).
const chainToday = (c) => dayOf(c && c.head ? c.head.time : Date.now());

// The days in today's currency: after the switch the ledger keeps the
// $fake6529 days, and they don't count toward $6529. Each day says its own
// currency; a day without one is told by the switch's day.
export function inCurrency(c, days) {
  return days.filter((d) => d.currency ? d.currency === c.currency.symbol : !(c.switch && !c.currency.test) || d.day >= c.switch.day);
}

// The eyebrow: the page, and whose account it is (the wallet the account
// is seated through, which carries all its TDH), and while the currency
// is a test one, the tag that says so.
function eyebrow(S, cur) {
  const c = S.chain, a = S.awards;
  const sw = c && c.switch;
  return h("div.eyebrow", h("span.label", a && a.account ? [tr("Wallet "), h("span.mono", short(a.account))] : BALANCE_TAB),
    c && c.currency.test ? (sw ? h("details.how.tagfold", { "data-key": "how:awards:test-currency" }, h("summary", h("span.tag.tagtest", tr(SWITCH_WORDS.tag))), h("p.small.dim", SWITCH_WORDS.how(dayDate(sw.day, true)))) : h("span.tag.tagtest", tr(SWITCH_WORDS.tag))) : null,
    // the whole network's awards, day by day (rc.18, netawards.js)
    c && c.state !== "before_start" ? h("a.awnet", { href: "/awards/network", "data-nav": "" }, tr("Network awards"), icon("arrow", "gi")) : null);
}

function heroOnly(S, cur, title, lede, action) {
  return h("section.hero.awhero", h("div.htext", eyebrow(S, cur), h("div", { "data-answer": "" }, h("h1.h1", title), h("p.lede", lede), action ? h("div.hbody", h("div.btns", action)) : null)));
}

// How vesting works, by the chain's vestRule (P61 7.4): rule version 1's
// daily share of what is vesting, or from rule version 3 each award in
// equal parts over vestDivisor days (D181).
export function vestWords(c) {
  const r = (c && c.rules) || {};
  // 0 is a node with no rules yet: unknown, as a missing value is
  const d = r.vest_divisor || (r.vest_rule === 2 ? 90 : 91);
  if (r.vest_rule === 2) return tr`Each award is released in equal parts over ${d} days, one part each day at 00:04 UTC.`;
  return `Each award joins what's vesting. Every day at 00:04 UTC, 1/${d} of what's vesting is released to you, rounded up. About 63% of an award is released after 3 months.`;
}

// Before rule version 3's day, while it is in the chain's pending rule
// changes (GET /chain `pending`): the day vesting moves to equal parts.
// The figures until then are rule version 1's (P61 7.4, D181).
export function vestChangeWords(c) {
  const p = c && !(c.rules && c.rules.vest_rule === 2) && (c.pending || []).find((x) => x.rule_version === 3);
  return p ? tr`From ${dayDate(p.day)}, what's vesting then and each new award are released in equal parts over 90 days.` : null;
}

// Under vestRule 2 the node gives the schedule of what is vesting now
// (chain.js linearSchedule) and the page draws it. A node before rc.18
// gives none, and its next payout is rule version 1's arithmetic: then
// (linearFallback) the page draws no curve of the balance, shows the next
// payout as "—", and says why in one line.
export function linearSoon(c) {
  const d = (c && c.rules && c.rules.vest_divisor) || 90;
  return `Awards now release in equal parts over ${d} days. This page can't show the schedule of what's vesting right now.`;
}

// "Mon 14 to Wed 16 Dec", or with both months when they differ.
export function spanWords(first, last) {
  const a = dayDate(first), b = dayDate(last);
  return a.slice(-3) === b.slice(-3) ? `${a.slice(0, -4)} to ${b}` : `${a} to ${b}`;
}

// "10 to 16 Nov" for a phone's day column.
export function spanShort(first, last) {
  const a = dayDate(first).slice(4), b = dayDate(last).slice(4);
  return a.slice(-3) === b.slice(-3) ? `${a.slice(0, -4)} to ${b}` : `${a} to ${b}`;
}

// The next payout (GET /awards `next_payout`, P61 7.4's settle.next_payout):
// its day, the days of releases it holds, and whether that day is the
// best-effort walk's estimate, off the roster. The page reads the span and
// assumes no number of days.
function payoutWords(S, np) {
  const today = chainToday(S.chain);
  const amt = amount(np.amount);
  if (np.expected) {
    // the walk's estimate: a rounded figure, as "about" says
    const about = amount(np.amount, { dp: 0 });
    if (np.day <= today) return tr` About ${about} of it was expected around ${dayDate(np.day)} and is still coming.`;
    return tr` About ${about} of it should reach you around ${dayDate(np.day)}.`;
  }
  const several = np.first_day != null && np.last_day != null && np.last_day > np.first_day;
  const when = np.day === today + 1 && language().locale.startsWith("en-") ? "tomorrow" : dayDate(np.day);
  // several days: released on their own days, they reach the wallet together
  if (several) return tr` ${amt} of it, for ${spanWords(np.first_day, np.last_day)}, reaches you ${when} after 00:04 UTC.`;
  return tr` ${amt} of it is released ${when} after 00:04 UTC.`;
}

// Off the roster: what happened, from the node's own days (GET /awards
// `roster`), and why its releases come together.
function offRosterLine(a, S) {
  const r = a.roster || {};
  const left = S && leftByChoice(S.chainAuth);
  // how it comes back: rc.16, the next update; under rule version 2's join
  // rules, by itself once back online (selfJoin); after the holder's own
  // leave, the wallet
  const self = chainSigning() || !!selfJoin(S);
  // the roster's facts under the join rules, TDH day or not (joinRules)
  const rules = chainSigning() || !!joinRules(S);
  const back = left ? (chainSigning() ? "It stays off until your wallet authorizes it again." : "Your wallet can't authorize it again from this version.")
    : self ? rejoinsLine(S, false) : "It rejoins the chain with the next update.";
  const what = left ? tr`Your wallet took your validator off the chain${r.left_day != null ? ` on ${dayDate(r.left_day)}` : ""}. ${back}`
    : rules && rejoinNoVote(r) ? tr`Your validator rejoined on ${dayDate(r.rejoined_day)} but none of its votes reached the chain, so it left again.`
    : rules && cantRejoin(r) ? tr`Your validator left the chain's validators${r.left_day != null ? ` on ${dayDate(r.left_day)}` : ""}, and none of its votes reached the chain since it joined, so it can't rejoin by itself.`
    : rules && inLine(r) ? tr`Your validator ${IN_LINE_KEY}`
      : r.last_vote_day != null && r.left_day != null
        ? tr`Your validator last voted on ${dayDate(r.last_vote_day)} and left the chain's validators on ${dayDate(r.left_day)}. ${back}`
        : tr`Your validator isn't validating on the chain. ${back}`;
  return h("div.earnwrap", h("p.earnline.calm", icon("clock", "g"), what),
    howBox(tr("The chain pays its validators each morning. Those that stopped validating are paid a few at a time, so theirs come every few days, at most a week apart. Nothing is lost."), null, null, tr("Why not every morning")));
}

// Back on the roster with days still to pay: the day it earns from again.
function rejoinedLine(a) {
  return h("div.earnwrap", h("p.earnline", icon("checkc", "g"), tr`Your validator is validating again and earning from ${dayDate(a.roster.since_day)}.`));
}

// The figures every part of the page shows alike, by direction A's rule
// (chain.js accountLines): earned, released and the balance the node's own,
// rounded down; still vesting earned less released and forfeited, which
// can read a cent above the node's own.
export function figures(a) {
  // a ledger line that can't be read leaves the node's own figures
  const L = lineOnce(() => accountLines({ ...a.totals, vesting: a.vesting, spendable: a.spendable }), () => null);
  // each figure on its own: one the page can't read is a dash, the rest show
  const vc = L ? L.vesting : lineOnce(() => units(a.vesting) / CENT, () => null);
  return { earned: figure(() => amount(a.totals.earned)), released: figure(() => amount(a.totals.released)), vesting: vc == null ? DASH : centsText(vc), vestingCents: vc, balance: figure(() => amount(a.spendable)) };
}

export const VOTE_AWARDS = "Your validator can earn by voting without making a block.";

function showAwardBudget(S) {
  const a = S.awards;
  return S.chain.state === "live" && a.role === "signer" && (!a.roster || a.roster.on) && !(a.next_payout && a.next_payout.expected);
}

// The schedule reserves these shares for the whole network. The node
// reports only a combined estimate for today, never a personal 50/50 split.
function awardBudget() {
  return h("dl.small.mt12.award-budget", { "data-words": "data" },
    h("dt", tr("The network’s daily award budget")),
    h("dd", tr("For votes"), " ", h("bdi", "50%")),
    h("dd", tr("For blocks"), " ", h("bdi", "50%")));
}

function voteLine() {
  return h("span", tr(VOTE_AWARDS), " ", helpLink("awards", "earn", tr("How?")));
}

const exactAward = (n) => amount(n, { dp: 18 }).replace(/(\.\d\d\d*?)0+$/, "$1");

// The two reads can arrive in either order. Only compare a complete
// settled day for this wallet in this currency. Keep all base units in
// the breakdown so that even two fractions of a cent add up exactly.
function awardDetail(S, d) {
  const a = S.awards;
  if (!d || !a.account || S.awardsDays.account !== a.account || !Number.isSafeInteger(d.day)
    || d.day < 0 || !Number.isSafeInteger(a.today?.day) || d.day >= a.today.day) return null;
  const votes = units(d.award.votes_part), blocks = units(d.award.blocks_part), total = units(d.award.total);
  if (votes + blocks !== total) return null;
  const pair = (label, n) => h("div", h("dt", label), h("dd", h("bdi", { dir: "ltr" }, exactAward(n))));
  return h("div.award-detail",
    h("h2", tr("Your awards"), " · ", dayDate(d.day), " · ", h("bdi", { dir: "ltr" }, S.chain.currency.symbol)),
    h("dl", { "data-words": "data" }, pair(tr("For votes"), votes), pair(tr("For blocks"), blocks), pair(tr("Total"), total)));
}

// A small positive award can otherwise round down to "About 0".
const about = (n) => n < 10n ** 18n ? exactAward(n) : amount(n, { dp: 0, mode: "round" });

function awardEstimate(t) {
  const estimate = t && t.estimate ? lineOnce(() => units(t.estimate), () => 0n) : 0n;
  if (estimate <= 0n) return null;
  // The shared “About” label can mean “on the subject of”. Keep the
  // approximation sign with the number even on right-to-left pages.
  const prefix = language().locale.startsWith("en-") ? "About " : "≈ ";
  const value = h("bdi", { dir: "ltr" }, prefix, h("b", about(estimate)));
  return h("p.tl-today", h("i.tl-dash", { "aria-hidden": "true" }),
    h("span", tr("Today so far"), " · ", value),
    t.settles_at > 0 ? h("span.tl-settle", tr`Earliest settlement ${whenHere(sec(t.settles_at))}`) : null);
}

// The headline (HEADLINE above): what was earned, big; today so far and
// when it settles; then the balance and what is still vesting, with
// the next payout under it. The state's own line goes above it: off the
// roster, or back on it with days still to pay.
export function headline(S, cur) {
  const a = S.awards;
  const sw = S.chain.switch, test = S.chain.currency.test;
  const np = a.next_payout && !(sw && test && a.next_payout.day >= sw.day) ? a.next_payout : null;
  const F = figures(a);
  const hold = holdingsShown(S);
  const next = linearFallback(S.chain, a) ? "Next payout: —." : np ? payoutWords(S, np).trim() : null;
  const head = h("div.tl-head", { "data-answer": "" },
    h("span.tl-lab", tr("Earned so far")),
    h("h1.tl-big", h("span.tl-n", F.earned), h("span.cur", cur)),
    awardEstimate(a.today),
    h("dl.tl-figs",
      // what the wallet can send: "Balance" (15 Nov: "balance
      // better in some places"), the word the ledger's sum and Send use;
      // from rule version 7, Your balance, the identity's total
      // (holdings.js), as the balance part under the earnings says it
      hold ? h("div", h("dt", tr("Your balance")), h("dd", hold.total)) : h("div", h("dt", tr("Balance")), h("dd", F.balance)),
      h("div", h("dt", tr("Still vesting")), h("dd", F.vesting), next ? h("span.tl-next", next.replace(/ (after|at) (\d\d:\d\d) UTC\.$/, "\u00a0$1\u00a0$2\u00a0UTC.")) : null)));
  const off = !!(a.next_payout && a.next_payout.expected);
  // back on the roster, its pending days still to pay
  const back = !off && a.roster && a.roster.on && a.roster.since_day != null && np && np.first_day < a.roster.since_day;
  // the account's seat on another computer's key: said first, as what
  // happens next (chainauth.js chainSeat)
  const seat = a.role === "watcher" ? chainSeat(S) : null;
  const elsewhere = !!seat && !seat.mine;
  return { head, line: elsewhere ? seatEarnLine(S) : off ? offRosterLine(a, S) : back ? rejoinedLine(a) : null, off, elsewhere };
}

// The account's chain seat on another computer's key, this computer's key
// holding its daily grant: how this computer takes it over.
function seatEarnLine(S) {
  return h("div.earnwrap", h("p.earnline.calm", icon("clock", "g"), seatLine(S)));
}

function normal(S, A, cur, allDays) {
  const days = inCurrency(S.chain, allDays);
  // the headline that can't be drawn keeps the eyebrow and the page's h1
  const heroUnread = () => h("section.tlhero", lineOnce(() => eyebrow(S, cur), () => null),
    h("div.tl-head", h("span.tl-lab", tr("Earned so far")), h("h1.tl-big", h("span.tl-n", figure(() => amount(S.awards.totals.earned))), h("span.cur", cur))), h("p.cap.dim", PART_UNREAD));
  return [part("Earned so far", () => hero(S, cur, days), heroUnread), part("Each day", () => eachDay(S, A, days))];
}

// The headline and the timeline.
function hero(S, cur, days) {
  const a = S.awards, c = S.chain;
  const hl = headline(S, cur);
  const stale = c.state === "no_peers" || c.state === "stalled";
  // Nothing here asks to spend or send (14 Nov 2026), and Send is
  // no part of the earnings (29 Nov). Only the holder's own leave, with
  // signing; a validator that can't rejoin by itself; or one that rejoined
  // and isn't voting asks for something (by itself: the wallet's signing,
  // or the join rules, chainauth.js selfJoin).
  const rules = chainSigning() || !!joinRules(S);
  const act = hl.elsewhere ? null
    : hl.off && chainSigning() && leftByChoice(S.chainAuth)
    ? h("div.hbody.mt16", h("p.cap.act", tr("Authorize it again so your validator votes and earns again.")), h("div.btns", btn(tr("Authorize again"), { href: "/keys/chain", icon: "key" })))
    : hl.off && rules && cantRejoin(a.roster) && !rejoinNoVote(a.roster)
      ? h("div.hbody.mt16", h("p.cap.act", notVotingNext(S)), h("div.btns", btn(tr("Open Network"), { href: "/network" }), tdhApplied(S) ? btn(tr("Open Keys"), { href: "/keys", cls: "btn-ghost", icon: "key" }) : null))
    : hl.off && rules && rejoinNoVote(a.roster)
      ? h("div.hbody.mt16", h("p.cap.act", tr("Check that it's online and connected to other validators, on Network.")), h("div.btns", btn(tr("Open Network"), { href: "/network" })))
      : null;
  return h("section.tlhero", eyebrow(S, cur), hl.line, hl.head,
    showAwardBudget(S) ? [h("p.small.mt12", voteLine()), awardBudget()] : null,
    stale ? h("p.small.dim.asof", icon("info", "g"), `As of ${here(sec(a.as_of.time))}: ${c.state === "no_peers" ? "no other validator is connected" : "no block has become final since"}.`) : null,
    act, timeline(S, cur, days));
}

// ---------------------------------------------------------------- the timeline (direction A)
// One chart from the oldest day the node lists to the day what is vesting
// now is released (awards-v3/A, picked 14 Nov 2026):
//   Earned           steps up each morning a day settles; flat and dashed after now
//   Released to you  solid up to now (each settled day's release, paid the
//                    next morning), dashed after: the vesting rule's
//                    projection of what is vesting now (chain.js)
//   the gap          still vesting, hatched
//   today so far     a dashed box on the earned line at Today; its own
//                    release isn't drawn, so the end moves only when a day settles
// The end is where the two lines meet (vestRule 2: "All released by"), the
// test currency's switch (what is deleted then), or six months on
// (vestRule 1, which never quite ends). A short history gets a minimum
// width, with a break on the axis at the end of today.
const CENT = 10n ** 16n;
const fnum = (u) => Number(u / 10n ** 10n) / 1e8;
// Montserrat, near enough to place labels
const textW = (t, px = 12, bold = false) => [...t].reduce((x, ch) => x + (/[0-9]/.test(ch) ? 7.6 : ch === "," || ch === "." ? 3.2 : ch === " " ? 3.4 : /[A-Z]/.test(ch) ? 8.6 : 7), 0) * (px / 12) * (bold ? 1.05 : 1);
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const utcDate = (d) => new Date(d * DAY_MS).getUTCDate();

// Under the table where a row's Still vesting is the node's own figure,
// not the one the page works out from the totals (eachDay vestAfter): the
// earlier days, where walking back from the totals passes zero, or every
// day when the page can't work it out at all.
export const OWN_RECORD = "Still vesting on earlier days is as this validator recorded it that day.";

// A listed day's amounts in base units, or null where one can't be read:
// its row says so, and the series stop at it.
export function readDay(d) {
  try {
    return { award: units(d.award.total), released: units(d.released), fees: units(d.fees), forfeited: units(d.forfeited || "0") };
  } catch (e) {
    // once per bad day, though each draw reads it again
    const key = JSON.stringify([d && d.day, d && d.award, d && d.released, d && d.fees, d && d.forfeited]);
    if (!UNREAD_DAYS.has(key)) {
      UNREAD_DAYS.add(key);
      console.error(`${UNREAD}:`, e);
    }
    return null;
  }
}
const UNREAD_DAYS = new Set();

// The chart's series, in base units, from the node's answers: earned and
// released by the morning of each day from the oldest listed to today,
// then released by each morning to the end. Walked back from the node's
// totals, a figure can come out below zero where those totals leave
// something out that the days hold (0.30.0: the fee for an identity
// change, so released by the first morning read -2810400000000000): it
// stays a number here, and what draws it doesn't take it for an amount
// (vestAfter, tlSvg).
export function timelineSeries(S, days) {
  const a = S.awards, c = S.chain;
  const today = chainToday(c);
  const listed = days.filter((d) => d.day < today);
  let first = listed.length ? Math.min(...listed.map((d) => d.day)) : today - 1;
  const earnedNow = units(a.totals.earned), relNow = units(a.totals.released);
  // by the morning of day d: all earned, released and forfeited before it
  const E = {}, R = {}, Fo = {};
  let e = earnedNow, r = relNow, f = units(a.totals.forfeited || "0");
  for (let d = today; d >= first; d--) {
    E[d] = e; R[d] = r; Fo[d] = f;
    const row = listed.find((x) => x.day === d - 1);
    if (!row) continue;
    const v = readDay(row);
    // a day that can't be read: the series start after it
    if (!v) { first = d; break; }
    e -= v.award; r -= v.released; f -= v.forfeited;
  }
  const vesting = units(a.vesting);
  const linear = vestsLinearly(c), dv = (c.rules && c.rules.vest_divisor) || (linear ? 90 : 91);
  const cutK = c.switch && c.currency.test ? Math.max(0, c.switch.day - today - 1) : null;
  const none = linearFallback(c, a);
  const node = linear && !none ? a.projection : null;
  const span = cutK != null ? Math.max(1, cutK + 1) : linear ? Math.max(dv, node ? node.released.length - (today - node.from_day) : 0) : HORIZON;
  const proj = none ? null : !linear ? projection(a.vesting, span, c.rules) : node ? nodeProjection(node, today, span) : linearProjection(a.vesting, span, dv);
  // released by the morning of today + k: the releases of today to today + k - 1
  const by = (k) => (k <= 0 || !proj ? 0n : proj[Math.min(k, cutK != null ? Math.max(cutK, 1) : span, proj.length) - 1].total);
  let end = span, kind = cutK != null ? "cut" : linear ? "all" : "by";
  if (kind === "all" && proj) { const i = proj.findIndex((p) => p.total >= vesting); if (i >= 0) end = i + 1; else kind = "by"; }
  // no schedule from the node, or nothing vesting: no end to name
  if (!proj) { end = 30; kind = "none"; } else if (vesting === 0n) kind = "none";
  for (let k = 1; k <= end; k++) R[today + k] = relNow + (kind === "cut" && k > cutK ? (cutK > 0 ? by(cutK) : 0n) : by(k));
  // with one release left before the switch, it is the payout the node names
  const np = a.next_payout, one = !!np && !np.expected && (np.first_day == null || np.first_day === np.last_day);
  const relBy = kind === "cut" ? (cutK === 1 && one && np.day === today + 1 && units(np.amount) <= vesting ? units(np.amount) : cutK > 0 ? by(cutK) : 0n) : kind === "none" ? 0n : by(end);
  return { first, today, end: today + end, E, R, Fo, earnedNow, relNow, vesting, est: a.today && a.today.estimate ? lineOnce(() => units(a.today.estimate), () => 0n) : 0n, kind, relBy, proj: !!proj, linear, dv };
}

// Drawn at four widths, each shown where the card is about that wide
// (app.css), so its words stay at 12 px or more.
const TL_SIZES = { w: [1054, 326], l: [820, 290], m: [616, 260], n: [296, 236] };

function tlSvg(S, T, F, size) {
  const c = S.chain;
  const [W, plotH] = TL_SIZES[size], narrow = size === "n";
  const x0 = 1, x1 = W - 7, base = 50 + plotH, H = base + 30;
  const tNow = Math.min(T.today + 0.999, Math.max(T.today, c.head ? c.head.time / DAY_MS : T.today + 0.5));
  const START = T.first, tEnd = T.end;
  // time: one scale, except that a short history gets at least minFrac of
  // the width, with a break on the axis where today ends; before the break
  // a day is wider than after it
  const minFrac = narrow ? 0.24 : 0.18;
  const tb = T.today + 1;
  const natural = (tb - START) / (tEnd - START);
  const broken = natural < minFrac;
  const xb = x0 + (broken ? minFrac : natural) * (x1 - x0);
  const X = (d) => (d <= tb ? x0 + ((d - START) / (tb - START)) * (xb - x0) : xb + ((d - tb) / (tEnd - tb)) * (x1 - xb));
  const settled = T.earnedNow, top = T.earnedNow + T.est;
  const max = fnum(top) || 1;
  // never under the axis: a walked-back figure below zero (timelineSeries)
  const Y = (u) => base - (Math.max(0, fnum(u)) / max) * plotH;
  const P = (p) => `${p[0].toFixed(1)},${p[1].toFixed(1)}`;
  const xn = X(tNow);
  const ePast = [[X(START), Y(T.E[START])]];
  for (let d = START + 1; d <= T.today; d++) ePast.push([X(d), Y(T.E[d - 1])], [X(d), Y(T.E[d])]);
  ePast.push([xn, Y(settled)]);
  const eFut = [[xn, Y(settled)], [X(tEnd), Y(settled)]];
  const rPast = [];
  for (let d = START; d <= T.today; d++) rPast.push([X(d), Y(T.R[d])]);
  rPast.push([xn, Y(T.R[T.today])]);
  const rFut = [[xn, Y(T.R[T.today])]];
  if (T.proj) for (let d = T.today + 1; d <= tEnd; d++) rFut.push([X(d), Y(T.R[d])]);
  else rFut.push([X(tEnd), Y(T.R[T.today])]);
  const rAll = [...rPast, ...rFut.slice(1)], eAll = [...ePast, ...eFut.slice(1)];
  const lineY = (x) => { for (let i = 1; i < rAll.length; i++) if (rAll[i][0] >= x) { const [ax, ay] = rAll[i - 1], [bx, by] = rAll[i]; return bx === ax ? by : ay + ((x - ax) / (bx - ax)) * (by - ay); } return rAll[rAll.length - 1][1]; };
  const kids = [
    s("defs", s("pattern", { id: `tlH${size}`, width: "7", height: "7", patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" }, s("line", { x1: "0", y1: "0", x2: "0", y2: "7", class: "tl-hatch" }))),
    // still vesting: the gap between the lines, hatched
    s("path", { class: "tl-gap", fill: `url(#tlH${size})`, d: `M${eAll.map(P).join(" L")} L${rAll.slice().reverse().map(P).join(" L")} Z` }),
    // released to you: a light tint under its line
    s("path", { class: "tl-relA", d: `M${X(START).toFixed(1)},${base} L${rAll.map(P).join(" L")} L${X(tEnd).toFixed(1)},${base} Z` }),
  ];
  if (broken) kids.push(s("line", { class: "tl-base", x1: x0, y1: base, x2: (xb - 5).toFixed(1), y2: base }), s("line", { class: "tl-base", x1: (xb + 5).toFixed(1), y1: base, x2: x1, y2: base }),
    s("path", { class: "tl-break", d: `M${(xb - 7).toFixed(1)},${base + 7} L${(xb - 2).toFixed(1)},${base - 7} M${(xb + 2).toFixed(1)},${base + 7} L${(xb + 7).toFixed(1)},${base - 7}` }));
  else kids.push(s("line", { class: "tl-base", x1: x0, y1: base, x2: x1, y2: base }));
  // the axis: the oldest day, each morning of a widened past where it
  // fits, and each month's first day
  const startLbl = dayDate(START).slice(4);
  const used = [[x0, x0 + textW(startLbl)]];
  kids.push(s("line", { class: "tl-tick", x1: X(START).toFixed(1), y1: base, x2: X(START).toFixed(1), y2: base + 5 }), s("text", { class: "tl-ax", x: x0, y: base + 21 }, startLbl));
  const free = (l, r) => used.every(([u, v]) => r + 10 < u || l - 10 > v) && l >= x0 && r <= x1 + 4 && !(broken && l - 8 < xb && r + 8 > xb);
  const tick = (x, t) => { const half = textW(t) / 2; if (!free(x - half, x + half)) return; used.push([x - half, x + half]); kids.push(s("line", { class: "tl-tick", x1: x.toFixed(1), y1: base, x2: x.toFixed(1), y2: base + 5 }), s("text", { class: "tl-ax", x: x.toFixed(1), y: base + 21, "text-anchor": "middle" }, t)); };
  if (broken) for (let d = START + 1; d <= T.today; d++) tick(X(d), String(utcDate(d)));
  for (let d = START + 1; d < tEnd; d++) if (utcDate(d) === 1) tick(X(d), MONTHS[new Date(d * DAY_MS).getUTCMonth()]);
  // Today: a rule from its label down to the axis
  const flagW = textW("Today", 14, true);
  const flagX = Math.min(Math.max(xn - flagW / 2, x0), x1 - flagW);
  kids.push(s("line", { class: "tl-now", x1: xn.toFixed(1), y1: 40, x2: xn.toFixed(1), y2: base }), s("text", { class: "tl-flag", x: flagX.toFixed(1), y: 34 }, "Today"));
  // today so far: a dashed box on the earned line at Today, at least 10 px each way
  const yS = Y(settled), yR = Y(T.R[T.today]);
  const boxW = Math.max(10, xn - X(T.today)), boxH = Math.max(10, yS - Y(top));
  if (T.est > 0n) kids.push(s("rect", { class: "tl-todaybox", x: (xn - boxW).toFixed(1), y: (yS - boxH).toFixed(1), width: boxW.toFixed(1), height: boxH.toFixed(1), rx: 1.5 }));
  kids.push(s("path", { class: "tl-rel", d: `M${rPast.map(P).join(" L")}` }), s("path", { class: "tl-rel f", d: `M${rFut.map(P).join(" L")}` }),
    s("path", { class: "tl-earn", d: `M${ePast.map(P).join(" L")}` }), s("path", { class: "tl-earn f", d: `M${eFut.map(P).join(" L")}` }));
  kids.push(s("circle", { class: "tl-dot", cx: xn.toFixed(1), cy: yR.toFixed(1), r: 4.5 }));
  // the end: where the lines meet, the switch, or six months on
  const yEnd = Y(T.R[tEnd] != null ? T.R[tEnd] : T.R[T.today]);
  const endWords = T.kind === "all" ? ["All released by", dayDate(tEnd)]
    : T.kind === "cut" ? [SWITCH_WORDS.deletedOn(dayDate(c.switch.day)), centsText(F.vestingCents - T.relBy / CENT)]
      : T.kind === "by" ? [`Released by ${dayDate(tEnd)}`, centsText((T.relNow + T.relBy) / CENT)] : null;
  if (T.kind === "cut") kids.push(s("line", { class: "tl-cut", x1: X(tEnd).toFixed(1), y1: (yS - 6).toFixed(1), x2: X(tEnd).toFixed(1), y2: base }));
  if (T.kind !== "none") kids.push(s("circle", { class: `tl-dot${T.kind === "all" ? "" : " e"}`, cx: X(tEnd).toFixed(1), cy: (T.kind === "all" ? yS : yEnd).toFixed(1), r: 5 }));
  const lx = xn + 12;
  // The words: the end's first, beside its dot, else in the top band at
  // the right (with a dotted line down to the dot), else at the left; then
  // today so far, still vesting, released and Earned, each where it has
  // room. A word with no room is left out; the others stay. The order of
  // preference: "Earned" beside its steps, else on the flat line after
  // Today, else the end's words go to the band to make room.
  function layout(endInBand) {
    const out = [], boxes = [[flagX, 23, flagX + flagW, 37]];
    const clear = (b) => boxes.every((o) => b[2] + 6 < o[0] || b[0] - 6 > o[2] || b[3] + 4 < o[1] || b[1] - 4 > o[3]);
    // two-line label: name 12 px over value 15 px; yl is the name's baseline
    const two = (x, yl, t1, t2, anchor, cls = "") => {
      const lw = Math.max(textW(t1), textW(t2, 15, true));
      const l = anchor === "end" ? x - lw : x;
      const b = [l, yl - 11, l + lw, yl + 23];
      if (!clear(b) || l < x0 - 2 || l + lw > x1 + 6) return false;
      boxes.push(b);
      const at = anchor === "end" ? "end" : null;
      out.push(s("text", { class: `tl-k${cls}`, x: x.toFixed(1), y: yl.toFixed(1), "text-anchor": at }, t1), s("text", { class: `tl-v${cls}`, x: x.toFixed(1), y: (yl + 19).toFixed(1), "text-anchor": at }, t2));
      return true;
    };
    if (endWords) {
      const lead = () => { if (yS - 5 - 44 > 8 && X(tEnd) > xn + 20) out.push(s("line", { class: "tl-lead", x1: X(tEnd).toFixed(1), y1: 44, x2: X(tEnd).toFixed(1), y2: (yS - 8).toFixed(1) })); };
      if (!endInBand && two(x1 + 4, yS - 36, endWords[0], endWords[1], "end")) { /* beside its dot */ }
      else if (two(x1 + 4, 14, endWords[0], endWords[1], "end")) lead();
      else two(x0, 14, endWords[0], endWords[1], "start");
    }
    if (T.est > 0n && yS - Y(top) >= 46) two(lx, (Y(top) + yS) / 2 - 6, "Today so far", `about ${about(T.est)}`, "start", " tl-est");
    {
      const t1 = "Still vesting", t2 = F.vesting, lw = Math.max(textW(t1), textW(t2, 15, true));
      let yl = (yR + yS) / 2 - 6;
      while (yl + 23 + 6 > lineY(lx + lw) && yl - 11 > yS + 8) yl -= 2;
      if (yl + 23 + 6 <= lineY(lx + lw)) two(lx, yl, t1, t2, "start");
    }
    {
      const t1 = "Released to you", t2 = `${F.released} so far`, lw = Math.max(textW(t1), textW(t2, 15, true));
      let x = lx;
      while (lineY(x) + 8 + 11 + 23 > base - 6 && x + lw < x1) x += 2;
      if (x + lw <= x1) two(x, lineY(x) + 8 + 11, t1, t2, "start", " tl-in");
    }
    {
      // "Earned" by its own steps, halfway up them and away from Today
      // (the design review: beside "Today" it read "Earned Today"): left of
      // the step, else under it, else on the flat line after Today
      const t = "Earned", tw = textW(t, 14, true), y = yS - 10;
      let placed = false;
      // the first step at half the total or more where the word fits at
      // its left, up to four fifths; a narrow drawing's steps sit further right
      const spots = [];
      for (let m = START; m < T.today; m++) if (T.E[m] * 2n >= settled && T.E[m] * 5n <= settled * 4n) spots.push([X(m) - 8, Y(T.E[m]) + 5, true]);
      let m0 = START;
      while (m0 < T.today && T.E[m0] * 2n < settled) m0++;
      spots.push([X(m0) + 8, Y(T.E[m0]) + 20, false]);
      for (const [x, yy, end] of spots) {
        const l = end ? x - tw : x, b = [l, yy - 11, l + tw, yy + 3];
        if (placed || l < x0 - 1 || l + tw > xn - 6 || !clear(b)) continue;
        out.push(s("text", { class: "tl-name", x: x.toFixed(1), y: yy.toFixed(1), "text-anchor": end ? "end" : null }, t)); boxes.push(b); placed = true;
      }
      for (let x = x1 - tw - 8; x > lx && !placed; x -= 4) {
        const b = [x, y - 11, x + tw, y + 3];
        if (clear(b)) { out.push(s("text", { class: "tl-name", x: x.toFixed(1), y: y.toFixed(1) }, t)); boxes.push(b); placed = true; }
      }
      if (!placed && !endInBand) return null;
    }
    return out;
  }
  kids.push(...(layout(false) || layout(true)));
  const label = `Earned ${F.earned}${T.est > 0n ? `, and about ${about(T.est)} today so far` : ""}. Released to you ${F.released}; still vesting ${F.vesting}${endWords ? `; ${endWords[0].toLowerCase()}: ${endWords[1]}` : ""}.`;
  return s("svg", { class: `tl fig-${size}`, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": label, "data-words": "data" }, kids);
}

// The card: the rule in one sentence, the chart at four widths; under it
// the switch, a rule change coming, and how vesting works.
function timeline(S, cur, days) {
  const c = S.chain, a = S.awards;
  const T = timelineSeries(S, days), F = figures(a);
  const cap = linearFallback(c, a) ? linearSoon(c) : T.linear ? tr`Each day's award is released to you in equal parts over ${T.dv} days.` : tr`Every morning, about ${(100 / T.dv).toFixed(1)}% of what's still vesting is released to you.`;
  const sw = c.switch, change = vestChangeWords(c);
  return h("figure.figure.tl-card.hfig", h("div.card.tl-inner", h("p.tl-cap", cap), ["w", "l", "m", "n"].map((z) => tlSvg(S, T, F, z))),
    h("figcaption.figcap", sw && c.currency.test ? SWITCH_WORDS.caption(dayDate(sw.day)) : null, change ? ` ${change}` : null, howBox(vestWords(c), null, null, tr("How vesting works"))));
}

// ---------------------------------------------------------------- the release figure
// What's vesting now, released day by day if nothing more is earned: the
// cumulative release against the balance itself (DESIGN.md 2.1). Drawn
// twice, for a wide and a narrow column, so its words stay at 12 px or
// more; app.css shows one.
const HORIZON = 182;

// The marks on the curve under vestRule 2: a month on, when all of it is
// released more than a week after that, and the day all of it is
// released, `end` days on (0 when nothing is vesting, or not all of it
// within the figure). The end's words go on their own line under the
// axis, so the two never meet.
function linearMarks(example, end, at) {
  const marks = !end || end > 37 ? [[30, example ? tr("After 1 month") : `By ${at(30)}`]] : [];
  if (end) marks.push([end, example ? `All of it after ${end} days` : `All by ${at(end)}`, "under"]);
  return marks;
}

function releaseFigure(S, cur, example) {
  const c = S.chain;
  if (!example && linearFallback(c, S.awards)) {
    return h("figure.figure.relfig.hfig", h("div.rfcard", h("div.rfhead", h("b", tr("When what's vesting is released"))), h("p.small.mt8", linearSoon(c))),
      h("figcaption.figcap", howBox(vestWords(c), null, null, tr("How vesting works"))));
  }
  // vestRule 2: each award in equal parts over d days, so what is vesting
  // now is all released within d days
  const linear = vestsLinearly(c), d = (c.rules && c.rules.vest_divisor) || 90;
  const vesting = example ? (10000n * 10n ** 18n).toString() : S.awards.vesting;
  const todayDay = chainToday(c);
  // While the currency is a test one, the curve stops at the switch: every
  // is deleted then, so nothing after it would mean anything.
  // the releases left before the switch: one a day up to the day before it,
  // none on that last day itself (P61 3.6 step 4)
  // With no first day set (no genesis), the example is the plain one, from
  // its Day 1, with no switch to stop at.
  const cutK = c.switch && c.currency.test && !(example && c.start_day == null) ? Math.max(0, c.switch.day - todayDay - 1) : null;
  // vestRule 2: d days, or as many as the node's list reaches when its day
  // is ahead of this page's (around midnight)
  const node = linear && !example ? S.awards.projection : null;
  const span = cutK != null ? Math.max(1, cutK + 1) : linear ? Math.max(d, node ? node.released.length - (todayDay - node.from_day) : 0) : HORIZON;
  // vestRule 1's curve from the rule; vestRule 2's from the node, or for
  // the example one award's equal parts
  const proj = !linear ? projection(vesting, span, c.rules) : node ? nodeProjection(node, todayDay, span) : linearProjection(vesting, span, d);
  const at = (k) => dayDate(todayDay + k);
  const end = linear && units(vesting) > 0n ? proj.findIndex((p) => p.total >= units(vesting)) + 1 : 0;
  const marks = cutK != null ? [[cutK, SWITCH_WORDS.released(at(cutK)), "under"]]
    : linear ? linearMarks(example, end, at)
    : example ? [[30, tr("After 1 month")], [91, tr("After 3 months")], [182, tr("After 6 months")]]
      : [[30, `By ${at(30)}`], [91, `By ${at(91)}`], [182, `By ${at(182)}`]];
  const marksN = example ? marks.slice(0, 2) : marks.slice(0, 2).map(([k, w, side]) => [k, w.replace(/ [A-Z][a-z]{2} (?=\d)/, " "), side]);
  const head = example
    ? h("div.rfhead", h("b", tr("How an award is released")), h("span.tag.example", tr("Example")))
    : h("div.rfhead", h("b", tr("When what's vesting is released")), cutK === 0 ? null : h("span.rfkey", tr("Released by each date, if nothing more is earned.")));
  const sw = c.switch;
  // With one release left, it is the one the lede names for tomorrow, and
  // the rest is what's deleted.
  const nr = !example && S.awards && S.awards.next_payout;
  const one = nr && !nr.expected && (nr.first_day == null || nr.first_day === nr.last_day);
  const next = cutK === 1 && one && nr.day === todayDay + 1 && units(nr.amount) <= units(vesting) ? units(nr.amount) : null;
  // no first day yet: the plain example, and nothing about balances that
  // don't exist yet
  const how = linear ? tr`Every morning at 00:04 UTC a part of each award is released to you, all of it ${d} days after it starts vesting.`
    : tr("Every morning at 00:04 UTC some of what's vesting is released to you, about half of it in 9 weeks.");
  const change = vestChangeWords(c);
  const caption = example && c.start_day == null ? [how]
    : [`${how} `, sw && c.currency.test ? SWITCH_WORDS.caption(dayDate(sw.day)) : linear ? "New awards are released the same way." : "New awards join it and are released the same way.", change ? ` ${change}` : null];
  return h("figure.figure.relfig.hfig", h("div.rfcard", head,
    curveSvg(vesting, proj, span, todayDay, cutK, marks, false, example, sw, next, linear),
    curveSvg(vesting, proj, span, todayDay, cutK, marksN, true, example, sw, next, linear)),
  h("figcaption.figcap", caption, howBox(vestWords(S.chain), null, null, tr("How vesting works"))));
}

function curveSvg(vesting, proj, span, todayDay, cutK, marks, narrow, example, sw, next, linear) {
  // with a switch ahead, one line under the axis says what is released by
  // then; under vestRule 2, by the last release
  const keyLine = marks.some(([k, , side]) => side === "under" && k >= 1 && k <= span);
  const W = narrow ? 320 : 480, H = (narrow ? 252 : 290) + (keyLine ? 30 : 0), x0 = 2, x1 = W - 2, yTop = 36, yBase = H - 34 - (keyLine ? 30 : 0);
  const V = Number(units(vesting) / 10n ** 12n) || 1;
  const cum = (k) => (k <= 0 ? 0 : Number(proj[Math.min(k, proj.length) - 1].total / 10n ** 12n));
  const X = (k) => x0 + (k / span) * (x1 - x0);
  const Y = (v) => yBase - (v / V) * (yBase - yTop);
  // the curve ends at the last release before the switch, or at the horizon
  const last = cutK != null ? cutK : span;
  const pts = []; for (let k = 0; k <= last; k++) pts.push(`${X(k).toFixed(1)},${Y(cum(k)).toFixed(1)}`);
  if (cutK != null) pts.push(`${X(span).toFixed(1)},${Y(cum(cutK)).toFixed(1)}`);
  const id = narrow ? "N" : "W";
  const kids = [
    s("defs", s("linearGradient", { id: `rfGrad${id}`, x1: "0", y1: "0", x2: "0", y2: "1" }, s("stop", { offset: "0", class: "rf-grad-a" }), s("stop", { offset: "1", class: "rf-grad-b" })),
      s("pattern", { id: `rfHatch${id}`, width: "7", height: "7", patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" }, s("line", { x1: "0", y1: "0", x2: "0", y2: "7", class: "rf-hatch-l" }))),
    // still vesting: hatched, between the balance's line and the curve
    s("path", { class: "rf-wait", fill: `url(#rfHatch${id})`, d: `M${X(0)},${yTop} L${X(span).toFixed(1)},${yTop} L${pts.slice().reverse().join(" L")} Z` }),
    // released: in your blue, under the curve
    s("path", { class: "rf-area", fill: `url(#rfGrad${id})`, d: `M${X(0)},${yBase} L${pts.join(" L")} L${X(span).toFixed(1)},${yBase} Z` }),
    s("line", { class: "rf-base", x1: x0, y1: yBase, x2: x1, y2: yBase }),
    s("line", { class: "rf-top", x1: x0, y1: yTop, x2: x1, y2: yTop }),
    s("path", { class: "rf-line", d: `M${pts.join(" L")}` }),
  ];
  kids.push(s("text", { x: x0, y: yTop - 12 }, s("tspan", { class: "rf-v" }, amount(vesting)), s("tspan", { class: "rf-t", dx: "6" }, example ? "one award" : "vesting now")));
  // What is released by the switch, rounded down, and what is deleted then:
  // the vesting shown less it, so the two add up to the vesting shown.
  let cutParts = null;
  if (cutK != null) {
    const C = 10n ** 16n, rel = (next != null ? next : cutK > 0 ? proj[cutK - 1].total : 0n) / C;
    cutParts = [centsText(rel), centsText(units(vesting) / C - rel)];
  }
  if (cutK != null && sw) {
    // the switch: the figure's right edge, and a bracket on it from the
    // curve's end to the top, the part deleted then
    const yc = Y(cum(cutK)), xb = x1 - 7, mid = (yTop + yc) / 2;
    kids.push(s("line", { class: "rf-cut", x1: x1, y1: yTop, x2: x1, y2: yBase }),
      s("path", { class: "rf-brace", d: `M${x1},${yTop + 1} H${xb} V${yc - 1} H${x1}` }),
      s("text", { class: "rf-cut-t", x: xb - 8, y: mid - 2, "text-anchor": "end" }, SWITCH_WORDS.deletedOn(narrow ? dayDate(sw.day).slice(4) : dayDate(sw.day))),
      s("text", { class: "rf-v", x: xb - 8, y: mid + 17, "text-anchor": "end" }, cutParts[1]));
  }
  const shown = marks.filter(([k]) => k >= 1 && k <= span);
  // every mark's guide and dot first, so no line is drawn over a mark's words
  for (const [k] of shown) {
    const x = X(k), y = Y(cum(k));
    kids.push(s("line", { class: "rf-guide", x1: x, y1: y, x2: x, y2: yBase }), s("circle", { class: "rf-dot", cx: x, cy: y, r: 5 }));
  }
  shown.forEach(([k, when, side]) => {
    const x = X(k), y = Y(cum(k)), left = side === "under" || k > span * 0.8;
    // released by the switch: under the curve, in the blue it names; above
    // the dot only when the curve sits too low to hold two lines
    if (side === "under") {
      // what is released by the switch, or by the last release: its own
      // line under the axis, keyed by the dot, clear of the hatching however
      // low the curve sits
      kids.push(s("circle", { class: "rf-dot", cx: x0 + 6, cy: H - 12, r: 5 }),
        s("text", { class: "rf-t", x: x0 + 18, y: H - 7 }, `${when}: `, s("tspan", { class: "rf-v you" }, cutParts ? cutParts[0] : amount(proj[k - 1].total.toString()))));
      return;
    }
    const tx = left ? x - 12 : x + 10, ty = y + (left ? 26 : 0), anchor = left ? "end" : "start";
    kids.push(s("text", { class: "rf-t", x: tx, y: ty + 16, "text-anchor": anchor }, when),
      s("text", { class: `rf-v${cutK != null ? " you" : ""}`, x: tx, y: ty + 34, "text-anchor": anchor }, cutK != null && k === cutK ? cutParts[0] : amount(proj[k - 1].total.toString())));
  });
  // the axis: today, then each month's first day, or each week's up to the switch
  kids.push(s("text", { class: "rf-ax now", x: x0, y: yBase + 22 }, example && cutK == null ? "Day 1" : "Today"));
  const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const tick = (k, label, anchor = "middle") => kids.push(s("line", { class: "rf-tick", x1: X(k), y1: yBase, x2: X(k), y2: yBase + 5 }), s("text", { class: "rf-ax", x: X(k), y: yBase + 22, "text-anchor": anchor }, label));
  if (example && cutK == null && linear) {
    for (const k of [30, 60]) if (k < span) tick(k, `${k / 30} month${k > 30 ? "s" : ""}`);
    tick(span, `${span} days`, "end");
  } else if (example && cutK == null) {
    tick(91, "3 months");
    tick(182, "6 months", "end");
  } else if (cutK != null) {
    if (!narrow) for (let k = 7; k < span; k += 7) if (X(k) > x0 + 50 && X(span) - X(k) >= 56) tick(k, dayDate(todayDay + k).slice(4));
    tick(span, dayDate(todayDay + span).slice(4), "end");
  } else {
    for (let k = 1; k <= span; k++) {
      const d = new Date((todayDay + k) * DAY_MS);
      if (d.getUTCDate() !== 1 || X(k) < x0 + (narrow ? 44 : 50) || X(k) > x1 - 14) continue;
      if (narrow && ![0, 2, 5, 8].includes(d.getUTCMonth())) continue;
      if (X(span) - X(k) < (narrow ? 60 : 56)) continue;
      tick(k, MON[d.getUTCMonth()]);
    }
    tick(span, dayDate(todayDay + span).slice(4), "end");
  }
  return s("svg", { class: `rf ${narrow ? "fig-n" : "fig-w"}`, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": tr`${amount(vesting)} vesting now, and how much of it is released by each date` }, kids);
}

// ---------------------------------------------------------------- each day
function eachDay(S, A, days) {
  const a = S.awards;
  const t = a.today;
  const off = !!(a.next_payout && a.next_payout.expected);
  // The days the next payout holds aren't listed until it settles them:
  // their row comes from next_payout itself. Off the roster it runs on past
  // today, the walk's estimate, so it reads as a running total.
  const np = a.next_payout;
  const pendingRow = np && (np.expected || np.first_day < np.last_day)
    ? h("tr.pending", h("td", { class: "span" }, np.expected ? [h("b.ph-hide", tr`Since ${dayDate(np.first_day)}`), h("b.ph-show", tr`Since ${dayDate(np.first_day).slice(4)}`)] : [h("b.ph-hide", spanWords(np.first_day, np.last_day)), h("b.ph-show", spanShort(np.first_day, np.last_day))],
        h("span.lowmark", np.expected ? tr("not paid yet") : `paid ${np.day === chainToday(S.chain) + 1 ? "tomorrow" : dayDate(np.day)}`)),
      h("td.num", "–"), h("td.num.r", linearFallback(S.chain, a) ? "—" : np.expected ? `about ${amount(np.amount, { dp: 0 })}` : amount(np.amount)), h("td.num.ph-hide", "–"), h("td.num.ph-hide", "–"))
    : null;
  const todayRow = h("tr.today", h("td", { colspan: "5" }, h("b", dayDate(t.day)), off ? ", today: not validating, so your validator earns nothing." :
    [" · ", tr("Today so far"), " · ", tr("Votes"), " ", t.votes.toLocaleString(language().locale), " · ", tr("Blocks"), " ", t.blocks.toLocaleString(language().locale)]));
  const all = !!S.awardsAllDays;
  const groups = payoutRows(days);
  // still vesting after each row's newest day, by the page's one rule
  // (figures): earned through it less released and forfeited, each
  // rounded down, so the newest row says what the headline says
  // a total the series can't read (lib.js lineOnce): each row the node's own
  const T = lineOnce(() => timelineSeries(S, days), () => null);
  // Where a walked-back figure is below zero (the node's totals short of
  // the days it lists), or no series could be built, the node's own figure
  // for the row instead, and a line under the table says so.
  let own = false;
  const vestAfter = (g) => {
    const k = g.last + 1;
    const vc = T && T.E[k] != null && T.E[k] >= 0n && T.R[k] >= 0n && T.Fo[k] >= 0n ? vestingCents(T.E[k], T.R[k], T.Fo[k]) : null;
    if (vc != null && vc >= 0n) return centsText(vc);
    // read first: a row whose own figure can't be read either says so,
    // and no line claims it for the node's record
    const text = amount(g.vesting_after);
    own = true;
    return text;
  };
  // a row that can't be read: its day, and that it couldn't be read
  const unread = (g) => h("tr.unread", h("td", h("b", dayDate(g.last))), h("td", { colspan: "4" }, h("span.dim", UNREAD)));
  const rows = groups.slice(0, all ? groups.length : 6).map((g) => (g.unread ? unread(g) : lineOnce(() => h("tr",
    h("td", { class: g.first === g.last ? null : "span" }, g.first === g.last ? h("b", dayDate(g.last)) : [h("b.ph-hide", spanWords(g.first, g.last)), h("b.ph-show", spanShort(g.first, g.last))],
      g.first < g.last && g.paid_day != null ? h("span.lowmark", `paid ${g.paid_day === chainToday(S.chain) ? "today" : dayDate(g.paid_day)}`) : null,
      g.off_ms != null && g.off_ms >= 3600000 ? h("span.lowmark", tr`This computer off ${Math.round(g.off_ms / 3600000)} h`) : null),
    h("td.num", amount(g.award.toString())), h("td.num.r", amount(g.released.toString())), h("td.num.ph-hide", amount(g.fees.toString())), h("td.num.ph-hide", vestAfter(g))), () => unread(g))));
  // One slot a calendar day up to today: the days the next payout holds
  // aren't listed until it settles them, so they stand as empty slots, as
  // does a day that can't be read.
  const listed = days.slice().reverse();
  const series = [];
  for (const d of listed) {
    const prev = series[series.length - 1];
    if (prev) for (let k = prev.day + 1; k < d.day; k++) series.push({ day: k, gap: true });
    series.push(readDay(d) ? d : { day: d.day, gap: true, unread: true });
  }
  if (series.length) for (let k = series[series.length - 1].day + 1; k < t.day; k++) series.push({ day: k, gap: true });
  return h("section.section", h("span.label", tr("Each day")), h("div.card.daycard",
    h("div.dayhead", h("div.legend", h("span", h("i.e"), tr("Earned")), h("span", h("i.r"), tr("Released")),
      paidRuns(series).length ? h("span", h("i.p"), tr("Paid together")) : null,
      series.some((r) => r.gap && !r.unread) ? h("span", h("i.g"), tr("Not paid yet")) : null,
      t.estimate && lineOnce(() => units(t.estimate) > 0n, () => false) ? h("span", h("i.t"), tr("Today so far")) : null), h("span.cap", tr("Each day's award starts vesting at 00:04 UTC the next morning."))),
    days.length ? [dayChart(series, t, false), dayChart(series, t, false, true), dayChart(series.slice(-13), t, true)] : null,
    lineOnce(() => awardDetail(S, days.find((d) => d.final === true)), () => null),
    off ? h("p.cap.mt8", tr("While it isn't validating, each day's release reaches you at the next payout.")) : null,
    h("table.table.daytable", { "data-words": "data" }, h("thead", h("tr", h("th", tr("Day")), h("th.num", tr("Earned")), h("th.num", tr("Released")), h("th.num.ph-hide", tr("Fees earned")), h("th.num.ph-hide", tr("Still vesting")))), h("tbody", todayRow, pendingRow, rows)),
    own ? h("p.cap.mt8", OWN_RECORD) : null,
    days.length > 6 ? h("button.linkbtn.showall", { type: "button", "aria-expanded": all ? "true" : "false", onclick: () => { S.awardsAllDays = !all; if (A) A.rerender(); } }, all ? tr("Show the last 6 days") : tr`Show all ${days.length} days`) : null));
}

// The day rows, newest first, with the days one payout paid together (the
// best-effort walk off the roster; on it, a walk that caught up a gap) as
// one row: their span, what they earned, released and earned in fees, and
// what was still vesting after the newest of them. Every listed day is
// settled and paid in the step that settled it; `paid_day` null means only
// that it had nothing to pay (P61 7.4; API-SAMPLES 3).
// A day whose amounts can't be read is a row of its own, `unread`, which
// joins no other.
export function payoutRows(days) {
  const out = [];
  for (const d of days) {
    const v = readDay(d);
    if (!v) {
      out.push({ first: d.day, last: d.day, unread: true });
      continue;
    }
    const prev = out[out.length - 1];
    if (prev && !prev.unread && prev.first === d.day + 1 && d.paid_day != null && prev.paid_day === d.paid_day) {
      prev.first = d.day;
      prev.award += v.award;
      prev.released += v.released;
      prev.fees += v.fees;
      // the longest the node recorded; unknown (null) days add nothing
      if (d.off_ms != null) prev.off_ms = Math.max(prev.off_ms ?? 0, d.off_ms);
      continue;
    }
    out.push({ first: d.day, last: d.day, paid_day: d.paid_day ?? null, award: v.award, released: v.released, fees: v.fees, vesting_after: d.vesting_after, off_ms: d.off_ms ?? null });
  }
  return out;
}

// The runs of chart slots one payout paid together: two or more days in a
// row with the same paid_day.
function paidRuns(list) {
  const out = [];
  list.forEach((r, i) => {
    if (r.gap || r.paid_day == null) return;
    const prev = out[out.length - 1];
    if (prev && prev.i1 === i - 1 && prev.paid_day === r.paid_day) prev.i1 = i;
    else out.push({ i0: i, i1: i, paid_day: r.paid_day });
  });
  return out.filter((g) => g.i1 > g.i0);
}

// Drawn at three widths, as the timeline is, so its words stay at 12 px or
// more: wide, `mid` (761 to 1,180 px) and narrow.
function dayChart(list, today, narrow, mid = false) {
  const n = list.length + 1;
  const runs = paidRuns(list), drop = runs.length ? 6 : 0;
  const W = narrow ? 296 : mid ? 620 : 1060, H = (narrow ? 150 : 170) + drop, left = narrow ? 40 : 48, base = H - 26 - drop, top = 12;
  // a figure the page can't read draws as nothing; its row says so
  const val = (x) => lineOnce(() => Number(units(x) / 10n ** 12n) / 1e6, () => 0);
  const peak = Math.max(1, ...list.filter((r) => !r.gap).map((r) => Math.max(val(r.award.total), val(r.released))), today.estimate ? val(today.estimate) : 0);
  const step = niceStep(peak / 3);
  const max = step * 3;
  const Yv = (v) => base - (Math.min(v, max) / max) * (base - top);
  const sw = (W - left) / n, bw = sw * (narrow ? 0.7 : 0.62), half = bw / 2 - 1;
  const kids = [];
  for (const g of [step, step * 2, step * 3]) kids.push(s("line", { class: "dc-grid", x1: left, y1: Yv(g), x2: W, y2: Yv(g) }), s("text", { class: "dc-ax", x: 0, y: Yv(g) + 4 }, short_k(g)));
  kids.push(s("line", { class: "dc-grid", x1: left, y1: base, x2: W, y2: base }));
  list.forEach((r, i) => {
    const x = left + i * sw + (sw - bw) / 2;
    // a day not settled yet: an empty slot on a dashed baseline
    if (r.gap) return kids.push(s("line", { class: "dc-gap", x1: x.toFixed(1), y1: base, x2: (x + bw).toFixed(1), y2: base }));
    const e = val(r.award.total), rel = val(r.released);
    kids.push(s("rect", { class: "dc-e", x: x.toFixed(1), y: Yv(e).toFixed(1), width: half.toFixed(1), height: (base - Yv(e)).toFixed(1), rx: 1.5 }));
    if (rel > 0) kids.push(s("rect", { class: "dc-r", x: (x + half + 2).toFixed(1), y: Yv(rel).toFixed(1), width: half.toFixed(1), height: Math.max(1, base - Yv(rel)).toFixed(1), rx: 1.5 }));
  });
  // a bracket under the days one payout paid together, as the table's row
  for (const g of runs) {
    const x0 = left + g.i0 * sw + (sw - bw) / 2, x1 = left + g.i1 * sw + (sw + bw) / 2;
    kids.push(s("g", { class: "dc-pay" }, s("title", {}, `Paid together on ${dayDate(g.paid_day)}`),
      s("path", { d: `M${x0.toFixed(1)} ${base + 3}V${base + 7}H${x1.toFixed(1)}V${base + 3}` })));
  }
  const xt = left + (n - 1) * sw + (sw - bw) / 2, est = today.estimate ? val(today.estimate) : 0;
  if (est > 0) kids.push(s("rect", { class: "dc-t", x: xt.toFixed(1), y: Yv(est).toFixed(1), width: half.toFixed(1), height: Math.max(2, base - Yv(est)).toFixed(1), rx: 1.5 }));
  const lab = (i, t, cls, anchor) => s("text", { class: `dc-ax${cls ? " " + cls : ""}`, x: (left + i * sw + sw / 2).toFixed(1), y: H - 6, "text-anchor": anchor }, t);
  if (list.length) kids.push(lab(0, dayDate(list[0].day).slice(4), "", "start"));
  if (!narrow && list.length > 8) kids.push(lab(Math.floor(n / 2), dayDate(list[Math.floor(n / 2)].day).slice(4), "", "middle"));
  kids.push(lab(n - 1, "Today", "now", "end"));
  return s("svg", { class: `dc ${narrow ? "fig-n" : mid ? "fig-m" : "fig-w"}`, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": tr("Each day's award, and what was released that day"), "data-words": "data" }, kids);
}
function niceStep(x) {
  const p = 10 ** Math.floor(Math.log10(Math.max(x, 1e-9)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= x) return m * p;
  return 10 * p;
}
const short_k = (v) => (v >= 1000 ? `${+(v / 1000).toFixed(1)}k` : `${+v.toFixed(2)}`);

// ---------------------------------------------------------------- sent and received: the rows
// Account's balance part (account.js) holds the list; its rows are drawn
// here. One in a block whose result was recorded is done, final or not,
// with a note until it is final (txstate.js); these are the rest.
const TX_STATE = { waiting_for_block: "Waiting for a block", in_block: "In a block", final: "Final", refused: "Not sent", failed: "Failed, fee paid", expired: "Expired, not sent", replaced: "Replaced, not sent" };
export function transfersCard(S, cur) {
  const list = (S.transfers && S.transfers.transfers) || [];
  if (!list.length && S.transfers && S.transfers.more) {
    // other assets' transfers on top, which the list leaves out: none of
    // the currency's among the newest; the explorer pages on to older ones
    const acct = (S.awards && S.awards.account) || (S.chainMe && S.chainMe.wallet) || null;
    return h("div.card", h("p.small.dim.m0", tr`No ${cur} transfers among the newest. Older ones may follow.`,
      acct ? [" ", h("a", { href: `/chain/account/${acct}`, "data-nav": "" }, tr("See them in the explorer."))] : null));
  }
  if (!list.length) return h("div.card", h("p.small.dim.m0", tr("Nothing sent or received yet.")));
  // a row that can't be read: said so, its neighbours as they are
  const unread = () => h("li", h("div.txrow.unread", h("span.txi"), h("span.txm", h("span.sub", UNREAD)), h("span"), h("span.chevgap")));
  return h("div.card", h("ul.txlist", { "data-words": "data" }, list.map((t) => lineOnce(() => {
    const into = t.dir === "in";
    // waiting, but dropped by this validator's queue, with why (send.js)
    const left = t.state === "waiting_for_block" && t.error ? (t.error.code === "0x0303" ? tr("Expired, not sent") : tr("Dropped, not sent")) : null;
    const done = (t.state === "final" || t.state === "in_block") && t.result_recorded !== false;
    // a block that held it and wasn't kept: waiting again, or, once certain, didn't go through
    const after = afterWords(memo(S), rowAfterBlock(memo(S), { ...t, block: t.height != null ? { height: t.height } : null }, { own: t.dir === "out" }), t.id, { now: S && typeof S.now === "function" ? S.now() * 1000 : Date.now(), at: (ms) => here(sec(ms)) });
    const note = done ? (t.state === "in_block" ? finalNote(t.final_eta ? here(sec(t.final_eta)) : null) : null) : after && !left ? after.note : null;
    const pending = !left && !done && (t.state === "waiting_for_block" || t.state === "in_block");
    const inner = [h("span", { class: `txi${into ? " in" : ""}` }, icon(into ? "in" : "out", "")),
      h("span.txm", h("b", into ? tr("Received from ") : tr("Sent to "), h("span.mono", short(t.counterparty))), h("span.sub", `${dayDate(dayOf(t.time))}, ${here(sec(t.time))}`, t.fee && !into ? [" ", h("span.nowrap", `· fee ${feeAmount(t.fee)}`)] : "", note ? [" ", h("span", `· ${note}`)] : "")),
      h("span", { class: `amt${into ? " in" : ""}` }, `${into ? "+" : "−"}${amount(t.amount)}`, h("small", { class: pending ? "wait" : null }, (done ? DONE : left || (after && after.label) || (t.state === "final" && t.result_recorded === false ? tr("Final, result not kept") : TX_STATE[t.state] || t.state))))];
    return into ? h("li", h("div.txrow", inner, h("span.chevgap"))) : h("li", h("a.txrow", { href: `/awards/send/${t.id}`, "data-nav": "" }, inner, icon("arrow", "g chev")));
  }, unread))));
}

// ---------------------------------------------------------------- the other states
function catchingUp(S, cur) {
  const k = S.chain.catch_up || {};
  const pct = k.target ? Math.min(100, Math.round((k.have / k.target) * 100)) : 0;
  const mins = k.seconds_left != null ? Math.max(1, Math.round(k.seconds_left / 60)) : null;
  return h("section.hero.awhero", h("div.htext", eyebrow(S, cur), h("div", { "data-answer": "" }, h("h1.h1", tr("Catching up with the chain.")),
    h("p.lede", tr`Your balance shows once this computer has the latest blocks${mins ? `, in about ${mins} ${mins === 1 ? "minute" : "minutes"}` : ""}.`),
    h("div.syncbar", s("svg", { class: "pbar sync", viewBox: "0 0 100 8", preserveAspectRatio: "none", "aria-hidden": "true" }, s("rect", { class: "pbar-t", width: 100, height: 8, rx: 4 }), s("rect", { class: "pbar-v", width: pct, height: 8, rx: 4 }))),
    k.target ? h("p.cap", tr`Block ${k.have.toLocaleString("en-US")} of about ${k.target.toLocaleString("en-US")}`) : null,
    h("div.hbody.mt20", nothingToDo()))),
  h("figure.figure.relfig.hfig.skeleton", h("div.rfcard", h("div.rfhead", h("b", tr("When what's vesting is released"))),
    s("svg", { class: "rf", viewBox: "0 0 480 200", "aria-hidden": "true" }, s("rect", { class: "sk-bar", x: 2, y: 10, width: 150, height: 14, rx: 7 }),
      s("path", { class: "sk-curve", d: "M2,180 C120,110 260,70 478,52" }), s("line", { class: "rf-base", x1: 2, y1: 180, x2: 478, y2: 180 }))),
  h("figcaption.figcap", tr("The figure shows here once this computer has caught up."))));
}

function notAuthorized(S, cur) {
  const c = S.chain;
  // no chain announced: nothing to sign for until a release announces it
  if (c.state === "before_start" && !c.network_id) {
    return h("section.hero.awhero", h("div.htext", eyebrow(S, cur), h("div", { "data-answer": "" }, h("h1.h1", tr("The 6529 chain hasn't started.")),
      h("p.lede", tr("Signing for it opens when a release announces the chain.")),
      h("div.hbody", nothingToDo()))),
    releaseFigure(S, cur, true));
  }
  // left out of the first roster: why, and what brings it in
  const why = leftOut(S);
  if (why) {
    const w = leftOutWords(why);
    const net = !!(w.net && w.net(why, S));
    return h("section.hero.awhero", h("div.htext", eyebrow(S, cur), h("div", { "data-answer": "" }, h("h1.h1", w.h1), h("p.lede", w.lede(why, S)),
      h("div.hbody", w.keys ? h("div.btns", btn(tr("Open Keys"), { href: "/keys", icon: "key" })) : net ? [checkNetwork(), h("div.btns.mt16", btn(tr("Open Network"), { href: "/network" }))] : nothingToDo(w.done)))),
    releaseFigure(S, cur, true));
  }
  // rc.24: the chain's own record of the account's seat (chainauth.js
  // chainSeat), never "joins" for an account it seats: this computer's key
  // named, or another computer's key, which this computer takes over
  const seat = chainSeat(S);
  if (seat && !chainSigning()) {
    const self = !!selfJoin(S) || !!switchWords(S);
    return h("section.hero.awhero", h("div.htext", eyebrow(S, cur), h("div", { "data-answer": "" },
      seat.mine ? [h("h1.h1", ON_CHAIN), h("p.lede", tr("The chain names this computer's key for your wallet. Its awards show here once this computer has read them.")), h("div.hbody", nothingToDo())]
        : [h("h1.h1", SEAT_H1), h("p.lede", `${takesOver(S)}${switchWords(S) ? "" : tr(" Daily TDH signing goes on as before.")}`), h("div.hbody", self ? nothingToDo() : waitLine(S))])),
    releaseFigure(S, cur, true));
  }
  // rc.16: no chain signature; the next release joins it (chainauth.js)
  if (!chainSigning()) {
    if (!dailyRegistered(S)) {
      return h("section.hero.awhero", h("div.htext", eyebrow(S, cur), h("div", { "data-answer": "" }, h("h1.h1", tr("Authorize your validator first.")),
        h("p.lede", tr`Authorize it for daily TDH on Keys. It joins the chain ${joinsWhen(S)} after that.`),
        h("div.hbody", h("div.btns", btn(tr("Open Keys"), { href: "/keys", icon: "key" }))))),
      releaseFigure(S, cur, true));
    }
    // under the join rules it uses its daily authorization, with nothing
    // to sign (selfJoin)
    const self = selfJoin(S);
    return h("section.hero.awhero", h("div.htext", eyebrow(S, cur), h("div", { "data-answer": "" }, h("h1.h1", self ? tr`Your validator joins the chain ${joinsWhen(S)}.` : tr("Your validator joins with the next update.")),
      h("p.lede", tr`From then it earns ${cur} on the 6529 chain. Until then, daily TDH signing goes on as before.`),
      h("div.hbody", self ? nothingToDo() : waitLine(S)))),
    releaseFigure(S, cur, true));
  }
  // with no genesis set, no day: the chain hasn't started
  const starts = c.state !== "before_start" ? "" : c.start_day != null ? `The 6529 chain starts ${dayDate(c.start_day)}. ` : "The 6529 chain hasn't started. ";
  return h("section.hero.awhero", h("div.htext", eyebrow(S, cur), h("div", { "data-answer": "" }, h("h1.h1", tr("Authorize your key to earn awards.")),
    h("p.lede", `${starts}To vote on ${starts ? "its" : "the 6529 chain's"} blocks and earn ${cur}, your wallet signs once more.`),
    h("div.hbody", h("div.btns", btn(tr("Authorize for the chain"), { href: "/keys/chain", icon: "key" })), h("p.cap.mt12", tr("One signature, with no fee or gas. It moves nothing, and daily TDH signing goes on either way."))))),
  releaseFigure(S, cur, true));
}

// Before any award has settled: when the key joins and when the first
// part becomes available, as the node's authorization gives them.
function firstDays(S, cur) {
  const au = S.chainAuth || {};
  const joins = au.joins_day, first = au.first_spendable_day;
  const today = chainToday(S.chain);
  // nothing is earned before the chain's first slot, even on its first day
  const joined = joins != null && joins <= today && S.chain.state !== "before_start";
  const showBudget = (joined || (joins == null && S.awards.roster?.on)) && showAwardBudget(S);
  // collected for the first roster, or seated by the genesis (rc.16: by the
  // daily grant, in_roster from the first day): on it from that day
  const first1 = au.state === "collected" || (au.state === "in_roster" && S.chain.state === "before_start");
  const line = showBudget
    ? h("p.earnline.busy", icon("busy", "g"), voteLine())
    : joined ? null
    : first1 && joins == null ? h("p.earnline.calm", icon("clock", "g"), tr("Your key validates from the chain's first day."))
    : joins != null && first1 ? h("p.earnline.calm", icon("clock", "g"), tr`Your key validates from ${joins === today ? "today, " : joins === today + 1 ? "tomorrow, " : ""}${S.chain.state === "before_start" && joins === S.chain.start_day && startsAt(S.chain) ? startsAt(S.chain) : dayDate(joins)}, the chain's first day.`)
      : joins != null ? h("div.earnwrap", h("p.earnline.calm", icon("clock", "g"), tr`Your key joins the chain ${joins === today + 1 ? "tomorrow, " : ""}${dayDate(joins)}.`),
        howBox(au.cut_time != null ? tr("The chain's first validators were set before you signed. A later signature joins the day after the chain starts.") : tr("The chain starts with 6529's own validators. Everyone who signed before it starts joins the next day."), null, null, tr("Why not the first day"))) : null;
  return h("section.hero.awhero", h("div.htext", eyebrow(S, cur), line, h("div", { "data-answer": "" }, h("h1.h1", tr`No ${cur} yet.`),
    h("p.lede", [joined || joins == null ? "" : tr("It earns from that day. "), first != null ? tr`Your first ${cur} is available ${dayDate(first)} after 00:04 UTC.` : ""].join("")),
    showBudget ? [awardEstimate(S.awards.today), awardBudget()] : null,
    h("div.hbody", nothingToDo()))),
  releaseFigure(S, cur, true));
}
