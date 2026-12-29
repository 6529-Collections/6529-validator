import { tr } from "./language.js";
// Network awards (rc.18): what the whole 6529 chain paid, day by day, and
// your account's part of it; how your part follows from your blocks and
// votes; who earned; and the day's blocks. Open to everyone who can read
// this validator.
//
// Every figure is the node's (GET /api/v1/awards/network/days, /day/{d},
// /day/{d}/blocks: API-READ.md; your own days from GET /api/v1/awards/days).
// The page shows the paid figures it is given and never shares an award
// out itself. The chain pays per key per day, so a block carries no award
// of its own: a block's row says who made it and whose votes it carried.
// Nothing is read from anywhere but this validator.

import { h, s, icon, closeButton, dayDate, getJson, ord, short, fmt, plural } from "./lib.js";
import { units, amount } from "./chain.js";
import { stripes, keycode } from "./picture.js";

// ---------------------------------------------------------------- where it reads
export const PAGE = "/awards/network";
export const pagePath = (d) => `${PAGE}/${d}`;
export const BLOCKS_PAGE = 60;
export const API = {
  days: (to) => `/api/v1/awards/network/days?limit=64${to != null ? `&to=${to}` : ""}`,
  day: (d, after) => `/api/v1/awards/network/day/${d}?limit=1000${after != null ? `&after=${after}` : ""}`,
  blocks: (d, after) => `/api/v1/awards/network/day/${d}/blocks?limit=${BLOCKS_PAGE}${after != null ? `&after_slot=${after}` : ""}`,
  // this computer's own ledger: at most 64 days an answer, newest first
  mine: (from, to) => `/api/v1/awards/days?from=${from}${to != null ? `&to=${to}` : ""}`,
};
// The day a path names, or null for the newest settled day.
export function dayOfPath(p) {
  const m = /^\/awards\/network\/(\d{1,9})$/.exec(p || "");
  return m ? +m[1] : null;
}
export const isPage = (p) => /^\/awards\/network(\/\d{1,9})?$/.test(p || "");
// A list read a page at a time stops after this many pages: about 11
// years of days, or 100,000 keys.
const MAX_PAGES = 64;

// What app.js reads for this page, through its own get(): the chain (its
// currency and slot length), this computer's awards (its account) and its
// own days, the chain's days, the day shown and its first blocks. A node
// without the network routes answers 404, and the page says so.
export function netReads(S, get) {
  const bump = () => { S.netSeq = (S.netSeq || 0) + 1; };
  const gone = (k) => (e) => { if (e && e.status === 404) { S[k] = null; bump(); } };
  get("chain", "/api/v1/chain", 5000, (v) => { S.chain = v; }, gone("chain"));
  get("awards", "/api/v1/awards", 60000, (v) => { S.awards = v; bump(); }, gone("awards"));
  // every day of the chain, newest first, 64 at a time
  get("netDays", API.days(null), 60000, async (v) => {
    const all = [...(v.days || [])];
    let to = v.next_to, n = 1;
    while (to != null && n++ < MAX_PAGES) { const more = await getJson(API.days(to)); all.push(...(more.days || [])); to = more.next_to; }
    S.netDays = { ...v, days: all };
    bump();
  }, gone("netDays"));
  const L = S.netDays;
  // your own days over the same span, 64 at a time, newest first: what your
  // account was paid each day
  if (L && L.first_day != null) {
    get("netMine", API.mine(L.first_day, null), 60000, async (v) => {
      // the newest 64 days, then older windows of at most 64 days (the
      // route answers 400 to a wider one) back to the chain's first day; a
      // window that fails keeps what was read before it
      // the older windows are settled and don't change: read again only
      // when the newest window moves on (once a day), not every minute
      let older = [];
      if ((v.days || []).length >= 64) {
        const top = Math.min(...v.days.map((x) => x.day)) - 1, key = `${String(v.account || "").toLowerCase()}:${L.first_day}:${top}`;
        if (S.netMineOld && S.netMineOld.key === key) older = S.netMineOld.days;
        else {
          let to = top, n = 1, whole = true;
          while (to >= L.first_day && n++ < MAX_PAGES * 4) {
            const from = Math.max(L.first_day, to - 63);
            try { older.push(...((await getJson(API.mine(from, to))).days || [])); } catch (_) { whole = false; break; }
            to = from - 1;
          }
          if (whole) S.netMineOld = { key, days: older };
        }
      }
      S.netMine = { ...v, days: [...(v.days || []), ...older] };
      bump();
    }, (e) => { if (e && e.status === 404) { S.netMine = null; bump(); } });
  }
  const d = shownDay(S);
  if (d == null) return;
  const days = S.netDay || (S.netDay = {});
  // settled with its settle final, or settled with no settle to wait for
  // (not recorded, paid on a later day): its answer won't change
  const still = (x) => !!x && x.state === "settled" && (settledFinal(x) || x.settle == null);
  // a settled, final day doesn't change; any other is read every 30 s
  get(`netDay${d}`, API.day(d, null), still(days[d]) ? 600000 : 30000, async (v) => {
    // an open day's ranks move between pages: a key once, its first row
    const seen = new Set(), keys = [];
    const take = (rows) => { for (const k of rows || []) { const id = `${k.key_id}|${String(k.account).toLowerCase()}`; if (!seen.has(id)) { seen.add(id); keys.push(k); } } };
    take(v.keys);
    let after = v.next_after, n = 1;
    while (after != null && n++ < MAX_PAGES) { const more = await getJson(API.day(d, after)); take(more.keys); after = more.next_after; }
    days[d] = { ...v, keys };
    bump();
  }, (e) => { if (e && e.status === 404) { days[d] = null; bump(); } });
}

// The day shown: the path's, else the newest settled day, else the newest.
export function shownDay(S) {
  const d = dayOfPath(S.path);
  if (d != null) return d;
  const L = S.netDays && S.netDays.days;
  if (!L || !L.length) return null;
  const settled = L.find((x) => x.state === "settled");
  return (settled || L[0]).day;
}

// ---------------------------------------------------------------- the node's answers, read once
const big = (x) => (x == null ? null : units(x));
const add = (a, b) => (a == null ? b : b == null ? a : a + b);
const sameAcct = (a, b) => !!a && !!b && String(a).toLowerCase() === String(b).toLowerCase();
const CENT = 10n ** 16n;

// A paid figure: the award and its two parts, exact.
function readPaid(p) {
  if (!p || !p.award) return null;
  return { total: big(p.award.total), blocks: big(p.award.blocks_part), votes: big(p.award.votes_part) };
}

// One day's answer (route 2), as the page uses it. Accounts gather their
// keys' rows: sums of the node's figures, ranked by what was paid, then
// vote weight, then blocks.
export function readDay(j) {
  if (!j) return null;
  const rec = j.recorded || { awards: "all", blocks: "all", votes: "all" };
  const v = {
    day: j.day, state: j.state, final: !!j.final, rec,
    slots: j.slots ?? null, blocks: j.blocks ?? null,
    votes: j.votes ? { count: j.votes.count ?? null, weight: j.votes.weight != null ? BigInt(j.votes.weight) : null } : null,
    paid: readPaid(j.paid),
    paidFor: j.paid_for ? { first: j.paid_for.first_day, last: j.paid_for.last_day } : null,
    paidWith: j.paid_with || [],
    earners: j.earners || null,
    settle: j.settle || null,
  };
  const by = new Map();
  for (const k of j.keys || []) {
    const id = String(k.account).toLowerCase();
    const a = by.get(id) || { account: k.account, keys: [], paid: null, blocks: null, votes: null, voteWeight: null };
    const kp = readPaid(k.paid);
    if (k.key_id != null) a.keys.push({ code: k.key_code, blocks: k.blocks, votes: k.votes, voteWeight: k.vote_weight != null ? BigInt(k.vote_weight) : null, paid: kp });
    if (kp) a.paid = a.paid ? { total: a.paid.total + kp.total, blocks: a.paid.blocks + kp.blocks, votes: a.paid.votes + kp.votes } : kp;
    a.blocks = add(a.blocks, k.blocks);
    a.votes = add(a.votes, k.votes);
    a.voteWeight = add(a.voteWeight, k.vote_weight != null ? BigInt(k.vote_weight) : null);
    by.set(id, a);
  }
  const cmp = (x, y) => (x === y ? 0 : x > y ? -1 : 1);
  const z = (x) => (x == null ? 0n : x);
  v.accounts = [...by.values()]
    .filter((a) => (a.paid && a.paid.total > 0n) || (a.blocks || 0) > 0 || (a.voteWeight || 0n) > 0n)
    .sort((a, b) => cmp(z(a.paid && a.paid.total), z(b.paid && b.paid.total)) || cmp(z(a.voteWeight), z(b.voteWeight)) || cmp(BigInt(a.blocks || 0), BigInt(b.blocks || 0)) || (a.account < b.account ? -1 : 1));
  v.accounts.forEach((a, i) => { a.rank = i + 1; });
  return v;
}

// A settled day whose settle blocks are final: its figures won't change.
// `final` alone also needs every recorded mark "all" (API-READ), so a day
// from before this validator kept blocks is still final here.
export const settledFinal = (x) => !!x && x.state === "settled" && (!!x.final || (!!x.settle && !!x.settle.final));

// What kind of day it is, for the words:
// - paid: its own paid figure (whole, or so far: see partOf);
// - lump: the last day of several paid together, its figure for them all;
// - inlump: a day whose pay is on a later day's figure;
// - sofar: not paid yet (today, or a day being settled);
// - unrecorded: this validator holds no record of what was paid;
// - nothing: settled with no paid figure.
export function kindOf(v) {
  if (!v) return "reading";
  if (v.paid) return v.paidFor && v.paidFor.first != null && v.paidFor.first < v.paidFor.last ? "lump" : "paid";
  if (v.paidWith.length) return "inlump";
  if (v.state === "open" || v.state === "closing") return "sofar";
  if (v.rec.awards === "none") return "unrecorded";
  return "nothing";
}
// A paid figure that isn't the day's whole: a day still being settled, a
// day only part recorded, or a day part of whose pay is on a later day.
export const partOf = (v) => !!v && !!v.paid && (v.state !== "settled" || v.rec.awards !== "all" || v.paidWith.length > 0);
// how a part figure is said: still being paid ("so far"), or settled with
// only part of its pay here ("part")
const partWord = (v) => (!partOf(v) ? null : v.state !== "settled" ? "so far" : "part");
// The one day the shares can explain: settled, paid for itself alone,
// every block, vote and payment recorded.
export function sharesHold(v) {
  return !!v && kindOf(v) === "paid" && !partOf(v) && v.rec.blocks === "all" && v.rec.votes === "all"
    && !!v.paidFor && v.paidFor.first === v.day && v.paidFor.last === v.day && v.blocks != null && !!v.votes && v.votes.weight != null && v.votes.weight > 0n && v.blocks > 0;
}
// "n of N × P" gives the paid figure to the cent: then the line is shown.
// It is a check on the node's own numbers, never a figure on the page.
export function lineHolds(n, N, P, paid) {
  if (n == null || N == null || P == null || paid == null || BigInt(N) === 0n) return false;
  const d = (BigInt(n) * P) / BigInt(N) - paid;
  return (d < 0n ? -d : d) <= CENT;
}

// This computer's account, as GET /awards names it; none on a node with no
// account (404).
const youAcct = (S) => (S.awards && S.awards.account) || null;
export const isYou = (S, acct) => sameAcct(youAcct(S), acct);
export function youOf(S, v) {
  const acct = youAcct(S);
  if (!acct || !v) return null;
  return v.accounts.find((a) => sameAcct(a.account, acct)) || { account: acct, keys: [], paid: null, blocks: 0, votes: 0, voteWeight: 0n, rank: null, none: true };
}

// ---------------------------------------------------------------- words
const bigFmt = (x) => (x == null ? "–" : x.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ","));
const shown = (x) => (x == null ? "–" : amount(x));
// a share in percent: one decimal, two under 1%
export function pctOf(a, b) {
  if (a == null || b == null || b === 0n) return "–";
  const p = Number((a * 100000n) / b) / 1000;
  return p >= 1 ? `${p.toFixed(1)}%` : p > 0 ? `${p.toFixed(2)}%` : "0%";
}
export const spanWords = (a, b) => {
  const x = dayDate(a), y = dayDate(b);
  return x.slice(-3) === y.slice(-3) ? `${x.slice(0, -4)} to ${y}` : `${x} to ${y}`;
};
// "8 to 10 Dec", for a table's small words
const spanShort = (a, b) => { const x = dayDate(a).slice(4), y = dayDate(b).slice(4); return x.slice(-3) === y.slice(-3) ? `${x.slice(0, -4)} to ${y}` : `${x} to ${y}`; };
const curOf = (S) => (S.chain && S.chain.currency && S.chain.currency.symbol) || "$fake6529";
// When the day's settle starts: this computer's awards say, else 00:04 UTC
// the next morning (chain spec 7.4).
const settlesAt = (S) => { const t = S.awards && S.awards.today && S.awards.today.settles_at; return t ? `${new Date(t).toISOString().slice(11, 16)} UTC` : "00:04 UTC"; };
const blocksIn = (v) => (v.blocks != null && v.slots != null ? `${fmt(v.blocks)} ${v.blocks === 1 ? "block" : "blocks"} in ${fmt(v.slots)} slots` : null);
// the days a lump covers, for a day inside it: from the list's entry for
// the day that paid it
function lumpOf(S, v) {
  if (!v) return null;
  if (kindOf(v) === "lump") return { first: v.paidFor.first, last: v.paidFor.last, day: v.day };
  if (!v.paidWith.length) return null;
  const to = v.paidWith[0];
  const e = ((S.netDays && S.netDays.days) || []).find((x) => x.day === to);
  const pf = e && e.paid_for;
  return { first: pf && pf.first_day != null ? pf.first_day : v.day, last: to, day: to };
}
const nw = (t) => h("span.nowrap", t);

// The day's state as small chips: settled, final or not; so far; settling;
// paid together; partly recorded.
export function chips(S, v) {
  if (!v) return [];
  const out = [];
  const k = kindOf(v);
  if (k === "unrecorded") return out;
  if (v.state === "open") out.push(h("span.tag.partial.na-chip", h("i.na-dash"), tr("So far")));
  else if (v.state === "closing") out.push(h("span.tag.partial.na-chip", h("i.na-dash"), tr("Settling")));
  else if (settledFinal(v)) out.push(h("span.tag.final.na-chip", icon("check", "gi"), tr("Settled")));
  else out.push(h("span.tag.partial.na-chip", icon("clock", "gi"), tr("Settled, not final yet")));
  const L = lumpOf(S, v);
  if (k === "lump") out.push(h("span.tag.na-chip.walk", tr`Paid together for ${spanWords(L.first, L.last)}`));
  else if (L && k === "inlump" && L.first < L.last) out.push(h("span.tag.na-chip.walk", tr`Paid together, ${spanShort(L.first, L.last)}`));
  else if (L && k !== "inlump") out.push(h("a.tag.na-chip.walk", { href: pagePath(L.day), "data-nav": "" }, tr`Part paid with ${dayDate(L.day)}`));
  if (v.paidFor && v.paidFor.first == null) out.push(h("span.tag.na-chip.none", tr("May include earlier days")));
  if (v.rec.awards === "part") out.push(h("span.tag.na-chip.none", tr("Pay partly recorded")));
  if (v.rec.blocks === "none" && v.paid) out.push(h("span.tag.na-chip.none", tr("Blocks not recorded")));
  else if (v.rec.blocks === "part") out.push(h("span.tag.na-chip.none", tr("Blocks partly recorded")));
  else if (v.rec.votes === "part") out.push(h("span.tag.na-chip.none", tr("Votes partly recorded")));
  return out;
}

// ---------------------------------------------------------------- the page
export function netAwardsPage(S, A) {
  // under the Chain tab (nav key "chain")
  const top = { on: "chain" };
  const wrap = (...kids) => ({ top, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap.na", kids)), tab: "chain", title: tr("Network awards") });
  const c = S.chain;
  const solo = (h1, line) => h("section.na-hero.na-solo", h("div.na-head", h("h1.h1", h1), h("p.na-line", line)));
  if (c === null || S.netDays === null) return wrap(eyebrow(S), solo("Network awards aren't here yet.", c === null ? tr("This release of the validator doesn't run the 6529 chain.") : tr("This validator's release doesn't keep the network's awards. An update brings them.")));
  if (c === undefined || S.netDays === undefined) return wrap(eyebrow(S), h("p.loading", tr("Reading the network's awards…")));
  const list = S.netDays.days || [];
  if (!list.length) return wrap(eyebrow(S), solo("The 6529 chain hasn't started yet.", tr("Its awards show here from its first day.")));
  const d = shownDay(S);
  if (d == null || !list.some((x) => x.day === d)) {
    return wrap(eyebrow(S), dayBar(S, A, d, null), solo("No such day on the chain.", tr`Its days run from ${dayDate(list[list.length - 1].day)} to ${dayDate(list[0].day)}.`));
  }
  const raw = S.netDay ? S.netDay[d] : undefined;
  const entry = list.find((x) => x.day === d);
  // while the day's own answer is read, its list entry gives the chips
  const view = raw ? readDay(raw)
    : raw === null ? readDay({ day: d, state: entry.state, final: entry.final, slots: entry.slots, blocks: null, paid: null, paid_for: null, paid_with: [], keys: [], recorded: { awards: "none", blocks: "none", votes: "none" } })
    : readDay({ ...entry, keys: [] });
  const k = raw === undefined ? "reading" : kindOf(view);
  return wrap(eyebrow(S), dayBar(S, A, d, view),
    k === "reading" ? h("p.loading", tr`Reading ${dayDate(d)}…`) : [hero(S, view, k), figure(S, view, k)],
    eachDay(S, A, d),
    k === "reading" || k === "unrecorded" ? null : [calc(S, view, k), whoEarned(S, A, view, k), blockLink(view)]);
}

function eyebrow(S) {
  const c = S.chain;
  return h("div.na-eyebrow", h("span.label", tr("Network awards")), c && c.currency && c.currency.test ? h("span.tag.tagtest", tr("Test currency")) : null,
    youAcct(S) ? h("a.na-mine", { href: "/awards", "data-nav": "" }, tr("Your awards"), icon("arrow", "gi")) : null);
}

// ---------------------------------------------------------------- the day bar: the day before, the day, the day after; its state
function dayBar(S, A, d, v) {
  const list = (S.netDays && S.netDays.days) || [];
  const first = list.length ? list[list.length - 1].day : null, last = list.length ? list[0].day : null;
  const step = (to, label, ic) => (to != null && first != null && to >= first && to <= last
    ? h("a.iconbtn.na-arrow", { href: pagePath(to), "data-nav": "", "aria-label": label, title: label }, icon(ic, "gi"))
    : h("span.iconbtn.na-arrow.dis", { role: "link", "aria-label": label, "aria-disabled": "true" }, icon(ic, "gi")));
  return h("div.na-daybar", h("div.na-dp", step(d == null ? null : d - 1, tr("Day before"), "left"), picker(S, A, d, first, last), step(d == null ? null : d + 1, tr("Day after"), "right")),
    h("div.na-chips", chips(S, v)));
}

// What each day paid, for the charts: the network's, and your own.
function dayFigures(S) {
  const mine = new Map((((S.netMine && S.netMine.days) || [])).map((x) => [x.day, units(x.award.total)]));
  return ((S.netDays && S.netDays.days) || []).map((x) => {
    const paidFor = x.paid_for ? { first: x.paid_for.first_day, last: x.paid_for.last_day } : null;
    return { day: x.day, state: x.state, blocks: x.blocks, slots: x.slots, paidWith: x.paid_with || [], paidFor, rec: x.recorded || {},
      lump: !!paidFor && paidFor.first != null && paidFor.first < paidFor.last,
      earlier: !!paidFor && paidFor.first == null,
      part: !!x.paid && (x.state !== "settled" || (x.recorded && x.recorded.awards !== "all") || (x.paid_with || []).length > 0),
      earned: x.paid ? units(x.paid.award.total) : null, you: mine.has(x.day) ? mine.get(x.day) : null };
  });
}
// The scale of a chart of days: one day's most, so a lump (several days
// paid at once) doesn't flatten every other bar. A lump's bar stops at the
// top with a break.
const dayPeak = (days) => days.reduce((m, x) => (!x.lump && x.earned != null && x.earned > m ? x.earned : m), 0n) || days.reduce((m, x) => (x.earned != null && x.earned > m ? x.earned : m), 1n);

// The date, and under it the chain's days a month at a time on a calendar:
// a bar of what the network earned and your part in blue. On a phone it is
// a sheet from the bottom, over a scrim that closes it.
function picker(S, A, d, first, last) {
  if (S.netPickFor !== d) { S.netPickFor = d; S.netPickMonth = null; }
  const days = dayFigures(S);
  const today = days.length && days[0].state === "open" ? days[0].day : null;
  const label = d == null ? "–" : d === today ? tr("Today") : dayDate(d);
  const byDay = new Map(days.map((x) => [x.day, x]));
  const peak = dayPeak(days);
  const frac = (x) => (x == null ? 0 : Number((x * 1000n) / peak) / 1000);
  const close = (e) => { const p = e && e.currentTarget && e.currentTarget.closest ? e.currentTarget.closest("details") : null; if (p) { p.open = false; const sm = p.querySelector("summary"); if (sm && sm.focus) sm.focus(); } };
  // the month shown: the one picked with its arrows, else the day's
  const monthOf = (n) => { const t = new Date(n * 86400000); return Date.UTC(t.getUTCFullYear(), t.getUTCMonth(), 1) / 86400000; };
  const shiftMonth = (m, by) => { const t = new Date(m * 86400000); return Date.UTC(t.getUTCFullYear(), t.getUTCMonth() + by, 1) / 86400000; };
  const cells = [];
  let month = null, prev = null, next = null;
  if (first != null && last != null) {
    month = S.netPickMonth != null && S.netPickMonth >= monthOf(first) && S.netPickMonth <= monthOf(last) ? S.netPickMonth : monthOf(d != null && d >= first && d <= last ? d : last);
    const end = shiftMonth(month, 1) - 1;
    prev = month > monthOf(first) ? shiftMonth(month, -1) : null;
    next = month < monthOf(last) ? shiftMonth(month, 1) : null;
    const mon = (n) => (new Date(n * 86400000).getUTCDay() + 6) % 7;
    const stop = Math.min(end, last);
    const from = month - mon(month), to = stop + (6 - mon(stop));
    for (let n = from; n <= to; n++) {
      const x = n >= month && n <= end ? byDay.get(n) : null;
      const word = String(new Date(n * 86400000).getUTCDate());
      if (n < month || n > end) { cells.push(h("span.na-pc.out")); continue; }
      if (!x) { cells.push(h("span.na-pc.off", h("span.na-pd", word))); continue; }
      const e = Math.min(1, frac(x.earned)), over = frac(x.earned) > 1;
      // your part as your share of the bar drawn, so a clipped lump's blue
      // keeps its true share
      const y = x.earned != null && x.you != null && x.earned > 0n ? e * Math.min(1, Number((x.you * 1000n) / x.earned) / 1000) : 0;
      const bar = s("svg", { class: "na-pbar", viewBox: "0 0 24 22", "aria-hidden": "true" },
        x.earned == null ? (x.state === "open" ? s("rect", { class: "pb-t", x: 4.5, y: 14.5, width: 15, height: 7, rx: 1.5 })
          : x.paidWith.length ? s("line", { class: "pb-later", x1: 4, y1: 21, x2: 20, y2: 21 })
          : s("path", { class: "pb-norec", d: "M9 16.5l6 5M15 16.5l-6 5" }))
          : [s("rect", { class: "pb-n", x: 4, y: (22 - e * 22).toFixed(1), width: 16, height: (e * 22).toFixed(1), rx: 1.5 }),
            y > 0 ? s("rect", { class: "pb-me", x: 4, y: (22 - y * 22).toFixed(1), width: 16, height: (y * 22).toFixed(1), rx: 1.5 }) : null,
            over ? s("path", { class: "pb-break", d: "M2 6l20-4M2 10l20-4" }) : null]);
      cells.push(h("a", { class: `na-pc${n === d ? " on" : ""}${n === today ? " today" : ""}`, href: pagePath(n), "data-nav": "", "aria-current": n === d ? "date" : null, "aria-label": `${dayDate(n)}${n === today ? ", today" : ""}` }, h("span.na-pd", word), bar));
    }
  }
  const turn = (to, word, ic) => (to != null
    ? h("button.iconbtn.na-mo", { type: "button", "aria-label": word, title: word, onclick: () => { S.netPickMonth = to; if (A) A.rerender(); } }, icon(ic, "gi"))
    : h("span.iconbtn.na-mo.dis", { role: "button", "aria-label": word, "aria-disabled": "true" }, icon(ic, "gi")));
  return h("details.na-pick", { onkeydown: (e) => { if (e && e.key === "Escape") close({ currentTarget: e.target }); } },
    h("summary.na-date", { "aria-label": tr`Pick a day. Now showing ${label}` }, icon("cal", "gi"), h("span", label), icon("caret", "gi na-caret")),
    h("div.na-scrim", { onclick: close, "aria-hidden": "true" }),
    h("div.na-pop.card", { role: "dialog", "aria-label": tr("Pick a day") },
      h("div.na-pophead", turn(prev, "Month before", "left"), h("b", month != null ? monthWord(month) : ""), turn(next, "Month after", "right"),
        h("span.na-pkey", h("i.na-sw.n"), tr("Network"), youAcct(S) ? [h("i.na-sw.me"), tr("You")] : null),
        closeButton(tr("Close"), close)),
      h("div.na-pgrid", ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].map((w) => h("span.na-pw", w)), cells),
      h("div.na-popfoot", h("span", first != null ? tr`The chain's first day was ${dayDate(first)}.` : ""), today != null && today !== d ? h("a", { href: pagePath(today), "data-nav": "" }, tr("Go to today")) : null)));
}
const monthWord = (n) => { const t = new Date(n * 86400000); return `${["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][t.getUTCMonth()]} ${t.getUTCFullYear()}`; };

// ---------------------------------------------------------------- the headline: what the network earned
function hero(S, v, k) {
  const cur = curOf(S);
  // each part kept whole, the dot after it, so a line breaks between parts
  const line = (...parts) => { const p = parts.filter(Boolean); return h("p.na-line", p.map((x, i) => h("span.na-it", x, i < p.length - 1 ? h("span.na-dot", "·") : null))); };
  const forDay = `The network's award for ${dayDate(v.day)}`;
  let head;
  if (k === "paid" || k === "lump") {
    const part = partWord(v);
    head = [h("p.na-k", part === "so far" ? tr("The network earned so far") : part === "part" ? tr("The network earned, part of the day") : tr("The network earned")),
      h("p.na-big", h("span", shown(v.paid.total)), h("span.cur", cur)),
      line(k === "lump" ? null : blocksIn(v), v.earners ? `${plural(v.earners.accounts, "wallet")} earned${part === "so far" ? " so far" : ""}` : null)];
  } else if (k === "sofar") {
    const open = v.state === "open";
    head = [h("p.na-k", open ? tr("Today so far") : tr("Settling")),
      h("p.na-big", h("span", fmt(v.blocks)), h("span.cur", v.blocks === 1 ? tr("block") : tr("blocks"))),
      line(v.votes && v.votes.count != null ? plural(v.votes.count, "vote") : null, open ? `paid at ${settlesAt(S)} tomorrow` : "being paid now")];
  } else if (k === "inlump") {
    const L = lumpOf(S, v);
    head = [h("p.na-k", forDay), h("p.na-big.words", tr`Paid with ${dayDate(L.day)}`),
      line(blocksIn(v), h("a", { href: pagePath(L.day), "data-nav": "" }, tr`See ${dayDate(L.day)}`))];
  } else if (k === "unrecorded") {
    head = [h("p.na-k", forDay), h("p.na-big.words", tr("Not recorded")), line("This validator has no record of it.")];
  } else {
    head = [h("p.na-k", forDay), h("p.na-big.words", tr("No paid figure")), line(blocksIn(v))];
  }
  return h("section.na-hero", h("div.na-head", head), youCard(S, v, k));
}

// You: what your account earned on the day, its place and its share.
function youCard(S, v, k) {
  const y = youOf(S, v);
  if (!y || k === "unrecorded") return null;
  const label = h("span.na-k", h("b.you", tr("You")), h("span.mono", short(y.account)));
  if (k === "paid" || k === "lump") {
    const got = y.paid ? y.paid.total : 0n;
    const part = partWord(v);
    // part paid and none of it yours yet: not "nothing", not a 0.00
    // no blocks or votes recorded for you: nothing to pay, when they were recorded
    const idle = y.none && v.rec.blocks === "all" && v.rec.votes === "all";
    if (got === 0n && part === "so far" && !idle) return h("div.na-you", label, h("p.na-ybig.words", tr("Not paid yet")), y.none ? null : h("p.na-yline", `${plural(y.blocks || 0, "block")} · ${plural(y.votes || 0, "vote")}`));
    if (got === 0n && part === "part" && !idle) return h("div.na-you", label, h("p.na-ybig.words", v.paidWith.length ? tr`Paid with ${dayDate(v.paidWith[0])}` : tr("Not recorded here")));
    const place = `${ord(y.rank)} of ${fmt(v.accounts.filter((a) => a.paid && a.paid.total > 0n).length)}`;
    return h("div.na-you", label, h("p.na-ybig", shown(got)),
      h("p.na-yline", got === 0n ? tr("Nothing this day.") : !part ? `${place} · ${pctOf(got, v.paid.total)} of ${k === "lump" ? "those days" : "the day"}` : part === "so far" ? tr`${place} so far` : place),
      got > 0n ? h("a.na-ylink", { href: "#calc", onclick: openCalc }, tr("How it was calculated"), icon("down", "gi")) : null);
  }
  if (v.rec.blocks === "none") return null;
  const open = k === "sofar" && v.state === "open";
  return h("div.na-you", label, h("p.na-ybig", `${fmt(y.blocks)} ${y.blocks === 1 ? "block" : "blocks"}`),
    h("p.na-yline", y.none ? (open ? tr("Nothing yet today.") : tr("Nothing this day.")) : `${plural(y.votes || 0, "vote")}${open ? " so far" : ""} · ${pctOf(y.voteWeight, v.votes && v.votes.weight)} of vote weight`));
}
// "How it was calculated": open the calculation and go to it
function openCalc(e) {
  const el = typeof document !== "undefined" && document.getElementById ? document.getElementById("calc") : null;
  if (!el) return;
  if (e && e.preventDefault) e.preventDefault();
  el.open = true;
  if (el.scrollIntoView) el.scrollIntoView({ behavior: "smooth", block: "start" });
}

// ---------------------------------------------------------------- the one graphic: who earned the day
// The two parts of what was paid, each a field whose area is amount: a tile
// an account, yours in blue. A day not paid yet (today, or a day inside a
// lump) shows the same fields by blocks made and vote weight. Drawn for a
// wide and a narrow column, so its words stay at 12 px or more.
function figure(S, v, k) {
  const paid = k === "paid" || k === "lump";
  const counts = !paid && v.rec.blocks !== "none" && v.accounts.length > 0;
  if (!paid && !counts) return null;
  const so = k === "sofar" && v.state === "open" ? " so far" : "";
  const sides = paid
    ? [{ side: "blocks", name: "For making blocks", total: v.paid.blocks, of: (a) => (a.paid ? a.paid.blocks : 0n), word: shown },
      { side: "votes", name: "For voting", total: v.paid.votes, of: (a) => (a.paid ? a.paid.votes : 0n), word: shown }]
    : [{ side: "blocks", name: `Blocks${so}`, total: BigInt(v.blocks || 0), of: (a) => BigInt(a.blocks || 0), word: (x) => bigFmt(x), tile: (x) => `${bigFmt(x)} ${x === 1n ? "block" : "blocks"}` },
      { side: "votes", name: `Vote weight${so}`, total: v.votes && v.votes.weight != null ? v.votes.weight : 0n, of: (a) => a.voteWeight || 0n, word: null }];
  const whole = sides[0].total + sides[1].total;
  const half = (sd) => h("div.na-half",
    h("div.na-halfhead", h("span", sd.name), sd.word ? h("b", sd.word(sd.total)) : null, paid ? h("span.na-halfpct", pctOf(sd.total, whole)) : null),
    mosaic(S, v, sd, false), mosaic(S, v, sd, true));
  const cap = paid ? (partWord(v) === "so far" ? tr("Who is paid so far") : tr("Who earned it")) : k === "sofar" && v.state === "open" ? tr("Who is earning today") : tr("Who made blocks and voted");
  return h("figure.card.na-fig",
    h("div.na-fighead", h("figcaption.na-cap", cap),
      h("div.na-legend", youAcct(S) && v.accounts.some((a) => isYou(S, a.account) && (sides[0].of(a) > 0n || sides[1].of(a) > 0n)) ? [h("span", h("i.na-sw.me"), tr("You")), h("span", h("i.na-sw.tm"), tr("Other wallets"))] : h("span", h("i.na-sw.tm"), tr("Wallets")))),
    h("div.na-tm", sides.map(half)),
    h("p.na-figfoot", paid ? tr("Each tile is a wallet, sized by what it was paid.") : tr("Each tile is a wallet, sized by its blocks or its vote weight.")));
}

// The squarified treemap (Bruls, Huizing and van Wijk): tiles near square,
// in the order given, inside x, y, w, hh.
export function squarify(vals, x, y, w, hh) {
  const total = vals.reduce((a, b) => a + b, 0);
  if (total <= 0 || w <= 0 || hh <= 0) return vals.map(() => ({ x, y, w: 0, h: 0 }));
  const sc = (w * hh) / total, areas = vals.map((q) => q * sc), out = [];
  const rect = { x, y, w, h: hh };
  const worst = (row, len) => { const t = row.reduce((a, b) => a + b, 0), mx = Math.max(...row), mn = Math.min(...row); return Math.max((len * len * mx) / (t * t), (t * t) / (len * len * mn)); };
  const lay = (row) => {
    const t = row.reduce((a, b) => a + b, 0);
    if (rect.w >= rect.h) { const cw = t / rect.h; let yy = rect.y; for (const a of row) { const ah = a / cw; out.push({ x: rect.x, y: yy, w: cw, h: ah }); yy += ah; } rect.x += cw; rect.w -= cw; }
    else { const rh = t / rect.w; let xx = rect.x; for (const a of row) { const aw = a / rh; out.push({ x: xx, y: rect.y, w: aw, h: rh }); xx += aw; } rect.y += rh; rect.h -= rh; }
  };
  let row = [], i = 0;
  while (i < areas.length) { const len = Math.min(rect.w, rect.h); if (!row.length || worst([...row, areas[i]], len) <= worst(row, len)) row.push(areas[i++]); else { lay(row); row = []; } }
  if (row.length) lay(row);
  return out;
}

// A word's width, near enough to keep each label inside its tile.
export const textW = (t, px = 12, bold = false) => [...t].reduce((a, ch) => a + (/[0-9]/.test(ch) ? 7.6 : ch === "," || ch === "." ? 3.2 : ch === " " ? 3.4 : /[A-Z]/.test(ch) ? 8.6 : 7), 0) * (px / 12) * (bold ? 1.06 : 1);
const monoW = (t, px = 12) => t.length * px * 0.62;
const f2 = (x) => x.toFixed(2);
// a BigInt as a float for areas only, never for a figure shown
const asNum = (x, total) => (total === 0n ? 0 : Number((x * 1000000n) / total) / 1000000);

function mosaic(S, v, sd, narrow) {
  // a phone's two fields sit side by side, each square
  const W = narrow ? 150 : 516, H = narrow ? 150 : 300;
  const items = v.accounts.map((a) => ({ a, amt: sd.of(a) })).filter((it) => it.amt > 0n).sort((p, q) => (p.amt === q.amt ? 0 : p.amt > q.amt ? -1 : 1));
  const rects = squarify(items.map((it) => asNum(it.amt, sd.total || 1n)), 0, 0, W, H);
  const kids = [], labels = [];
  const g = 1.2, pad = narrow ? 6 : 8;
  items.forEach((it, n) => {
    const r = rects[n];
    if (!r || r.w < 2 || r.h < 2) return;
    const me = isYou(S, it.a.account);
    const value = sd.word ? (sd.tile ? sd.tile(it.amt) : sd.word(it.amt)) : pctOf(it.amt, sd.total);
    kids.push(s("rect", { class: me ? "tm-me" : "tm-o", x: f2(r.x + g / 2), y: f2(r.y + g / 2), width: f2(Math.max(0, r.w - g)), height: f2(Math.max(0, r.h - g)), rx: 2 },
      s("title", {}, `${me ? "You" : it.a.account}: ${value}`)));
    // on a phone only your tile and the largest carry words
    if (narrow && !me && n > 0) return;
    const l1 = me ? "You" : short(it.a.account);
    const mono = !me;
    const w1 = mono ? monoW(l1, 12) : textW(l1, 14, true), w2 = textW(value, 12);
    if (r.w - g >= Math.max(w1, w2) + pad * 2 && r.h - g >= 40) {
      labels.push(s("text", { class: `tm-t1${me ? " w" : ""}${mono ? " mono" : ""}`, x: f2(r.x + pad), y: f2(r.y + 19) }, l1));
      labels.push(s("text", { class: `tm-t2${me ? " w" : ""}`, x: f2(r.x + pad), y: f2(r.y + 35) }, value));
    } else if (r.w - g >= w1 + pad * 2 && r.h - g >= 24) {
      labels.push(s("text", { class: `tm-t1${me ? " w" : ""}${mono ? " mono" : ""}`, x: f2(r.x + pad), y: f2(r.y + 19) }, l1));
    }
  });
  const what = sd.word ? sd.word(sd.total) : "";
  return s("svg", { class: `na-tmsvg ${narrow ? "fig-n" : "fig-w"}`, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `${sd.name}${what ? ` ${what}` : ""}, by wallet${youAcct(S) ? "; yours in blue" : ""}.` }, kids, labels);
}

// ---------------------------------------------------------------- each day
// Every day of the chain: what the network earned (grey) and your part
// (blue). A bar or a row opens its day.
const SHOWN_DAYS = 7;
function eachDay(S, A, d) {
  const days = dayFigures(S);
  if (!days.length) return null;
  const all = !!S.netAllDays;
  // seven rows round the day shown
  const at = Math.max(0, days.findIndex((x) => x.day === d));
  const from = all ? 0 : Math.max(0, Math.min(at - 3, days.length - SHOWN_DAYS));
  const rows = all ? days : days.slice(from, from + SHOWN_DAYS);
  const you = !!youAcct(S);
  const go = (n) => (e) => { if (e && (e.button || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey)) return; if (e && e.preventDefault) e.preventDefault(); if (A) A.go(pagePath(n)); };
  const row = (x) => {
    // on a phone your figure sits under the network's, in blue
    const words = (t, short) => [h("td.num", h("span.dim", short ? [h("span.ph-hide", t), h("span.ph-show", short)] : t)), you ? h("td.num.you.ph-hide", h("span.dim", "–")) : null];
    const cells = x.state === "open" ? words("Not paid yet")
      : x.paidWith.length && x.earned == null ? words(`Paid with ${dayDate(x.paidWith[0])}`, `Paid with ${dayDate(x.paidWith[0]).slice(4)}`)
      : x.earned == null ? words(x.rec.awards === "none" ? "Not recorded" : x.state === "closing" ? "Settling" : "No paid figure")
      : [h("td.num", shown(x.earned), x.part ? h("span.lowmark", x.state !== "settled" ? tr("so far") : "part") : null, you && x.you != null ? h("span.ph-show.na-ymob", shown(x.you)) : null),
        you ? h("td.num.you.ph-hide", x.you == null ? h("span.dim", "–") : shown(x.you)) : null];
    return h("tr", { class: `${x.day === d ? "on" : ""}${x.state === "open" ? " today" : ""}`.trim() || null },
      h("td", h("a", { href: pagePath(x.day), "data-nav": "", "aria-current": x.day === d ? "date" : null }, h("b", dayDate(x.day))),
        x.state === "open" ? h("span.lowmark", "today") : x.lump ? h("span.lowmark", tr`paid for ${spanShort(x.paidFor.first, x.paidFor.last)}`) : x.earlier ? h("span.lowmark", tr("may include earlier days")) : null),
      cells,
      h("td.num.ph-hide", x.blocks == null ? h("span.dim", "–") : x.state === "open" ? tr`${fmt(x.blocks)} so far` : tr`${fmt(x.blocks)} of ${fmt(x.slots)}`));
  };
  // a mark is in the legend where its chart draws it: wide, narrow or both
  const wide = chartDays(days, d, false), narrow = chartDays(days, d, true);
  const mark = (f, cls, t) => {
    const w = wide.some(f), n = narrow.some(f);
    return w || n ? h(`span${w && n ? "" : w ? ".ph-hide" : ".ph-show"}`, h(`i.${cls}`), t) : null;
  };
  return h("section.section.na-days", h("span.label", tr("Each day")), h("div.card.daycard",
    h("div.dayhead", h("div.legend", h("span", h("i.e"), tr("Network earned")), you ? h("span", h("i.r"), tr("You")) : null,
      mark((x) => x.state === "open", "t", [h("span.ph-hide", tr("Today, not paid yet")), h("span.ph-show", tr("Today"))]),
      mark((x) => x.part && x.state !== "settled", "s", "So far"),
      mark((x) => x.paidWith.length && x.earned == null, "l", [h("span.ph-hide", tr("Paid with a later day")), h("span.ph-show", tr("Paid later"))]),
      mark((x) => x.earned == null && x.rec.awards === "none" && !x.paidWith.length && x.state === "settled", "n", "Not recorded")),
      h("span.cap.ph-hide", tr("Pick a day to open it."))),
    dayChart(days, d, go, false), dayChart(days, d, go, true),
    h("table.table.daytable.na-daytable", { "data-words": "data" },
      h("thead", h("tr", h("th", tr("Day")), h("th.num", h("span.ph-hide", tr("Network earned")), you ? h("span.ph-show", tr("Network and "), h("span.you", "you")) : h("span.ph-show", tr("Network"))), you ? h("th.num.ph-hide", tr("You")) : null, h("th.num.ph-hide", tr("Blocks")))),
      h("tbody", rows.map(row))),
    days.length > SHOWN_DAYS ? h("button.linkbtn.showall", { type: "button", "aria-expanded": all ? "true" : "false", onclick: () => { S.netAllDays = !all; if (A) A.rerender(); } }, all ? tr`Show ${SHOWN_DAYS} days` : tr`Show all ${days.length} days`) : null));
}

// The days a chart draws, oldest to newest: up to 60 wide, two weeks on a
// phone, the day shown among them.
function chartDays(days, d, narrow) {
  const asc = days.slice().reverse();
  const at = asc.findIndex((x) => x.day === d);
  const span = narrow ? 14 : 60;
  const end = Math.min(asc.length, Math.max(span, at + 1 + (narrow ? 3 : 10)));
  return asc.slice(Math.max(0, end - span), end);
}
function dayChart(days, d, go, narrow) {
  const list = chartDays(days, d, narrow);
  const n = list.length;
  const W = narrow ? 318 : 1056, H = narrow ? 150 : 170, left = narrow ? 40 : 48, base = H - 30, top = 14;
  const mil = (x) => (x == null ? 0 : Number(x / 10n ** 16n) / 1e8); // millions
  const peak = Math.max(1e-6, mil(dayPeak(list)));
  const step = niceStep(peak / 3), max = step * 3;
  const Y = (q) => base - (Math.min(q, max) / max) * (base - top);
  const sw = (W - left) / Math.max(n, narrow ? 14 : 30), bw = sw * 0.6;
  const kids = [];
  // no day paid yet: no amounts to scale
  if (list.some((x) => x.earned != null && x.earned > 0n)) for (const gl of [step, step * 2, step * 3]) kids.push(s("line", { class: "dc-grid", x1: left, y1: Y(gl), x2: W, y2: Y(gl) }), s("text", { class: "dc-ax", x: 0, y: Y(gl) + 4 }, shortUnits(gl)));
  kids.push(s("line", { class: "dc-grid", x1: left, y1: base, x2: W, y2: base }));
  list.forEach((x, i) => {
    const x0 = left + i * sw + (sw - bw) / 2;
    const parts = [];
    if (x.day === d) parts.push(s("rect", { class: "dc-on", x: f2(x0 - 3), y: f2(top - 8), width: f2(bw + 6), height: f2(base - top + 11), rx: 3 }));
    if (x.earned == null) {
      // today: an empty dashed box; paid with a later day: a dotted line; not recorded: a hollow dashed box
      if (x.state === "open") parts.push(s("rect", { class: "dc-t", x: f2(x0), y: f2(base - 14), width: f2(bw), height: 14, rx: 1.5 }));
      else if (x.paidWith.length) parts.push(s("line", { class: "dc-later", x1: f2(x0), y1: base - 1, x2: f2(x0 + bw), y2: base - 1 }));
      else { const c = x0 + bw / 2, r = Math.min(4, bw / 2); parts.push(s("path", { class: "dc-norec", d: `M${f2(c - r)} ${base - 9}l${f2(2 * r)} 8M${f2(c + r)} ${base - 9}l${f2(-2 * r)} 8` })); }
    } else {
      const e = mil(x.earned);
      // your part as your share of the bar drawn, so a clipped lump keeps
      // its true share of blue
      const hgt = base - Y(e), share = x.you != null && x.earned > 0n ? Math.min(1, Number((x.you * 10000n) / x.earned) / 10000) : 0;
      parts.push(s("rect", { class: x.part && x.state !== "settled" ? "dc-e part" : "dc-e", x: f2(x0), y: f2(Y(e)), width: f2(bw), height: f2(Math.max(1, hgt)), rx: 1.5 }));
      if (share > 0) parts.push(s("rect", { class: "dc-r", x: f2(x0), y: f2(base - hgt * share), width: f2(bw), height: f2(Math.max(1, hgt * share)), rx: 1.5 }));
      // past the top: a break across the bar
      if (e > max) parts.push(s("path", { class: "dc-break", d: `M${f2(x0 - 2)} ${f2(top + 9)}l${f2(bw + 4)} -4M${f2(x0 - 2)} ${f2(top + 14)}l${f2(bw + 4)} -4` }));
    }
    const words = x.earned != null ? `${shown(x.earned)}${x.lump ? `, paid for ${spanWords(x.paidFor.first, x.paidFor.last)}` : x.part ? (x.state !== "settled" ? " so far" : ", part of the day") : ""}`
      : x.state === "open" ? tr("not paid yet") : x.state === "closing" ? "settling" : x.paidWith.length ? tr`paid with ${dayDate(x.paidWith[0])}` : x.rec.awards === "none" ? "not recorded" : "no paid figure";
    // the whole slot is the link, so a thin bar is easy to hit
    kids.push(s("a", { class: "dc-day", href: pagePath(x.day), onclick: go(x.day), "aria-label": `${dayDate(x.day)}: ${words}` },
      s("rect", { class: "dc-hit", x: f2(left + i * sw), y: 0, width: f2(sw), height: base + 4 }), parts, s("title", {}, `${dayDate(x.day)}: ${words}`)));
  });
  // a bracket under the days one lump paid together
  for (const x of list) {
    if (!x.lump) continue;
    const i0 = list.findIndex((y) => y.day >= x.paidFor.first), i1 = list.indexOf(x);
    if (i0 < 0) continue;
    const a = left + i0 * sw + (sw - bw) / 2, b = left + i1 * sw + (sw + bw) / 2;
    kids.push(s("path", { class: "dc-pay", d: `M${f2(a)} ${base + 4}V${base + 8}H${f2(b)}V${base + 4}` }));
  }
  // the axis: the first day, the day shown under its ring, and today at the
  // right edge; a label that would touch another is left out
  const cx = (i) => left + i * sw + sw / 2;
  const labs = [];
  const want = (x, t, cls, anchor) => {
    const w = textW(t, 12, cls === "now" || cls === "on");
    const a = anchor === "start" ? x : anchor === "end" ? x - w : x - w / 2;
    if (labs.some((l) => a < l.b + 8 && a + w > l.a - 8)) return;
    labs.push({ a, b: a + w });
    kids.push(s("text", { class: `dc-ax${cls ? " " + cls : ""}`, x: f2(x), y: H - 6, "text-anchor": anchor }, t));
  };
  const ai = list.findIndex((x) => x.day === d);
  const dword = ai >= 0 && list[ai].state === "open" ? "Today" : dayDate(d).slice(4);
  if (ai >= 0) want(Math.min(W - textW(dword, 12, true) / 2, Math.max(left + textW(dword, 12, true) / 2, cx(ai))), dword, "on", "middle");
  if (n && list[n - 1].state === "open" && list[n - 1].day !== d) want(W, "Today", "now", "end");
  if (n) want(left, dayDate(list[0].day).slice(4), "", "start");
  return s("svg", { class: `dc na-dc ${narrow ? "fig-n" : "fig-w"}`, viewBox: `0 0 ${W} ${H}`, role: "group", "aria-label": tr("Each day: what the network earned, and your part") }, kids);
}
function niceStep(x) {
  const p = 10 ** Math.floor(Math.log10(Math.max(x, 1e-9)));
  for (const m of [1, 2, 2.5, 3, 4, 5, 6, 8, 10]) if (m * p >= x) return m * p;
  return 10 * p;
}
// an axis value in millions: 2M, 2.5M, 500k
const shortUnits = (q) => (q >= 1 ? `${+q.toFixed(1)}M` : q >= 0.001 ? `${+(q * 1000).toFixed(0)}k` : `${+(q * 1e6).toFixed(0)}`);

// ---------------------------------------------------------------- how it was calculated
// What the network was paid, in its two parts; then your blocks and your
// votes as your share of the network's, and what each part paid you. Every
// figure is the node's: the shares are counts, the amounts are paid. A line
// shows only where its share gives the paid figure to the cent.
function calc(S, v, k) {
  if (k !== "paid" && k !== "lump") return null;
  const y = youOf(S, v);
  const subject = y && y.paid && y.paid.total > 0n ? y : null;
  const holds = sharesHold(v);
  const op = (t) => h("span.op", t);
  const part = partWord(v);
  const steps = [{ t: k === "lump" ? [tr("What the network was paid for "), nw(spanWords(v.paidFor.first, v.paidFor.last))] : part === "so far" ? tr("What the network was paid so far") : part ? tr("What the network was paid, part of the day") : tr("What the network was paid"),
    note: tr("Part for making blocks, part for voting."), f: [shown(v.paid.blocks), op("+"), shown(v.paid.votes)], r: shown(v.paid.total) }];
  let missing = false;
  if (subject) {
    const bOk = holds && lineHolds(subject.blocks, v.blocks, v.paid.blocks, subject.paid.blocks);
    const vOk = holds && lineHolds(subject.voteWeight, v.votes && v.votes.weight, v.paid.votes, subject.paid.votes);
    missing = holds && (!bOk || !vOk);
    steps.push({ t: tr("Your blocks"), note: bOk ? tr("Every block made is paid the same.") : null, bar: bOk ? fracBar(BigInt(subject.blocks), BigInt(v.blocks)) : null,
      f: bOk ? [nw(`${fmt(subject.blocks)} of ${fmt(v.blocks)} blocks`), op("×"), shown(v.paid.blocks)] : [], r: shown(subject.paid.blocks) });
    steps.push({ t: tr("Your votes"), note: vOk ? tr("Each vote is paid by its weight.") : null, bar: vOk ? fracBar(subject.voteWeight, v.votes.weight) : null,
      f: vOk ? [nw(`${bigFmt(subject.voteWeight)} of ${bigFmt(v.votes.weight)}`), " vote weight", op("×"), shown(v.paid.votes)] : [], r: shown(subject.paid.votes) });
    steps.push({ t: part === "so far" ? tr("You earned so far") : tr("You earned"), sum: true, note: tr("Each key's part is rounded down."), f: [shown(subject.paid.blocks), op("+"), shown(subject.paid.votes)], r: shown(subject.paid.total) });
  }
  const title = subject ? tr`How your ${shown(subject.paid.total)}${part === "so far" ? " so far" : ""} was calculated` : tr`How the ${shown(v.paid.total)} was shared`;
  const none = v.rec.blocks === "none" || v.rec.votes === "none";
  const foot = k === "lump" ? [nw(spanWords(v.paidFor.first, v.paidFor.last)), " were paid together, so this shows only what was paid."]
    : part === "so far" ? tr("Not all of the day is paid yet, so this shows only what was paid so far.")
    : part ? (v.rec.awards !== "all" ? tr("Only part of the day's pay is recorded here, so this shows only what was paid.") : [tr("Part of the day's pay is on "), nw(dayDate(v.paidWith[0])), ", so this shows only what was paid here."])
    : missing ? tr("Part of your pay isn't a share of the day's blocks or votes, so a line shows only what was paid.")
    : !holds ? tr`This day's blocks and votes weren't ${none ? "" : "all "}recorded, so this shows only what was paid.`
    : subject ? tr("The same rule for every wallet: open any wallet under Who earned.") : tr("Open any wallet under Who earned for its share.");
  return h("details#calc.card.na-calc", { "data-key": "na:calc" },
    h("summary", h("span.na-calct", title), h("span.na-calcm", icon("caret", "gi"))),
    h("ol.na-steps", steps.map((st, n) => h(`li${st.sum ? ".sum" : ""}`,
      h("span.na-sn", String(n + 1)),
      h("div.na-st", h("b", st.t), st.note ? h("span.na-note", st.note) : null),
      h("div.na-sf", st.bar || null, st.f.length ? h("span.na-form", st.f) : null),
      h("span.na-sr", st.r)))),
    h("p.na-calcfoot", foot));
}
function fracBar(a, b) {
  const f = b > 0n ? Math.max(0.004, Math.min(1, Number((a * 10000n) / b) / 10000)) : 0;
  return s("svg", { class: "na-fb", viewBox: "0 0 360 6", preserveAspectRatio: "none", "aria-hidden": "true" }, s("rect", { class: "na-fb-t", width: 360, height: 6, rx: 3 }), s("rect", { class: "na-fb-v", width: f2(360 * f), height: 6, rx: 3 }));
}

// ---------------------------------------------------------------- who earned
// Every account that earned on the day, by what it was paid; each opens to
// its keys and its own two lines of the calculation. On a day not paid yet,
// every account with blocks or votes, by vote weight.
const SHOWN_ACCOUNTS = 8;
function whoEarned(S, A, v, k) {
  const paid = k === "paid" || k === "lump";
  const list = paid ? v.accounts.filter((a) => a.paid && a.paid.total > 0n) : v.accounts;
  const open = k === "sofar" && v.state === "open";
  const title = paid ? (partWord(v) === "so far" ? tr("Who is paid so far") : tr("Who earned")) : open ? tr("Who is earning") : tr("Who made blocks and voted");
  if (!list.length) return h("section.section.na-earners", h("div.na-sechead", h("h2.na-h2", title)), h("div.card", h("p.small.dim.m0.na-empty",
    !paid && v.rec.blocks === "none" ? tr("This day's blocks and votes weren't recorded.") : open ? tr("No blocks or votes yet today.") : tr("No wallet earned on this day."))));
  const all = !!S.netAllAccounts;
  const rows = list.slice(0, all ? list.length : SHOWN_ACCOUNTS);
  const keyN = paid && v.earners ? v.earners.keys : list.reduce((x, a) => x + a.keys.length, 0);
  // a lump's last day: its counts are that day's, its pay the lump's, so
  // the counts aren't shown beside the pay
  const counts = v.rec.blocks !== "none" && k !== "lump";
  const share = paid && !partOf(v);
  const cols = paid ? `na-arow${counts ? "" : " nocount"}${share ? "" : " noshare"}` : "na-arow counts";
  const head = paid
    ? [h("span", "#"), h("span", tr("Wallet")), counts ? h("span.num.ph-hide", v.rec.blocks === "part" ? tr("Blocks recorded") : tr("Blocks")) : h("span.ph-hide"), h("span.num.ph-hide", tr("For blocks")), h("span.num.ph-hide", tr("For votes")), h("span.num", tr("Earned")), share ? h("span.num.ph-hide", tr("Share")) : h("span.ph-hide"), h("span")]
    : [h("span", "#"), h("span", tr("Wallet")), h("span.num", tr("Blocks")), h("span.num.ph-hide", tr("Votes")), h("span.num", h("span.ph-hide", tr("Share of vote weight")), h("span.ph-show", tr("Vote weight"))), h("span")];
  return h("section.section.na-earners", h("div.na-sechead", h("h2.na-h2", title), h("span.cap", `${plural(list.length, "wallet")}, ${plural(keyN, "key")}${open ? tr(" so far") : ""}`)),
    h("div.card.na-list",
      h("div", { class: `na-lhead ${cols}` }, head),
      rows.map((a) => accountRow(S, v, a, paid, counts, share, cols)),
      list.length > SHOWN_ACCOUNTS ? h("div.na-lfoot", h("button.linkbtn.showall", { type: "button", "aria-expanded": all ? "true" : "false", onclick: () => { S.netAllAccounts = !all; if (A) A.rerender(); } }, all ? tr`Show the first ${SHOWN_ACCOUNTS}` : tr`Show all ${fmt(list.length)}`)) : null));
}
const who = (S, acct, code) => h("span.na-who", code ? stripes(code, 22, 10) : h("span.na-nostripe"), isYou(S, acct) ? h("b.you", tr("You")) : h("span.mono", short(acct)));
function accountRow(S, v, a, paid, counts, share, cols) {
  const me = isYou(S, a.account);
  const first = a.keys.find((x) => x.code);
  const holds = paid && sharesHold(v);
  const cells = paid
    ? [counts ? h("span.num.ph-hide", fmt(a.blocks)) : h("span.ph-hide"), h("span.num.ph-hide", shown(a.paid.blocks)), h("span.num.ph-hide", shown(a.paid.votes)), h("span.num.na-earn", shown(a.paid.total)), share ? h("span.num.ph-hide", pctOf(a.paid.total, v.paid.total)) : h("span.ph-hide")]
    : [h("span.num", fmt(a.blocks)), h("span.num.ph-hide", fmt(a.votes)), h("span.num", pctOf(a.voteWeight, v.votes && v.votes.weight))];
  const label = paid ? `${a.rank}. ${me ? "You" : a.account}: ${shown(a.paid.total)}` : `${a.rank}. ${me ? "You" : a.account}: ${fmt(a.blocks)} blocks, ${pctOf(a.voteWeight, v.votes && v.votes.weight)} of vote weight`;
  // a key's row under its account's columns
  const keyRow = (x) => h("div", { class: `na-krow ${cols}` }, h("span"), x.code ? keycode(x.code) : h("span.dim", tr("Key code not recorded")),
    paid ? [counts ? h("span.num.ph-hide", fmt(x.blocks)) : h("span.ph-hide"), h("span.num.ph-hide", x.paid ? shown(x.paid.blocks) : "–"), h("span.num.ph-hide", x.paid ? shown(x.paid.votes) : "–"), h("span.num", x.paid ? shown(x.paid.total) : h("span.dim", "–")), h("span.ph-hide")]
      : [h("span.num", fmt(x.blocks)), h("span.num.ph-hide", fmt(x.votes)), h("span.num", pctOf(x.voteWeight, v.votes && v.votes.weight))],
    h("span"));
  const bOk = holds && lineHolds(a.blocks, v.blocks, v.paid.blocks, a.paid.blocks);
  const vOk = holds && lineHolds(a.voteWeight, v.votes && v.votes.weight, v.paid.votes, a.paid.votes);
  // each line under the account's columns: the share, then what it paid,
  // under For blocks or For votes (on a phone, under Earned)
  const mline = (what, share, paidPart, col) => h("div", { class: `na-mline ${cols}` }, h("span"), h("span.na-mf", h("span.dim", what), share), h("b", { class: `num ${col}` }, paidPart));
  const lines = bOk || vOk ? h("div.na-mini",
    bOk ? mline("Blocks: ", [nw(`${fmt(a.blocks)} of ${fmt(v.blocks)}`), " ", nw(`× ${shown(v.paid.blocks)}`)], shown(a.paid.blocks), "na-rb") : null,
    vOk ? mline("Votes: ", [nw(`${bigFmt(a.voteWeight)} of ${bigFmt(v.votes.weight)}`), " ", nw(`weight × ${shown(v.paid.votes)}`)], shown(a.paid.votes), "na-rv") : null) : null;
  return h("details", { class: `na-acct${me ? " me" : ""}`, "data-key": `na:acct:${String(a.account).toLowerCase()}` },
    h("summary", { class: cols, "aria-label": label }, h("span.dim", String(a.rank)), who(S, a.account, first && first.code), cells, h("span.na-chev", icon("caret", "gi"))),
    h("div.na-open", h("div.na-keys", a.keys.map(keyRow)), lines));
}

// ---------------------------------------------------------------- the day's blocks
// The block by block list is Chain's (14 Nov 2026: "the chain page is
// the natural page for the block by block table"): one line here, to that
// day there (chainpage.js, /chain/day/{d}).
function blockLink(v) {
  return h("p.na-blocklink", h("a", { href: `/chain/day/${v.day}#blocks`, "data-nav": "" }, tr("This day's blocks"), icon("arrow", "gi")));
}
