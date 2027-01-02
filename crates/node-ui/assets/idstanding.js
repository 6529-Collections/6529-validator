import { displayHandle } from "./chain.js";
import { tr } from "./language.js";
// The identity page's third section, standing: the way to the next level,
// REP by category with its raters, and the REP and NIC this identity gave
// others. Anyone sees it. TDH, NIC and REP themselves, with their raters
// and the day's TDH change, are in the header (idwho.js).
//
// The level is the chain's (chain-exec levels.rs): REP and TDH added, on
// 6529.io's table to level 100, then each level 4% more than the one
// before, rounded down. The page draws the way to the next level from the
// identity read's own sum (`level.raw`) and that table.
//
// REP's raters: the chain's REP totals count ratings. Each new rating adds
// one to its category's total and one to All categories (chain-exec
// ratings/lists.rs add_totals), so a category's `raters` is people, and
// All's is the identity's REP ratings, one per rater per category. NIC has
// one category, so its `raters` is people. The page counts REP's people
// from this node's list of the REP ratings the identity was given (GET
// ratings/by-target, RATER_PAGE a page, each rater once), up to
// RATER_PAGES pages. Past them, or when a page fails, it says the chain's
// count of ratings instead, never a count of people it couldn't make.

import { h, s, clear, btn, opsOpen } from "./lib.js";
import { ID_API, RATE_PATH, ratingTables, whole, allRatingsNote } from "./identity.js";
import { dataOf, isFailed, failedLine, lc, coming } from "./idpage.js";

export const SECTION = { id: "standing", title: "Standing" };

// Under the categories: why All categories isn't their sum.
export const ONCE = "A rater who rates in several categories counts once in All categories.";
// Under them where the page says the chain's count of ratings instead.
export const ratingsNote = allRatingsNote;
// What each figure is, true to the chain.
export const WHAT = [
  ["TDH", "How long this identity's wallets have held 6529 NFTs, counted each day."],
  ["REP", "Points other identities give it, by category."],
  ["NIC", "Other identities vouching that it is who it says it is."],
];

// ---------------------------------------------------------------- the level table
// Levels 0 to 10, then runs of (first, last, step) to 100 (levels.rs HEAD, RUNS).
const HEAD = [0, 25, 50, 100, 250, 500, 1000, 1500, 3000, 5000, 7500];
const RUNS = [[10_000, 50_000, 5_000], [60_000, 200_000, 10_000], [220_000, 500_000, 20_000], [550_000, 1_000_000, 50_000], [1_250_000, 5_000_000, 250_000], [5_500_000, 10_000_000, 500_000], [11_000_000, 25_000_000, 1_000_000]];
const TABLE = (() => { const t = HEAD.map(BigInt); for (const [a, b, st] of RUNS) for (let x = a; x <= b; x += st) t.push(BigInt(x)); return t; })();
// The least sum (REP + TDH) of `level`: the table to 100, then 4% a level.
export function minScore(level) {
  const L = Number(level);
  if (!Number.isInteger(L) || L < 0) return null;
  if (L < TABLE.length) return TABLE[L];
  let t = TABLE[TABLE.length - 1];
  for (let i = TABLE.length; i <= L; i++) t += t / 25n;
  return t;
}
// The level a sum reaches.
export function levelOf(raw) {
  let x; try { x = BigInt(String(raw)); } catch (_) { return null; }
  if (x < 0n) return 0;
  let L = 0;
  while (minScore(L + 1) <= x) L++;
  return L;
}
// The way to the next level: { level, next, need, share } where `need` is
// what the sum still lacks and `share` how far it is from this level's
// least to the next's (0 to 1); null when the sum and level don't agree.
export function nextLevel(lv) {
  if (!lv || lv.level == null || lv.raw == null) return null;
  let raw; try { raw = BigInt(String(lv.raw)); } catch (_) { return null; }
  const L = Number(lv.level), lo = minScore(L), hi = minScore(L + 1);
  if (lo == null || hi == null || raw < lo || raw >= hi) return null;
  const share = Number(((raw - lo) * 1000n) / (hi - lo)) / 1000;
  return { level: L, next: L + 1, need: (hi - raw).toString(), share };
}

// ---------------------------------------------------------------- reads
export function reads(ctx, data = {}) {
  const p = ctx.principalId;
  return [
    { key: "totals", url: `${ID_API}/ratings/totals/${p}?at=head`, every: 60_000 },
    { key: "givenRep", url: `${ID_API}/ratings/by-rater/${p}?matter=rep&at=head`, every: 120_000 },
    { key: "givenNic", url: `${ID_API}/ratings/by-rater/${p}?matter=nic&at=head`, every: 120_000 },
    ...raterReads(ctx, data),
  ];
}

// ---------------------------------------------------------------- REP's raters
// The most REP ratings a page of the list holds (chain-api reads.rs
// MAX_ROWS), and the most pages the page reads: one a round of its reads
// (idpage.js sectionData), so 4,000 ratings.
export const RATER_PAGE = 1000;
export const RATER_PAGES = 4;
// a page's `next`: the last key it read, in hex
const CURSOR = /^0x[0-9a-f]{2,256}$/;
const raterUrl = (p, after) => `${ID_API}/ratings/by-target/${lc(p)}?matter=rep&limit=${RATER_PAGE}&at=head${after ? `&after=${after}` : ""}`;
// The chain's count of the identity's REP ratings (RatingTotal All's raters).
const repRatings = (id) => { const n = Number(id && id.rep && id.rep.raters); return Number.isInteger(n) && n > 0 ? n : 0; };
// The pages of the REP ratings the identity was given, each from the one
// before's `next`; none with no ratings, or with more than the pages hold.
export function raterReads(ctx, data = {}) {
  const n = repRatings(ctx && ctx.identity);
  if (!n || n > RATER_PAGE * RATER_PAGES) return [];
  const out = [];
  let after = null;
  for (let i = 0; i < RATER_PAGES; i++) {
    out.push({ key: `raters${i}`, url: raterUrl(ctx.principalId, after), every: 600_000 });
    const a = data[`raters${i}`];
    const next = a && !isFailed(a) ? lc(a.next) : "";
    if (!CURSOR.test(next)) break;
    after = next;
  }
  return out;
}
// REP's raters: { n, people: true }, the people counted from the pages;
// { n, people: false }, the chain's count of ratings, past the pages or
// when one failed; null while the pages are read.
export function repRaters(ctx, data = {}) {
  const n = repRatings(ctx && ctx.identity);
  if (!n) return { n: 0, people: true };
  if (n > RATER_PAGE * RATER_PAGES) return { n, people: false };
  const who = new Set();
  for (let i = 0; i < RATER_PAGES; i++) {
    const a = data[`raters${i}`];
    if (a === undefined) return null;
    const rows = isFailed(a) ? null : dataOf(a);
    if (!Array.isArray(rows)) return { n, people: false };
    for (const r of rows) if (r && typeof r.rater === "string") who.add(lc(r.rater));
    if (!CURSOR.test(lc(a.next))) return who.size ? { n: who.size, people: true } : { n, people: false };
  }
  return { n, people: false };
}
// "from 236 raters", or "from 497 ratings", the chain's count; "no
// ratings yet"; null while the pages are read.
export function ratersWords(r) {
  if (!r) return null;
  if (!r.n) return tr("no ratings yet");
  return `from ${whole(r.n)} ${r.people ? (r.n === 1 ? "rater" : "raters") : r.n === 1 ? "rating" : "ratings"}`;
}

// What a list of ratings given adds up to: the total, how many identities,
// and whether the read had more pages (then both are "at least").
export function givenOf(a) {
  if (a === undefined) return undefined;
  if (isFailed(a)) return null;
  const rows = Array.isArray(dataOf(a)) ? dataOf(a) : [];
  let total = 0n;
  const who = new Set();
  for (const r of rows) {
    try { total += BigInt(String(r.value)); } catch (_) { continue; }
    if (r.target) who.add(String(r.target).toLowerCase());
  }
  return { total: total.toString(), people: who.size, more: !!(a && a.next) };
}

// ---------------------------------------------------------------- the section
// The largest signed score reaches level 1,910 (chain-exec levels.rs).
const LAST = 1910;
const MAX = (1n << 127n) - 1n;
function points(v) {
  if (typeof v !== "string" || !/^(?:0|-?[1-9][0-9]{0,38})$/.test(v)) return null;
  const x = BigInt(v);
  return x < -MAX - 1n || x > MAX ? null : x;
}

// Keep each figure on the same identity read. A second read of ratings can
// reach a different block while this one is on screen.
export function levelParts(id) {
  const lv = id?.level;
  if (!Number.isInteger(lv?.level) || lv.level < 0 || lv.level > LAST || id.stale || lv.stale) return null;
  const { level } = lv;
  const tdh = points(lv.tdh), rep = points(lv.rep), raw = points(lv.raw);
  if (tdh == null || rep == null || raw == null || tdh < 0n || tdh + rep !== raw ||
      id.rep?.total !== lv.rep || (lv.tdhDay == null && tdh !== 0n) ||
      (lv.tdhDay != null && (!Number.isSafeInteger(lv.tdhDay) || lv.tdhDay < 0))) return null;
  if ((level > 0 && raw < minScore(level)) || raw >= minScore(level + 1)) return null;
  const next = level < LAST ? level + 1 : null;
  const need = next == null ? null : minScore(next) - raw;
  if (rep < 0n || raw === 0n) return { level, raw, next, need, split: null };
  const tenths = Number((tdh * 1000n + raw / 2n) / raw);
  const label = (n, amount) => {
    if (amount > 0n && n === 0) return "<0.1%";
    if (amount < raw && n === 1000) return ">99.9%";
    return (n / 10).toFixed(1) + "%";
  };
  return { level, raw, next, need, split: {
    fraction: Number(tdh) / Number(raw),
    tdh: label(tenths, tdh), rep: label(1000 - tenths, rep),
  } };
}

const horizontal = x => 100 * x / 340 + "%";
function segments(x, y, width, height, split) {
  const top = height * (1 - split.fraction);
  return [
    s("rect", { class: "idp-violet", x, y, width, height: top }),
    s("rect", { class: "idp-mint", x, y: y + top, width, height: height - top }),
  ];
}

// Keep the selected step across refreshes of the same identity.
const choices = new WeakMap();
const axis = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 2 });
function levelCard(ctx) {
  const id = ctx.identity, view = ctx.viewed;
  if (ctx.staleIdentity || ctx.S?.sessionLost || ctx.S?.session?.reads === false || lc(id.principalId) !== ctx.principalId ||
      (view?.kind === "principal" && view.id !== ctx.principalId) ||
      (view?.kind === "wallet" && !id.wallets?.some(w => lc(w) === view.id)) ||
      (view?.kind === "mine" && (ctx.idv.mineLevelFailed ||
        (ctx.idv.mineFor && ctx.idv.mineFor !== lc(ctx.me))))) return null;
  const model = levelParts(id);
  if (!model) return null;
  const { level, next, need, raw, split } = model;
  const start = next ?? level;
  const home = Math.max(1, Math.min(LAST - 30, level - 10));
  const key = ctx.S || ctx;
  let choice = choices.get(key);
  if (!choice || choice.id !== ctx.principalId || choice.level !== level) {
    choice = { id: ctx.principalId, level, pick: start, first: home, total: false };
    choices.set(key, choice);
  }
  const note = split ? null : raw === 0n && id.level.rep === "0" ? tr("No TDH or Rep yet.") : tr("Negative Rep reduces the score.");
  const shares = split ? s("svg", { class: "idp-parts", viewBox: "0 0 100 1", preserveAspectRatio: "none", "aria-hidden": "true" },
    s("rect", { class: "idp-mint", width: 100 * split.fraction, height: 1 }),
    s("rect", { class: "idp-violet", x: 100 * split.fraction, width: 100 * (1 - split.fraction), height: 1 })) : null;
  const amount = (name, value, css, ratio) => h("span", whole(value), " ", name, ratio ? h("b." + css, " " + ratio) : null);
  const per = h("button", { type: "button", onclick: () => draw(choice.pick, false) }, tr("Per level"));
  const total = h("button", { type: "button", onclick: () => draw(choice.pick, true) }, tr("Total"));
  const previous = h("button", { type: "button", "aria-label": tr("Previous level"), onclick: () => draw(choice.pick - 1) }, "‹");
  const following = h("button", { type: "button", "aria-label": tr("Next level"), onclick: () => draw(choice.pick + 1) }, "›");
  const reset = h("button", { type: "button", onclick: () => { first = home; draw(start, false); slider.focus(); } }, tr("Reset"));
  const readout = h("div.idp-point", { "aria-live": "polite", "aria-atomic": "true" });
  const bars = s("svg", { "aria-hidden": "true" });
  const caption = h("p.vh", { id: "idp-scale-note" });
  const ticks = h("div.idp-ticks", { "aria-hidden": "true" });
  const slider = h("input", { type: "range", "aria-describedby": "idp-scale-note", min: 1, max: LAST, step: 1, "aria-label": tr("Compare levels"),
    oninput: e => draw(Number(e.currentTarget.value)),
    onpointerdown: e => {
      if (e.button !== 0) return;
      e.preventDefault();
      slider.focus();
      slider.setPointerCapture(e.pointerId);
      selectAt(e.clientX);
    },
    onpointermove: e => { if (slider.hasPointerCapture(e.pointerId)) selectAt(e.clientX); },
  });
  let first = choice.first;
  let centers = [];
  function selectAt(clientX) {
    const box = slider.getBoundingClientRect();
    const x = (clientX - box.left) * 340 / box.width;
    let index = 0;
    for (let i = 1; i < centers.length; i++) {
      if (Math.abs(centers[i] - x) < Math.abs(centers[index] - x)) index = i;
    }
    if (first + index !== choice.pick) draw(first + index);
  }
  function draw(n, cumulative = choice.total) {
    if (!Number.isInteger(n)) return;
    const pick = Math.max(1, Math.min(n, LAST));
    choice.pick = pick;
    choice.total = cumulative;
    if (pick < first || pick > first + 30) first = Math.max(1, Math.min(LAST - 30, pick - 15));
    choice.first = first;
    const values = [];
    let last = minScore(first - 1);
    for (let i = first; i <= first + 30; i++) {
      const score = i <= 100 ? minScore(i) : last + last / 25n;
      values.push(cumulative ? (i === level ? raw : score) : score - last);
      last = score;
    }
    const peak = Number(values[30]);
    const extra = level >= first && level <= first + 30 ? 1.55 : 0;
    const unit = 340 / (31 + extra);
    clear(bars);
    centers = values.map((value, i) => {
      const current = first + i === level;
      const width = unit * (0.74 + (current ? extra : 0));
      const x = unit * (i + 0.13 + (first + i > level ? extra : 0));
      const height = 78 * Number(value) / peak;
      const y = 102 - height;
      const active = first + i === pick;
      if (current && split) {
        for (const rect of segments(horizontal(x), y, horizontal(width), height, split)) bars.appendChild(rect);
      } else {
        const cls = active ? "focus" : current ? "current" : first + i < level ? "past" : "future";
        bars.appendChild(s("rect", { class: cls, x: horizontal(x), y, width: horizontal(width), height, rx: 2 }));
      }
      if (active) bars.appendChild(s("circle", { class: "focus", cx: horizontal(x + width / 2), cy: y - 5, r: 2.5 }));
      return x + width / 2;
    });
    if (cumulative) {
      for (const i of [0, 10, 20, 30]) {
        const label = axis.format(values[i]);
        if (label.length > 7) continue;
        const x = i === 0 ? 1 : i === 30 ? 339 : centers[i];
        bars.appendChild(s("text", { x: horizontal(x), y: 88 - 78 * Number(values[i]) / peak,
          "text-anchor": i === 0 ? "start" : i === 30 ? "end" : "middle",
          class: first + i === level ? "idp-mint" : null }, label));
      }
    } else {
      let a = 0;
      for (let end = 1; end <= values.length; end++) {
        if (values[end] === values[a]) continue;
        const amount = values[a];
        if (end - a >= 5 && amount >= 1000n && amount % 1000n === 0n && amount <= 1000000n) {
          const label = amount === 1000000n ? "1M" : String(amount / 1000n) + "K";
          bars.appendChild(s("text", { x: horizontal((centers[a] + centers[end - 1]) / 2),
            y: 88 - 78 * Number(amount) / peak, "text-anchor": "middle" }, label));
        }
        a = end;
      }
    }
    caption.textContent = "A level counts Rep and TDH together. " + (cumulative ? "Each bar shows the total needed." : "Each bar shows the cost of one level.");
    if (level >= first && level <= first + 30) {
      if (cumulative) caption.textContent += " Level " + level + " shows the actual score.";
      else if (split) caption.textContent += " The colors at level " + level + " show the split of the full score.";
    }
    clear(ticks);
    for (const offset of [0, 10, 20, 30]) {
      const value = first + offset;
      ticks.appendChild(h(value === level ? "b.idp-mint" : "span", String(value)));
    }
    previous.disabled = pick === 1;
    following.disabled = pick === LAST;
    reset.disabled = pick === start && !cumulative && first === home;
    per.setAttribute("aria-pressed", String(!cumulative));
    total.setAttribute("aria-pressed", String(cumulative));
    const cost = whole(minScore(pick) - minScore(pick - 1)), target = whole(minScore(pick));
    slider.value = String(pick);
    slider.setAttribute("aria-valuetext", "Level " + pick + ", " + cost + " more, " + target + " total");
    clear(readout);
    readout.appendChild(h("b", "Level " + (pick - 1) + " → " + pick));
    readout.appendChild(h("span", "+" + cost + " · " + target + " total"));
  }
  draw(choice.pick);
  const title = h("div.idp-levelrow",
    h("b", "Level " + level),
    h("span", whole(raw) + " TDH + Rep"));
  const gap = next ? h("span.idp-nextw",
    h("b.idp-mint", whole(need)), " to Level " + next) : null;
  return h("div.idp-next", title, shares,
    h("div.idp-key", amount("TDH", id.level.tdh, "idp-mint", split?.tdh), amount("Rep", id.level.rep, "idp-violet", split?.rep)),
    note ? h("p.cap.m0", note) : null,
    h("div.idp-modes", gap, h("div.idp-switch", per, total)),
    h("div.idp-plot", bars, slider), ticks, caption,
    h("div.idp-pick", previous, readout, following), reset);
}
const peopleWords = (g) => `${g.more ? "at least " : ""}${whole(g.people)} ${g.people === 1 ? "identity" : "identities"}`;
function givenLine(label, g) {
  if (g === undefined) return h("div.idp-given", h("span.idp-statl", label), h("span.cap", tr("Reading…")));
  if (g === null) return h("div.idp-given", h("span.idp-statl", label), failedLine());
  if (!g.people) return h("div.idp-given", h("span.idp-statl", label), h("span.idp-givenv", tr("None yet")));
  return h("div.idp-given", h("span.idp-statl", label), h("span.idp-givenv", h("b", `${g.more ? tr("At least ") : ""}${whole(g.total)}`), ` to ${peopleWords(g)}`));
}

export function render(ctx, data) {
  const id = ctx.identity;
  const T = data.totals;
  const R = ratingTables(T && !isFailed(T) ? dataOf(T) : [], id);
  // All categories' raters: the people where the page counted them; else
  // none in the column, and the chain's count of ratings under the table
  const who = repRaters(ctx, data);
  // the way to the next level
  const level = levelCard(ctx);
  // REP by category: the six largest, the rest behind All categories
  const row = (c) => h("tr", h("th", { scope: "row" }, c.name), h("td.idp-num", whole(c.total)), h("td.idp-num.idp-dim", whole(c.raters)));
  const head = () => h("thead", h("tr", h("th", { scope: "col" }, tr("Category")), h("th.idp-num", { scope: "col" }, "REP"), h("th.idp-num", { scope: "col" }, tr("Raters"))));
  // the identity's own total first: All categories, its raters counted once
  const allRow = () => h("tr.idp-all", h("th", { scope: "row" }, tr("All categories")), h("td.idp-num", whole(R.all.total)), h("td.idp-num", who && who.people ? whole(who.n) : "–"));
  const cats = T === undefined ? h("p.cap", tr("Reading…"))
    : isFailed(T) ? failedLine()
      : R.rep.length ? [h("table.idp-cats", head(), h("tbody", allRow(), R.rep.slice(0, 6).map(row))),
        R.rep.length > 6 ? h("details.idp-more", { "data-key": "idp-cats" }, h("summary", tr`The other ${R.rep.length - 6} categories`), h("table.idp-cats", head(), h("tbody", R.rep.slice(6).map(row)))) : null,
        who ? h("p.cap.m0.idp-once", who.people ? ONCE : ratingsNote(who.n)) : null]
        : h("p.cap.m0", tr("No REP yet."));
  // Give REP or NIC (Identity's own screen): on your own page to anyone, on
  // another identity's page to it, by its handle
  const S = ctx.S || {};
  const can = ctx.can && !!ctx.idv && !!ctx.idv.mine && opsOpen(S, "RATING_SET");
  const rate = !can ? null : ctx.mine ? btn(tr("Give REP or NIC"), { href: RATE_PATH, cls: "btn-sm btn-ghost" })
    : id.handle ? btn(tr`Rate ${displayHandle(id.handle)}`, { cls: "btn-sm btn-ghost", on: () => { const F = S.idf || (S.idf = { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, target: null, hold: null, ask: {} }); Object.assign(F, { phase: "idle", msg: null, form: { who: displayHandle(id.handle) } }); ctx.go(RATE_PATH); } }) : null;
  const given = h("div.idp-givens",
    h("h3.idp-h3", tr("Given to others")),
    givenLine("REP", givenOf(data.givenRep)),
    givenLine("NIC", givenOf(data.givenNic)),
    rate ? h("p.idp-rate", rate) : null);
  return h("div.card.idp-card.idp-standing",
    // the figures themselves are on the ring card above (TDH, REP, NIC):
    // Standing opens with the way to the next level
    level,
    coming(tr("TDH a day")),
    h("div.idp-repcats", h("h3.idp-h3", tr("REP by category")), cats),
    given,
    h("details.idp-what", { "data-key": "idp-what" }, h("summary", tr("What these are")),
      h("dl", WHAT.map(([k, v]) => h("div", h("dt", k), h("dd", v))))));
}
