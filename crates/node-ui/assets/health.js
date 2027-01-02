import { tr } from "./language.js";
// The network's health at the top of the Network page (rc.18, from
// History's "The last days": "accounts, validators and TDH signing are
// important network health stats, should have a high-level position not
// hidden in history"). One row of tiles, each its number as the headline,
// what it is out of beside it and one short line under it, against the day
// before: the accounts that signed, the validators (keys) that signed and
// the share of the counted TDH that signed, each with a line of the last
// 14 days; and the 6529 chain today, the share of its slots with a block
// and how far its final block is behind, with no line of days (its view
// holds the head only; a trend comes with rc.19). A phone stacks them, one
// row each, the line of days at the right.
// The figures are the certificates the page already holds: each day's
// heaviest (views.js netFacts: NetworkView.recent, the status's records
// and /api/v1/cycles, which the Network page reads 41 days of), else what
// peers report of the day, said so; and GET /api/v1/chain. A day this
// computer holds nothing of is a gap. The day's figures say "so far" until
// it is final (19:30 UTC, P53 §9, as the day's TDH card says), and compare
// up or down only then. "The last days", lower down in the fold, keeps the
// detail.

import { h, s as svg, fmt, pct, dayDate } from "./lib.js";

// The days shown: the last 14 at most, from the network's first day.
export const HEALTH_DAYS = 14;
// Keeps a number and the word before it on one line ("from 28").
const NB = "\u00a0";

// One day's figures from its certificate, or a gap. A figure the
// certificate doesn't carry is null: W of 0, or the keys from a build
// before it counted them (key_count 0).
function dayOf(day, c, reported) {
  if (!c) return { day, missing: true };
  return {
    day, reported,
    accounts: c.signing_accounts, ofAccounts: c.roster_accounts || null,
    keys: c.key_count ? (c.signed_keys ?? 0) : c.signed_keys || null, ofKeys: c.key_count || null,
    tdh: c.w ? c.signed_weight / c.w : null,
  };
}

// The model the tiles draw: the days oldest first (the lead day last), the
// lead day's figures and the day before's, whether the lead day is still
// open (not final yet), and the chain today. `open` comes from the page,
// which knows the day's certificate and the time (views.js finalNow).
export function healthModel(checked, reported, lead, d1, today, chain, open, size = null) {
  const from = Math.max(d1 != null ? d1 : lead - HEALTH_DAYS + 1, lead - HEALTH_DAYS + 1);
  const days = [];
  for (let d = from; d <= lead; d++) days.push(dayOf(d, checked.get(d) || reported.get(d) || null, !checked.has(d)));
  const last = days[days.length - 1];
  const prev = days.length > 1 ? days[days.length - 2] : null;
  return {
    days, lead, d1, today, open: !!open,
    // The lead day's accounts and validators on the chain's roster, where the
    // page took it (rc.26): a certificate's "of N" only where N is that.
    size,
    last: last && !last.missing ? last : null,
    // the day before: its figures, a gap this computer holds nothing of,
    // or none (the lead day is the network's first)
    prev: !prev ? null : prev.missing ? "gap" : prev,
    chain: chainToday(chain),
  };
}

// The 6529 chain today, from its view: the share of slots since it
// started that have a block, and how far its final block is behind its
// newest, as the Chain page says it. Null where this computer runs no
// chain.
export function chainToday(c) {
  if (!c) return null;
  const { slot, height } = c.head || {};
  // Slot zero already has its first block; null means there is no head yet.
  const share = Number.isSafeInteger(slot) && slot >= 0 && Number.isSafeInteger(height) && height >= 0
    ? Math.min(1, (height + 1) / (slot + 1)) : null;
  const lag = c.head && c.finalized ? Math.max(0, c.head.time - c.finalized.time) : null;
  return { state: c.state, share, lag, usual: lag != null && c.final_after_ms ? lag <= c.final_after_ms * 1.5 : true, typical: c.final_after_ms || null };
}
// Minutes as the Chain page rounds them: at least 1.
const minutes = (ms) => Math.max(1, Math.round(ms / 60000));

// Beside a tile's number: what it is out of, and "so far" while the day is
// open.
export function tileQual(of, M) {
  return [of, M.open ? "so far" : null].filter(Boolean).join(" ") || null;
}
// A tile's one line: the day before, "yesterday" only when the day shown
// is today (a joiner may show an older day). Up or down only once the
// day's figures are final; while it is open the day before's figure stands
// beside it, plain. Nothing beside a figure the day doesn't have. A day
// known only from other validators' reports says so.
export function tileLine(now, before, M, show) {
  const when = M.lead === M.today ? "yesterday" : "the day before";
  const line = now == null ? null
    : before === null ? tr("First day")
    : before === "gap" ? tr`No figure for ${when}`
    : before[0] == null ? tr`No figure for ${when}`
    : M.open ? `${show(before[0])} ${when}`
    : show(now) === show(before[0]) ? tr`Same as ${when}`
    : tr`${now > before[0] ? "Up" : "Down"} from${NB}${show(before[0])} ${when}`;
  const rep = M.last && M.last.reported ? "as other validators report" : null;
  const s = [line, rep].filter(Boolean).join(" · ");
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : null;
}

// A line of the last days, stretched to its box: the line and its area in
// the accent, a gap for a day not held, the last day a dot (hollow while
// the day is open, so a morning's low figure doesn't read as a fall), and
// a dashed line where `mark` says (2/3 of the counted TDH). Scale 0 to
// `max`.
function spark(values, max, o = {}) {
  const n = values.length;
  const x = (i) => (n > 1 ? (i / (n - 1)) * 100 : 50);
  const y = (v) => 30 - (Math.max(0, Math.min(max, v)) / (max || 1)) * 27;
  const runs = [];
  let run = [];
  values.forEach((v, i) => { if (v == null) { if (run.length) runs.push(run); run = []; } else run.push([x(i), y(v)]); });
  if (run.length) runs.push(run);
  const lastI = values.length - 1;
  const lastV = values[lastI];
  const path = (r) => r.map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(2)},${p[1].toFixed(2)}`).join(" ");
  const dot = (cls, p) => svg("path", { class: cls, d: `M${p[0].toFixed(2)},${p[1].toFixed(2)} h0.001`, "vector-effect": "non-scaling-stroke" });
  const end = lastV != null ? [x(lastI), y(lastV)] : null;
  return svg("svg", { class: "hspark", viewBox: "0 0 100 32", preserveAspectRatio: "none", "aria-hidden": "true" },
    o.mark != null ? svg("line", { class: "hmark", x1: 0, x2: 100, y1: y(o.mark), y2: y(o.mark), "vector-effect": "non-scaling-stroke" }) : null,
    runs.map((r) => (r.length > 1 ? svg("path", { class: "harea", d: `M${r[0][0].toFixed(2)},31 ${path(r).replace(/^M/, "L")} L${r[r.length - 1][0].toFixed(2)},31 Z` }) : null)),
    runs.map((r) => (r.length > 1 ? svg("path", { class: "hline", d: path(r), "vector-effect": "non-scaling-stroke" }) : null)),
    // a day standing alone, between gaps, is a dot too
    runs.filter((r) => r.length === 1 && !(end && r[0][0] === end[0])).map((r) => dot("hdot lone", r[0])),
    end ? (o.open ? [dot("hdot", end), dot("hdot hole", end)] : dot("hdot", end)) : null);
}

const pct1 = (x) => (x == null ? "–" : pct(x, 1));
const num = (x) => (x == null ? "–" : fmt(x));
// A tile: its name, its number with what it is out of, one short line, and
// its line of days (the chain: its final block's lag in that place).
function tile(cls, label, big, qual, line, chart) {
  return h(`div.htile.${cls}`, h("span.label", label), h("div.hnum", h("span.num.num-l", big), qual ? [" ", h("span.hqual", qual)] : null), h("p.hline1", line || ""), chart || h("div"));
}
function chainTile(C) {
  const words = { catching_up: "Catching up", stalled: "No block final for a while", no_peers: "No chain peer connected", before_start: "Not started yet", stopped: "Stopped", off: "Off" };
  const big = C.share != null ? pct1(C.share) : "–";
  if (C.state !== "live") return tile("hchain", "6529 chain", big, null, words[C.state] || "Not running", null);
  return tile("hchain", "6529 chain", big, null, "Slots with a block",
    C.lag != null ? h("p.hline2", tr`Final block ${minutes(C.lag)}${NB}min behind${C.usual || !C.typical ? "" : `, usually ${minutes(C.typical)}`}`) : null);
}

// The block, or nothing before this computer holds a figure of the lead
// day (a joiner before its first checked day, release night).
// `here`: this computer, in the page's words ("this computer").
export function healthBlock(M, here = "this computer") {
  if (!M || !M.last) return null;
  const L = M.last, P = M.prev;
  const v = (k) => M.days.map((d) => (d.missing ? null : d[k]));
  // the day before's figure, as a one-item list so a null figure is told
  // apart from no day at all
  const before = (k) => (P === null || P === "gap" ? P : [P[k]]);
  const maxOf = (k, of) => Math.max(1, ...M.days.filter((d) => !d.missing).map((d) => Math.max(d[k] || 0, d[of] || 0)));
  const first = M.days[0].day;
  const span = `${first === M.d1 ? "day one" : dayDate(first)} to ${M.lead === M.today ? "today" : dayDate(M.lead)}`;
  // "of N" only where N is the day's whole roster as the page counts it
  // (rc.26: "2 of 3 signed" under "7 validators from 6 accounts").
  const of = (n, w, all) => (n && (!M.size || n === all) ? `of ${fmt(n)} ${w}` : n ? w : null);
  return h("section.card.health.mt24", { class: M.chain ? null : "three", "aria-label": tr("The network's signing") },
    // figures a holder scans, counted apart from the page's words
    // (docs/ui-words.md: rows of data)
    h("div.htiles", { "data-words": "data" },
      tile("hacc", "Identities", num(L.accounts), tileQual(L.accounts == null ? null : of(L.ofAccounts, "signed", M.size && M.size.accounts), M), tileLine(L.accounts, before("accounts"), M, fmt), spark(v("accounts"), maxOf("accounts", "ofAccounts"), { open: M.open })),
      tile("hkey", "Validators", num(L.keys), tileQual(L.keys == null ? null : of(L.ofKeys, "signed", M.size && M.size.validators), M), tileLine(L.keys, before("keys"), M, fmt), spark(v("keys"), maxOf("keys", "ofKeys"), { open: M.open })),
      tile("htdh", "TDH signed", pct1(L.tdh), L.tdh == null ? null : tileQual(null, M), tileLine(L.tdh, before("tdh"), M, pct1), spark(v("tdh"), 1, { mark: 2 / 3, open: M.open })),
      M.chain ? chainTile(M.chain) : null),
    M.days.length > 1 ? h("p.cap.mt16", `The lines run from ${span}.${M.days.some((d) => d.missing) ? tr` A gap is a day ${here} doesn't have.` : ""} The dashed line is 2/3 of the counted TDH.`) : null);
}
