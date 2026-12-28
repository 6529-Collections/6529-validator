import { tr } from "./language.js";
// The shield (UI-SPEC §2.4, rebuilt for B40): each day as one agreement
// meter, and the other figures drawn as SVG (the weight bar, continent and
// place rows, the quilt). Colours come from presentation attributes and CSS
// classes, never style attributes.

import { h, s, dayDate, plural, pct, tdhShort } from "./lib.js";
import { rosetteSvg, rootName } from "./picture.js";

// ---------------------------------------------------------------- the agreement meter
// One day's agreement (B40): a ring of account arcs, each sized by its
// weight, its TDH from the day before under the cap. The arcs that signed
// the day's leading result fill clockwise from 12 o'clock; a second
// result's (a split) fill back from 12 o'clock, striped; the rest stay
// grey. Red is kept for what needs the holder: signing another result is
// never a fault. A mark cuts the ring at two-thirds: past it the day is agreed
// (P53 §9.2: Strong when 3 × signed > 2 × W). Your account's arc is blue
// and touches 12 o'clock: the first of the fill once it signed, the last of
// the ring before. What peers report and this node can't check yet is one
// hatched grey arc (B41). Before the node knows anything of the day, a
// dotted ring and the reason, never an empty ring with a status.
//
// m: {day, mode: accounts | total | connecting,
//     w, signed: [weight], other: [weight], unsigned: [weight],   (accounts)
//     lead, second,                                              (total, as signed weight)
//     level, final, reported (validators that report it, 0 = checked here),
//     you: {weight, signed, side: lead | other | null, from, label, sub},
//     centre: {top, big, tone, mid: [a, b], sub}, size, phone, labels, t, aria,
//     pieces: [{w, kind, acc}] (ring.js: the arcs as accounts, in the order
//       meterArcs lays them), sel: the target ring.js shows (ringTargets),
//     tdh: the centre and the mark say TDH, not only shares (the
//       certificate page; the weights are the day's counted TDH)}
const TAU = Math.PI * 2;
const MARK = 2 / 3;

// A share in words, as every other figure on the page writes it (one
// decimal), "under 0.1%" for a sliver: a holder's arc can be that small,
// and "0.0%" would say it counts for nothing.
export function share(x) {
  if (x == null || !isFinite(x)) return "–";
  if (x > 0 && x < 0.0005) return "under 0.1%";
  return pct(x);
}
const sum = (v) => (v || []).reduce((a, b) => a + b, 0);

// The TDH that signed and the TDH a day needs, short (lib.js tdhShort),
// with as many more digits as it takes to tell them apart: never "236.5M"
// in the centre and "236.5M" at the 2/3 mark for two different figures.
export function tdhApart(a, b) {
  const short = (n, d) => (n >= 1e9 ? `${(n / 1e9).toFixed(d)}B` : n >= 1e6 ? `${(n / 1e6).toFixed(d)}M` : null);
  for (let d = 1; d <= 3; d++) {
    const x = short(a, d), y = short(b, d);
    if (x == null || y == null) break;
    if (x !== y || a === b) return [x, y];
  }
  const x = tdhShort(a), y = tdhShort(b);
  return x !== y || a === b ? [x, y] : [a.toLocaleString("en-US"), b.toLocaleString("en-US")];
}
// More than two thirds of the counted TDH (P53 §9.2: Strong when 3 x
// signed > 2 x W).
export const tdhNeeded = (w) => Math.floor((2 * w) / 3) + 1;

// Strong by the protocol's own integers (P53 §9.2), never by a rounded
// percentage.
export function strongBy(signed, w) {
  return w > 0 && 3 * signed > 2 * w;
}

// The meter's totals: the leading result's signed weight, a second
// result's, and W, from the arcs or the certificate's figures.
export function meterTotals(m) {
  const you = m.you || {};
  if (m.mode === "accounts") {
    const yw = you.weight || 0, ys = you.signed || 0;
    const lead = sum(m.signed) + (you.side === "lead" ? ys : 0);
    const second = sum(m.other) + (you.side === "other" ? ys : 0);
    const w = sum(m.signed) + sum(m.other) + sum(m.unsigned) + yw;
    return { lead, second, w };
  }
  return { lead: m.lead || 0, second: m.second || 0, w: m.w || 0 };
}

// A TDH ring drawn from this computer's own list, not the 6529 chain's
// (views.js dayMeterModel m.seen, 0.31.1): its total is what this
// validator sees, never the day's (a tester on 0.31.0: 144.4M TDH from
// 100 identities beside the chain's 632.9M). The Network page's TDH card
// says it in the same words.
export const SEEN = "your validator sees";

// The words in the centre, from the meter's own figures (callers may give
// their own): the day, then one big word or number, then one line.
export function meterWords(m) {
  if (m.centre) return m.centre;
  const top = m.day != null ? dayDate(m.day) : null;
  if (m.mode === "connecting") return { top, mid: ["Connecting", "to the network"], sub: m.reason || null, tone: "wait" };
  const { lead, second, w } = meterTotals(m);
  const fr = w ? lead / w : 0;
  const strong = m.level ? m.level === "STRONG" : strongBy(lead, w);
  // A day with a second result that is still agreed says so first
  // (a red "Split" hid that the day was agreed).
  // Agreed in the agreed result's green.
  // so far until the day is final (0.31.1: a Split the chain may still
  // pass)
  const two = `two results${m.final || strong ? "" : " so far"}, ${share(lead / w)} and ${share(second / w)}`;
  // in TDH (m.tdh, below): each result's TDH of the day's TDH first
  const twoTdh = m.tdh && !m.reported && w > 0 ? `${tdhShort(lead)} and ${tdhShort(second)} of ${tdhShort(w)} TDH` : null;
  // this computer's own view: whose TDH it is, on the line under the TDH
  const seen = m.seen && m.tdh && !m.reported;
  // That view while the 6529 chain decides the day (views.js
  // dayMeterModel m.undecided, 0.31.1): its TDH that signed, of the TDH it
  // sees, never Agreed, Not agreed or Split, which are the chain's to say.
  if (seen && m.undecided && w > 0) {
    const t = tdhApart(lead, tdhNeeded(w))[0];
    const tw = m.dayOne ? "TDH taking part" : "TDH";
    return { top, big: t, tone: "num", sub: `of ${tdhShort(w)} ${tw}`, subTdh: true, sub2: SEEN, small: [`${t} of ${tdhShort(w)}`, `${tw} ${SEEN}`, `${share(fr)} signed`] };
  }
  // On a small ring (small: three short lines) the TDH and what it is of
  // fit the ring's hole (10 Nov: at 390 px they ran into the arcs).
  // An agreed day says its share of the TDH, one line (1 Dec:
  // "Agreed · 84.5% of TDH"); a second result is the page's small line,
  // never the centre's.
  // Nothing else in the centre (1 Dec): the page names the day.
  if (strong && !m.reported && w > 0) return { big: "Agreed", tone: "holds", sub: tr`${share(fr)} of ${m.dayOne ? "the TDH taking part" : "TDH"}`, subTdh: true, ...(seen ? { sub2: SEEN } : m.cutoff ? { sub2: m.cutoff } : {}) };
  if (second > 0) return { top, big: strong ? "Agreed" : tr("Split"), tone: strong ? "holds" : "fails", ...(twoTdh ? { sub: twoTdh, subTdh: true, sub2: seen ? SEEN : two, small: [`${tdhShort(lead)} and ${tdhShort(second)} TDH`, "two results", seen ? SEEN : `${share(lead / w)} and ${share(second / w)}`] } : { sub: two }) };
  // What they report in the circle, who reports it in the caption
  // ("Agreed · 1 account signed"; the hatched arc says
  // it is reported).
  if (m.reported) {
    const by = m.accounts != null ? `${plural(m.accounts, "identity", "identities")} signed` : `reported by ${plural(m.reported, "validator")}`;
    return strong ? { top, big: "Agreed", tone: "reported", sub: by } : { top, big: share(fr), tone: "reported", sub: by };
  }
  // Short lines, which fit inside the ring at every width
  // (they touched the arcs at 390), and what the share is
  // of on a line of its own (B91: "100% signed" read as "everyone
  // signed"; it is 100% of the TDH that counts that day), by the page's one
  // name for it.
  // Never "counted TDH" in the centre (1 Dec): what it counts is
  // the How?'s.
  const of = `of ${m.dayOne ? "the TDH taking part" : "TDH"}`;
  // In TDH where the page asks for it (9 Nov 2026, on the
  // certificate: "shouldn't this page of all pages, and this graphic show
  // TDH"): the TDH that signed of the day's TDH, then the share, short
  // as the page's headers write TDH (lib.js tdhShort).
  const leadT = tdhApart(lead, tdhNeeded(w))[0];
  const counted = m.dayOne ? "TDH taking part" : "TDH";
  const tdh = m.tdh && !m.reported && w > 0 ? `${leadT} of ${tdhShort(w)} ${counted}` : null;
  // On a small ring, three short lines: "349.8M of 457.8M", "TDH",
  // "76.4% signed".
  const small = tdh ? { small: [`${leadT} of ${tdhShort(w)}`, seen ? `${counted} ${SEEN}` : counted, `${share(fr)} signed`] } : {};
  // The TDH line larger than the share's (subTdh): it is what the ring is of.
  // (an agreed day with its figures returned above)
  if (strong) return { top, big: "Agreed", tone: "holds", sub: tr`${share(fr)} signed`, sub2: of };
  if (m.final) return tdh ? { top, big: tr("Not agreed"), tone: "plain", sub: tdh, subTdh: true, sub2: seen ? SEEN : `${share(fr)} signed`, ...small } : { top, big: tr("Not agreed"), tone: "plain", sub: tr`${share(fr)} signed`, sub2: of };
  // A machine still catching up hasn't read the day's signatures yet: never
  // "0%" beside a day the network may already have agreed (testers, rc.7).
  if (lead === 0 && m.catching) return { top, mid: ["Catching up"], sub: "signatures come later", tone: "wait" };
  if (lead === 0 && m.unfetched) return { top, mid: ["Signatures", "not fetched yet"], tone: "wait" };
  if (lead === 0) return { top, big: "0%", tone: "num", sub: tr("No signatures yet") };
  if (tdh) return { top, big: leadT, tone: "num", sub: `of ${tdhShort(w)} ${m.dayOne ? "TDH taking part" : "TDH"}`, subTdh: true, sub2: seen ? SEEN : `${share(fr)} signed so far` };
  return { top, big: share(fr), tone: "num", sub: of, sub2: "signed so far" };
}

// The order the arcs are laid in, clockwise from 12 o'clock: yours first
// when it signed the leading result, the leading result's other signers
// heaviest first, the accounts that signed nothing, then a second result's
// signers, which end at 12 o'clock; yours last when it hasn't signed the
// leading result. [weight, kind] with kind lead | none | other | you.
export function meterArcs(m) {
  const you = m.you || {};
  const desc = (v) => [...(v || [])].sort((a, b) => b - a);
  const out = [];
  const onRing = you.weight > 0;
  if (onRing && you.side === "lead") {
    out.push([you.signed, "you"]);
    if (you.weight > you.signed) out.push([you.weight - you.signed, tr("none")]);
  }
  for (const x of desc(m.signed)) out.push([x, "lead"]);
  for (const x of desc(m.unsigned)) out.push([x, tr("none")]);
  for (const x of desc(m.other).reverse()) out.push([x, "other"]);
  if (onRing && you.side !== "lead") out.push([you.weight, "you"]);
  return out.filter(([x]) => x > 0);
}

// A finger, not a mouse: a phone's width, or a touch screen, a tablet's
// too. It needs more ring to land on (ringGeom), and a run's card says
// "tap" (ring.js).
export const fingers = () => typeof window !== "undefined" && (window.innerWidth <= 760 || !!(window.matchMedia && window.matchMedia("(pointer: coarse)").matches));

// The ring's size and radii at the window's width (meter and ringTargets).
function ringGeom(m) {
  const narrow = typeof window !== "undefined" && window.innerWidth <= 760;
  const S = narrow ? m.phone || 330 : m.size || 500, c = S / 2;
  const labels = m.labels !== false && !narrow;
  // room above for your label, and beside for the mark's
  const r1 = S * (labels ? 0.385 : 0.39), th = Math.max(13, S * 0.056), r0 = r1 - th, rm = (r0 + r1) / 2;
  // a finger needs more ring than a mouse: on a touch screen, a tablet's
  // too, more of the thin pieces are one target
  return { narrow, S, c, labels, r1, th, r0, rm, thin: fingers() ? 3 * THIN_PX : THIN_PX };
}

// The arcs as [weight, kind, piece]: the model's accounts (m.pieces, each
// arc one account's part) where it has them, else its weights.
export function ringArcs(m) {
  if (m.pieces) return m.pieces.map((p, i) => [p.w, p.kind, i]).filter(([x]) => x > 0);
  return meterArcs(m).map(([x, kind]) => [x, kind, null]);
}

// An arc thinner than this at the ring's middle is too thin to point at
// with a mouse (three times it with a finger):
// a run of them is one target, and the list under the ring names each.
export const THIN_PX = 5;
// The least a signed piece too thin to point at is drawn, so it shows.
export const VISIBLE_PX = 3;

// What a pointer, a tap or the arrow keys can land on, clockwise from 12
// o'clock: one piece ({p}), or a run of pieces too thin to point at
// ({run: [first, last]}), each with its angles. Yours is always a piece.
// A run holds pieces of one kind (9 Nov 2026: "why in grey part, a
// signed small account"): the small accounts that signed are a run of
// their own, apart from those that didn't.
export function ringTargets(m) {
  if (!m.pieces || m.mode !== "accounts" || !(m.w > 0)) return [];
  const { rm, thin } = ringGeom(m);
  const out = [];
  let a = 0, run = null;
  const close = () => { if (run) { out.push(run.p0 === run.p1 ? { p: run.p0, a0: run.a0, a1: run.a1, thin: true } : { run: [run.p0, run.p1], a0: run.a0, a1: run.a1 }); run = null; } };
  for (const [x, kind, i] of ringArcs(m)) {
    const span = (x / m.w) * TAU;
    const a0 = a, a1 = a + span;
    a = a1;
    if (kind !== "you" && span * rm < thin) {
      if (run && run.kind !== kind) close();
      if (run) { run.p1 = i; run.a1 = a1; } else run = { p0: i, p1: i, a0, a1, kind };
      continue;
    }
    close();
    out.push({ p: i, a0, a1 });
  }
  close();
  return out;
}

let mid = 0;
export function meter(m) {
  const { S, c, labels, r1, r0, rm, thin } = ringGeom(m);
  const id = "mt" + ++mid;
  const P = (r, a) => [c + r * Math.sin(a), c - r * Math.cos(a)];
  const n2 = (v) => (Math.round(v * 100) / 100).toString();
  const sector = (q0, q1, a0, a1, attrs) => {
    if (a1 - a0 >= TAU - 1e-6) return [sector(q0, q1, a0, a0 + Math.PI, attrs), sector(q0, q1, a0 + Math.PI, a0 + TAU - 1e-4, attrs)];
    const L = a1 - a0 > Math.PI ? 1 : 0;
    const [x0, y0] = P(q1, a0), [x1, y1] = P(q1, a1), [x2, y2] = P(q0, a1), [x3, y3] = P(q0, a0);
    return s("path", { d: `M${n2(x0)} ${n2(y0)}A${n2(q1)} ${n2(q1)} 0 ${L} 1 ${n2(x1)} ${n2(y1)}L${n2(x2)} ${n2(y2)}A${n2(q0)} ${n2(q0)} 0 ${L} 0 ${n2(x3)} ${n2(y3)}Z`, ...attrs });
  };
  const { lead, second, w } = meterTotals(m);
  // The leading result agreed, with or without a second result beside it
  // (a split day's agreed arc was grey).
  const strong = m.level ? m.level === "STRONG" : strongBy(lead, w);
  const leadCol = strong && !m.reported ? "var(--holds)" : "var(--ink-2)";
  const t = m.t == null ? 1 : Math.max(0, Math.min(1, m.t));
  const out = [s("defs", s("pattern", { id: id + "h", width: 6, height: 6, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" }, s("rect", { width: 2.2, height: 6, fill: "var(--ink-3)" })),
    s("pattern", { id: id + "o", width: 5, height: 5, patternUnits: "userSpaceOnUse", patternTransform: "rotate(-45)" }, s("rect", { width: 5, height: 5, fill: "var(--line-2)" }), s("rect", { width: 2.6, height: 5, fill: "var(--ink-2)" })))];
  const you = m.you || {};
  let youAt = null;
  if (m.mode === "connecting" || !(w > 0)) {
    out.push(s("circle", { cx: c, cy: c, r: n2(rm), fill: "none", stroke: "var(--line-2)", "stroke-width": 1.5, "stroke-dasharray": "2 6", class: "m-wait" }));
  } else if (m.mode === "accounts") {
    const gap = 2.2 / rm;
    // The fill reaches the leading result's arcs in their order, by their
    // own weight: the unsigned part of yours, laid between yours and them,
    // never holds back the last of them (they read grey once it fully
    // ran, small accounts that signed among them).
    const leadT = Math.max(0, lead - (you.side === "lead" ? you.signed || 0 : 0)) * t;
    let a = 0, filled = 0;
    for (const [x, kind, pi] of ringArcs(m)) {
      const span = (x / w) * TAU;
      const g = span > gap * 2.4 ? gap / 2 : 0;
      const a0 = a + g, a1 = a + span - g;
      a += span;
      // an account's part says which piece it is (ring.js)
      const tag = pi == null ? {} : { "data-p": pi };
      if (kind === "you") {
        const signed = you.side === "lead" || you.side === "other";
        youAt = [a0, a1, signed, tag];
        continue;
      }
      if (kind === "lead" && filled < leadT) {
        // how far into this arc the fill has come
        const end = filled + x <= leadT ? a1 : a0 + (a1 - a0) * ((leadT - filled) / x);
        filled += x;
        out.push(sector(r0, r1, a0, end, { fill: leadCol, class: "m-lead", ...tag }));
        if (end < a1) out.push(sector(r0, r1, end, a1, { fill: "var(--line-2)", class: "m-none", ...tag }));
      } else {
        out.push(sector(r0, r1, a0, a1, { fill: kind === "other" ? `url(#${id}o)` : "var(--line-2)", class: kind === "other" ? "m-other" : "m-none", ...tag }));
      }
    }
    // yours over the rest: never thinner than 4 px, so a small account
    // still shows (its share is written beside it)
    if (youAt) {
      let [a0, a1, signed, tag] = youAt;
      const minA = 4 / rm;
      if (a1 - a0 < minA) { const mc = (a0 + a1) / 2; a0 = mc - minA / 2; a1 = mc + minA / 2; }
      out.push(signed && (you.side !== "lead" || t >= 1 || a0 < (lead / w) * TAU * t)
        ? sector(r0 - 3, r1 + 3, a0, a1, { fill: "var(--you)", class: "m-you", ...tag })
        : sector(r0 - 3, r1 + 3, a0, a1, { fill: "var(--you-tint)", stroke: "var(--you)", "stroke-width": 1.5, "stroke-dasharray": "3 2.5", class: "m-you m-open", ...tag }));
      youAt = [a0, a1];
    }
    // What a pointer can land on where the arcs are too thin (ring.js):
    // one clear band over each run, wide enough to point at, and the
    // outline of the one the popup shows.
    if (m.pieces && t >= 1) {
      const minA = (thin + 2) / rm;
      const widen = (a0, a1) => (a1 - a0 >= minA ? [a0, a1] : [(a0 + a1) / 2 - minA / 2, (a0 + a1) / 2 + minA / 2]);
      const tg = ringTargets(m);
      // Signed weight never reads as the grey of the accounts that didn't
      // sign: a run, or a lone piece, of small accounts that signed and is
      // narrower than VISIBLE_PX is drawn that wide in the signed arcs' own
      // colour, over its grey neighbours. A wider run keeps its pieces, and
      // the gaps between them, as drawn above.
      const minV = VISIBLE_PX / rm;
      for (const x of tg) {
        if (x.p != null && !x.thin) continue;
        if (x.a1 - x.a0 >= minV) continue;
        const kind = m.pieces[x.run ? x.run[0] : x.p].kind;
        if (kind !== "lead" && kind !== "other") continue;
        const mc0 = (x.a0 + x.a1) / 2;
        out.push(sector(r0, r1, mc0 - minV / 2, mc0 + minV / 2, { fill: kind === "lead" ? leadCol : `url(#${id}o)`, class: kind === "lead" ? "m-lead m-small" : "m-other m-small" }));
      }
      for (const x of tg) {
        // a run, a lone thin piece, or yours where it is thin: a band
        // wide enough to point at or tap
        const thinYou = x.p != null && m.pieces[x.p].kind === "you" && (x.a1 - x.a0) * rm < thin;
        if (x.p != null && !x.thin && !thinYou) continue;
        const [a0, a1] = widen(x.a0, x.a1);
        out.push(sector(r0 - 4, r1 + 4, a0, a1, { fill: "transparent", class: "m-hit", ...(x.run ? { "data-run": x.run.join("-") } : { "data-p": x.p }) }));
      }
      const sel = m.sel != null ? tg[m.sel] : null;
      if (sel) {
        const [a0, a1] = widen(sel.a0, sel.a1);
        out.push(sector(r0 - 5, r1 + 5, a0, a1, { fill: "none", stroke: "var(--ink-1)", "stroke-width": 2, "pointer-events": "none", class: "m-sel" }));
      }
    }
  } else {
    // the certificate's own total: checked here (no roster held), or what
    // peers report (hatched, grey)
    out.push(sector(r0, r1, 0, TAU, { fill: "var(--raised)", class: "m-track" }));
    const a1 = (Math.min(lead, w) / w) * TAU * t;
    if (a1 > 0.001) {
      if (m.reported) {
        out.push(sector(r0, r1, 0, a1, { fill: `url(#${id}h)`, opacity: ".55", class: "m-reported" }));
        out.push(sector(r0 + 0.7, r1 - 0.7, 0, a1, { fill: "none", stroke: "var(--ink-3)", "stroke-width": 1.4, "stroke-dasharray": "4 4" }));
      } else if (m.slices) {
        // The 6529 chain's arc split by identity (views.js chainSlices):
        // yours, each identity that signed on the chain (or that this
        // computer saw sign), heaviest first, then the rest of the chain's
        // TDH that signed in one paler arc, as far as the fill has come.
        const gap = 2.2 / rm;
        const arcs = [[m.slices.you, "m-you"], ...m.slices.seen.map((x) => [x, "m-lead"]), [m.slices.rest, "m-lead m-rest"]];
        let a = 0;
        for (const [x, cls] of arcs) {
          if (!(x > 0)) continue;
          const span = (x / w) * TAU;
          // a gap at each end, but none on a thin slice: a run of small
          // identities reads as one solid run, as on the ring of
          // identities, never as slivers paler than the rest
          const g = span > gap * 2.4 ? gap / 2 : 0;
          const s0 = a + g, s1 = Math.min(a + span - g, a1);
          a += span;
          if (s1 <= s0) continue;
          // yours 3 px wider on each side, as on the ring of identities
          if (cls === "m-you") out.push(sector(r0 - 3, r1 + 3, s0, s1, { fill: "var(--you)", class: cls }));
          else if (cls === "m-lead") out.push(sector(r0, r1, s0, s1, { fill: leadCol, class: cls }));
          else {
            // The rest, paler, with a solid outer edge in the agreed
            // colour: the pale fill alone is under 3:1 against the track
            // in light.
            out.push(sector(r0, r1, s0, s1, { fill: leadCol, "fill-opacity": ".45", class: cls }));
            out.push(sector(r1 - 3, r1, s0, s1, { fill: leadCol, class: "m-rest-edge" }));
          }
        }
      } else out.push(sector(r0, r1, 0, a1, { fill: leadCol, class: "m-lead" }));
    }
    if (second > 0) out.push(sector(r0, r1, TAU - (second / w) * TAU, TAU, { fill: `url(#${id}o)`, class: "m-other" }));
  }
  // The mark at two-thirds: one tick outside the ring, pointing at the
  // place, and "2/3" over "needed" beyond it on the same line out from the
  // centre. Nothing crosses the arcs (rc.18: "the tick crosses into
  // the arcs, the label crowds the edge"); the TDH it takes is the
  // caption's (markWords). None on an idle ring, and never inside it,
  // where it ran into the circle's own words ("Tor
  // i⅔blocked").
  const live = m.mode !== "connecting" && w > 0;
  // In the ink's colour on every day (pride Drawn in the
  // arcs' green, the threshold vanished into an agreed ring).
  const mc = "var(--ink-1)";
  const am = MARK * TAU;
  const sm = S < 400;
  if (live) {
    const [x0, y0] = P(r1 + 4, am), [x1, y1] = P(r1 + 13, am);
    out.push(s("line", { x1: n2(x0), y1: n2(y0), x2: n2(x1), y2: n2(y1), stroke: mc, "stroke-width": 2, "stroke-linecap": "round", class: "m-mark" }));
    // "2/3" over "needed": where there is room, beside the tick's end,
    // right-aligned 5 px short of it with "2/3" level with it; on a small
    // ring, under it and a little out from the ring, "2/3"'s capitals
    // about 11 px below the tick (rc.18: 2 px on a phone touched
    // the "3"). Both stay clear of the ring where it curves under them,
    // and inside the picture.
    const WIDE = 56;
    const beside = x1 - 5 - WIDE >= 2;
    const lx = beside ? x1 - 5 : Math.max(x1 - 6, WIDE / 2 + 2);
    const ly = beside ? y1 + 5 : y1 + 21;
    const anchor = beside ? "end" : "middle";
    if (ly + 16 <= Math.min(S, c + r1 + 12)) {
      out.push(s("text", { x: n2(lx), y: n2(ly), "text-anchor": anchor, class: "mv-mark" }, "2/3"));
      // "needed" under it, so the mark reads as the line a day has to pass
      // (testers: "Mine says 2/3 … So I'm not done yet, right?").
      out.push(s("text", { x: n2(lx), y: n2(ly + 16), "text-anchor": anchor, class: "mv-sub" }, "needed"));
    }
  }
  // The centre's words, on one rhythm (rc.18: "uneven spacing and
  // weights"): the day, the big word or number, then one or two lines, each
  // gap measured from cap to baseline (Montserrat's capitals are 0.7 of
  // its size), the whole stack centred on the ring's centre.
  const W_ = meterWords(m);
  const tx = (x, y, cls, txt) => s("text", { x: n2(x), y: n2(y), "text-anchor": "middle", class: cls }, txt);
  const CAP = 0.7;
  const stack = (rows) => {
    // rows: [{size, gap, cls, t}], gap = room above the row's capitals
    let y = 0;
    const at = rows.map((r, i) => (y = i === 0 ? 0 : y + r.gap + CAP * r.size));
    const top = -CAP * rows[0].size, mid = (top + y) / 2;
    rows.forEach((r, i) => out.push(tx(c, c - mid + at[i], r.cls, r.t)));
  };
  if (W_.mid) {
    const two = !!W_.mid[1], ms = sm ? 21 : 24;
    stack([
      W_.top ? { size: 12, cls: "mv-day", t: W_.top } : null,
      { size: ms, gap: 12, cls: "mv-mid" + (sm ? " sm" : ""), t: W_.mid[0] },
      // its second line on h2's line height (30 px at 24, 28 at 21)
      two ? { size: ms, gap: 13, cls: "mv-mid" + (sm ? " sm" : ""), t: W_.mid[1] } : null,
      W_.sub ? { size: 14, gap: 12, cls: "mv-sub", t: W_.sub } : null,
    ].filter(Boolean));
  } else {
    // a number: a share, or TDH as tdhShort writes it ("156.5M")
    const word = !/^[\d.,]+[%KMB]?$|^under/.test(W_.big || "");
    // a word at the headline's size (app.css .mv-big.word), a number larger
    const bs = word ? (sm ? 30 : 40) : (sm ? 44 : 62);
    const lines = (sm && W_.small ? W_.small : [W_.sub, W_.sub2]).filter(Boolean);
    // The TDH line (subTdh) a step larger than the share's: it is what the
    // ring is of. The lines under the big one sit closer to each other than
    // to it, so they read as one figure and its share.
    const first = W_.subTdh ? (sm ? 14 : 15) : 14;
    stack([
      W_.top ? { size: 12, cls: "mv-day", t: W_.top } : null,
      { size: bs, gap: sm ? 10 : 12, cls: `mv-big ${word ? "word" : "num"} ${W_.tone || "num"}${sm ? " sm" : ""}`, t: tr(W_.big) },
      ...lines.map((t, i) => (i === 0
        ? { size: first, gap: sm ? 11 : 13, cls: W_.subTdh ? `mv-tdh${sm ? " sm" : ""}` : "mv-sub", t }
        : { size: 14, gap: 8, cls: "mv-sub", t })),
    ].filter(Boolean));
  }
  // yours: the arc's label outside the ring at 12 o'clock, or for a key
  // that counts from a later day, a dashed mark and that day
  // Never for a machine that has no part in the day (you.off, B91).
  if (labels && !you.off && (youAt || you.from != null || you.label)) {
    const lines = [you.label, you.sub].filter(Boolean);
    // the label stays at the top however wide the arc: at its middle, or
    // near the end that touches 12 o'clock
    const ang = youAt ? (youAt[0] + youAt[1]) / 2 : 0;
    const a = !youAt ? 0 : youAt[0] < 0.2 ? Math.min(ang, 0.06) : Math.max(ang, TAU - 0.06);
    const [x0, y0] = P(r1 + 5, a), [x1, y1] = P(r1 + 16, a);
    out.push(s("line", { x1: n2(x0), y1: n2(y0), x2: n2(x1), y2: n2(y1), stroke: "var(--you)", "stroke-width": 1.6, "stroke-dasharray": youAt || you.side ? null : "3 3" }));
    // no arc: in the certificate though its weight isn't known here (a
    // filled dot), or not on the day's roster (a dashed one)
    if (!youAt) { const [p, q] = P(r1 + 2, 0); out.push(you.side ? s("circle", { cx: n2(p), cy: n2(q), r: 4.5, fill: "var(--you)", class: "m-you" }) : s("circle", { cx: n2(p), cy: n2(q), r: 4.5, fill: "var(--surface)", stroke: "var(--you)", "stroke-width": 1.6, "stroke-dasharray": "2.4 2", class: "m-from" })); }
    // the name, then the line under it, in reading order
    const ty = y1 - 6 - 17 * (lines.length - 1);
    lines.forEach((txt, j) => out.push(tx(x1, ty + j * 17, j === 0 ? "sv-you" : "sv-lab", txt)));
  }
  // nothing below the ring but a margin
  const H = Math.min(S, Math.ceil(c + r1 + 12));
  return s("svg", { class: "shield meter", viewBox: `0 0 ${S} ${H}`, role: "img", "aria-label": m.aria || meterAria(m) }, out);
}

// The meter in one sentence, for a screen reader and the tests.
export function meterAria(m) {
  const W_ = meterWords(m);
  const day = m.day != null ? `${dayDate(m.day)}: ` : "";
  if (m.mode === "connecting" && m.centre) return `${day}${[tr(m.centre.big), ...(m.centre.mid || []), m.centre.sub].filter(Boolean).join(", ")}.`;
  if (m.mode === "connecting") return `${day}connecting to the network${m.reason ? `. ${m.reason}` : ""}.`;
  const { lead, second, w } = meterTotals(m);
  const you = m.you || {};
  const parts = [];
  // This computer's own view while the 6529 chain decides the day
  // (m.undecided, 0.31.1): its figures, no verdict word.
  const undecided = m.undecided && m.seen && w > 0;
  if (undecided) parts.push(second > 0 ? tr`${share(lead / w)} signed one result and ${share(second / w)} another, as ${SEEN} it` : tr`${share(lead / w)} of the TDH signed, as ${SEEN} it`);
  else if (second > 0) parts.push((m.level ? m.level === "STRONG" : strongBy(lead, w)) ? tr`agreed, ${share(lead / w)} signed it and ${share(second / w)} another result` : tr`split, ${share(lead / w)} signed one result and ${share(second / w)} another`);
  else parts.push(tr`${share(w ? lead / w : 0)} of ${m.dayOne ? "the TDH that took part" : "the TDH"} signed${W_.big === "Agreed" ? ", more than 2/3, so agreed" : ""}`);
  if (m.reported) parts.push(tr`as ${plural(m.reported, "validator")} report it, not checked here yet`);
  if (m.chain) parts.push("on the 6529 chain");
  else if (m.seen && !undecided) parts.push(`as ${SEEN} it`);
  // the chain's own list holds at most 50 identities (views.js
  // chainSigners); past them, the rest of the TDH that signed is one arc
  if (m.chain && m.slices && m.slices.chain) parts.push(`${m.slices.rest > 0 ? "more than " : ""}${plural(m.slices.count, "identity", "identities")} signed it`);
  else if (m.chain && m.slices) parts.push(tr`${m.who || "this computer"} saw ${plural(m.slices.seen.length + (m.slices.you > 0 ? 1 : 0), "identity", "identities")} sign it`);
  if (m.mode === "accounts") parts.push(tr`${plural((m.signed || []).length + (you.side === "lead" && you.signed > 0 ? 1 : 0), "identity", "identities")} signed`);
  // you.said: a key that signed though this certificate doesn't hold it
  if (you.weight > 0) parts.push(`${you.label || "yours"}: ${share(you.weight / w)}, ${you.side === "lead" || you.side === "other" ? "signed" : you.said || "not signed yet"}`);
  else if (you.from != null) parts.push(tr`${you.label || "yours"} counts from ${dayDate(you.from)}`);
  return `${day}${m.cutoff ? `Chain tally ${m.cutoff}, ` : ""}${parts.join("; ")}.`;
}

// The meter's one caption (B40): what an arc is and what the mark means;
// for a split, what the rose arcs are; for a reported day, who says so.
export function meterCaption(m, who = "this computer") {
  const Who = who.charAt(0).toUpperCase() + who.slice(1);
  // Who reports it and what they report, apart ("1
  // account" under "reported by 2 validators" read as one person deciding).
  // What they report first, then who says so ("Two
  // validators this Mac reached report that 1 account signed it" read as
  // one person deciding the day, and took two reads).
  // Who says so first, in one plain clause ("1 account
  // signed it, as two validators this Mac reached report" took two reads).
  const by = m.heard || m.reported === 2 ? "two validators" : plural(m.reported || 0, "validator");
  const By = by.charAt(0).toUpperCase() + by.slice(1);
  const verb = !m.heard && m.reported === 1 ? "says" : "say";
  // "1 account" in the caption beside "Agreed" read as
  // one person agreeing with himself; the circle says how many signed, the
  // caption who reports it.
  const said = tr`${By} ${who} reached report${verb === "says" ? "s" : ""} it.`;
  if (m.reported) return tr`${said} ${Who} checks it once it has the history.`;
  if (m.mode === "connecting" && m.reason) return tr`${Who} shows the day's signatures once it reaches other validators.`;
  // An empty ring draws no arcs and no mark: what it
  // shows once validators sign. What agreed means is the How? or the
  // link beside the caption (one sentence).
  if (m.mode === "connecting") return tr("This circle fills as validators sign.");
  // No "Each validator's daily signature is its account's vote." (read as an election on every page); what voted means is said
  // once, in What agreed means. The pattern by name on both themes
  // ("rose" read as a word: red read as
  // a fault).
  return `${drawWords(m, Who)} ${markWords(m)}`;
}

// What crossing the mark means, in one plain line under every ring that
// draws it (B91: "2/3 mark" was a bare tick). Strong, the
// certificate's name for it (P53 §9.2: 3 × signed > 2 × W), is the
// certificate's own line and What agreed means, not the caption's
// (rc.18: cut the caption hard).
export const MARK_WORDS = "Past the 2/3 mark, the day is agreed.";
// With TDH (m.tdh), the TDH it takes, short as the centre says it: more
// than two thirds of the counted TDH. It was the mark's own label, which
// crowded the ring's edge at every width (rc.18).
// 1 Dec: the TDH the mark takes was one more number with no
// meaning beside the centre's share; the certificate's record says it.
// A ring of this computer's own view (m.seen): its mark is 2/3 of the TDH
// the caption just named, what this validator sees, not the day's bar
// (0.31.1).
export function markWords(m) {
  if (!(m && m.seen)) return MARK_WORDS;
  return m.mode === "accounts" ? "The mark is 2/3 of their TDH." : "The mark is 2/3 of that TDH.";
}
// What the ring draws: each account's arc where the node holds the day's
// roster, else the total in one piece, and why (B91: "the arc" under
// one full circle, and nothing said it couldn't be split by account).
// One sentence (rc.18: the caption was long): the thinnest accounts
// drawn together and an account in two arcs (ring.js m.grouped, m.twice;
// 10 Nov) are what pointing at the arc says, in its card.
export function drawWords(m, Who = "This computer") {
  const second = meterTotals(m).second > 0;
  // The 6529 chain's figures (views.js dayMeterModel m.chain, 0.31.1): the
  // chain counts the TDH that signed, not who signed it.
  // The whole is the bar's base (dayline.js chainBar), the TDH that counts
  // for the day's agreement: max(X, 3/4 (W - F)), X the weight of the
  // identities that signed on the chain in the past day, F theirs on
  // their first day (chain-exec roster.rs).
  const whole = `The whole is the TDH that counts ${m.day != null && m.day === m.today ? "today" : "that day"}.`;
  // Split by the chain's own list (views.js chainSigners): the paler arc
  // is the identities past its 50.
  if (m.chain && m.slices && m.slices.chain) return tr`Each solid arc is an identity that signed on the 6529 chain, sized by its TDH${m.slices.rest > 0 ? "; the paler arc is the rest of the TDH that signed there" : ""}. ${whole}`;
  // Split as far as this computer saw it (views.js seenSlices): the
  // chain doesn't say whose the rest is.
  if (m.chain && m.slices) return tr`Each solid arc is an identity ${Who.charAt(0).toLowerCase() + Who.slice(1)} saw sign, sized by its TDH${m.slices.rest > 0 ? "; the paler arc is the rest of the TDH that signed on the 6529 chain" : ""}. ${whole}`;
  if (m.chain) return tr`The filled part is the TDH that signed on the 6529 chain. ${whole}`;
  // This computer's own view (m.seen): whose identities they are.
  if (m.seen && m.mode === "accounts") return tr`Each arc is an identity ${SEEN}, sized by its TDH.`;
  if (m.seen) return tr`The filled part is the TDH that signed, of the TDH ${SEEN}. Without that day's list of identities, ${Who.charAt(0).toLowerCase() + Who.slice(1)} can't split it.`;
  if (m.mode === "total" && !second) return tr`The filled part is the TDH that signed. Without that day's list of identities, ${Who.charAt(0).toLowerCase() + Who.slice(1)} can't split it.`;
  // A second result's arcs are the arc's own card to explain (1 Dec:
  // "striped arcs signed the other result" was jargon).
  return tr("Each arc is an identity, sized by its TDH.");
}

// ---------------------------------------------------------------- continents
// One square per key whose computer declared a continent. A continent
// shows by name only with 5 or more keys; fewer join the others. Counts,
// never weight, never a place finer than a continent, never you.
const CNAME = { NORTH_AMERICA: "North America", SOUTH_AMERICA: "South America", EUROPE: "Europe", AFRICA: "Africa", ASIA: "Asia", OCEANIA: "Oceania" };
export function continentKey(label) {
  // the node names them as its code does ("NorthAmerica"), the fake and
  // older builds in capitals ("NORTH_AMERICA")
  const k = String(label || "").replace(/([a-z])([A-Z])/g, "$1_$2").toUpperCase().replace(/[^A-Z]+/g, "_").replace(/^_|_$/g, "");
  const short = { NA: "NORTH_AMERICA", SA: "SOUTH_AMERICA", EU: "EUROPE", AF: "AFRICA", AS: "ASIA", OC: "OCEANIA" };
  return CNAME[k] ? k : short[k] || "OTHER";
}
export function continents(pairs) {
  const counts = {};
  for (const [label, n] of pairs || []) { const k = continentKey(label); counts[k] = (counts[k] || 0) + n; }
  const named = [];
  let other = 0;
  for (const [k, n] of Object.entries(counts)) { if (k !== "OTHER" && n >= 5) named.push([k, n]); else other += n; }
  named.sort((a, b) => b[1] - a[1]);
  const rows = named.concat(other ? [["OTHER", other]] : []);
  return h("ul.units", rows.map(([k, n]) => h("li",
    // The rule is the chart's How? (a three-line label).
    h("span.u-name", k === "OTHER" ? tr("Others") : CNAME[k]),
    h("span", { class: `u-sq${k === "OTHER" ? " other" : ""}`, "aria-hidden": "true" }, Array.from({ length: n }, () => h("i"))),
    h("b", n))));
}

// The kinds of place signers run in, as they declare them, with the same
// rule as continents: a kind shows by name only with 5 or more keys.
const PNAME = { HOME: "Home", OFFICE: "Office", RACK: "Data center", OFF_GRID: "Off grid", SEA: "At sea" };
export function places(pairs) {
  const counts = {};
  for (const [label, n] of pairs || []) {
    const k = String(label || "").replace(/([a-z])([A-Z])/g, "$1_$2").toUpperCase().replace(/[^A-Z]+/g, "_").replace(/^_|_$/g, "");
    const key = PNAME[k] ? k : "OTHER";
    counts[key] = (counts[key] || 0) + n;
  }
  const named = [];
  let other = 0;
  for (const [k, n] of Object.entries(counts)) { if (k !== "OTHER" && n >= 5) named.push([k, n]); else other += n; }
  named.sort((a, b) => b[1] - a[1]);
  const rows = named.concat(other ? [["OTHER", other]] : []);
  return h("ul.units", rows.map(([k, n]) => h("li",
    h("span.u-name", k === "OTHER" ? tr("Others") : PNAME[k]),
    h("span", { class: `u-sq${k === "OTHER" ? " other" : ""}`, "aria-hidden": "true" }, Array.from({ length: n }, () => h("i"))),
    h("b", n))));
}

// One day's agreement as a short bar, for a list of days: the signed
// share from the left, a second result's from the right, striped as on the
// meter, the mark at two-thirds; hatched and grey for what peers report
// (B46).
let wbid = 0;
export function weightBar(o) {
  const id = "wb" + ++wbid;
  const fr = Math.max(0, Math.min(1, o.lead || 0)), sec = Math.max(0, Math.min(1, o.second || 0));
  const col = o.reported ? `url(#${id})` : o.strong && !sec ? "var(--holds)" : "var(--ink-2)";
  return s("svg", { class: "wbar", viewBox: "0 0 100 12", preserveAspectRatio: "none", "aria-hidden": "true" },
    s("defs", s("pattern", { id, width: 3, height: 3, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" }, s("rect", { width: 1.1, height: 3, fill: "var(--ink-3)" })),
      s("pattern", { id: id + "o", width: 3, height: 3, patternUnits: "userSpaceOnUse", patternTransform: "rotate(-45)" }, s("rect", { width: 3, height: 3, fill: "var(--line-2)" }), s("rect", { width: 1.5, height: 3, fill: "var(--ink-2)" }))),
    s("rect", { x: 0, y: 2, width: 100, height: 8, rx: 2, fill: "var(--raised)" }),
    fr > 0 ? s("rect", { x: 0, y: 2, width: (fr * 100).toFixed(2), height: 8, rx: 2, fill: col }) : null,
    sec > 0 ? s("rect", { x: (100 - sec * 100).toFixed(2), y: 2, width: (sec * 100).toFixed(2), height: 8, rx: 2, fill: `url(#${id}o)` }) : null,
    s("rect", { x: (200 / 3 - 0.6).toFixed(2), y: 0, width: 1.2, height: 12, fill: o.strong && !o.reported && !sec ? "var(--holds)" : "var(--ink-1)" }));
}

// A bar 0..100 drawn as SVG, so widths never need a style attribute.
export function bar(pctValue, cls = "") {
  return s("svg", { class: `pbar ${cls}`.trim(), viewBox: "0 0 100 6", preserveAspectRatio: "none", "aria-hidden": "true" },
    s("rect", { width: 100, height: 6, rx: 3, class: "pbar-t" }),
    s("rect", { width: Math.max(0, Math.min(100, pctValue)).toFixed(1), height: 6, rx: 3, class: "pbar-v" }));
}
// A step at work with no measure of its own: a short segment that runs
// along the track (still where motion is reduced), never a made-up
// percentage (2026-11-01).
export function working(cls = "") {
  return s("svg", { class: `pbar working ${cls}`.trim(), viewBox: "0 0 100 6", preserveAspectRatio: "none", "aria-hidden": "true" },
    s("rect", { width: 100, height: 6, rx: 3, class: "pbar-t" }),
    s("rect", { width: 28, height: 6, rx: 3, class: "pbar-v run" }));
}
// Two shares in one bar ("how they read Ethereum").
export function split(a, b) {
  return s("svg", { class: "pbar split", viewBox: "0 0 100 10", preserveAspectRatio: "none", "aria-hidden": "true" },
    s("rect", { width: (a * 100).toFixed(1), height: 10, class: "s-a" }), s("rect", { x: (a * 100).toFixed(1), width: (b * 100).toFixed(1), height: 10, class: "s-b" }));
}
// Accounts signing per day, oldest first: one slot per day the network
// ran, past days quiet, the latest bright, a day this node holds no
// certificate for (null) a dashed mark at the baseline. No stubs for days
// ahead (a stark bar beside 14 grey dashes read as a
// placeholder).
// A day still ahead (undefined) is a ghost stub, so a young
// network's bars keep the width of a full fortnight.
export function dayBars(vals, max, lastIdx) {
  const slots = Math.max(1, vals.length), w = 100 / slots;
  const bwf = Math.min(w * 0.36, 7);
  const out = [];
  for (let i = 0; i < slots; i++) {
    const x = (i * w + (w - bwf) / 2).toFixed(2), bw = bwf.toFixed(2);
    if (vals[i] === undefined) { out.push(s("rect", { x, y: "36", width: bw, height: "4", class: "ghost" })); continue; }
    if (vals[i] == null) { out.push(s("rect", { x, y: "37", width: bw, height: "3", class: "gap" })); continue; }
    const ht = Math.max(1, (vals[i] / Math.max(1, max)) * 36);
    out.push(s("rect", { x, y: (40 - ht).toFixed(2), width: bw, height: ht.toFixed(2), class: i === lastIdx ? "on" : null }));
  }
  return s("svg", { class: "daybars", viewBox: "0 0 100 40", preserveAspectRatio: "none", "aria-hidden": "true" }, out);
}

// The quilt: one small picture per day this key signed, a dashed circle
// for a day not signed or held back, a quiet filled circle for a day
// another of the account's validators signed, a ring for not yet; today
// ringed. days: [{day, st: signed|miss|open|held|covered|none, root}].
export function quilt(days, big) {
  return h("div", { class: `quilt${big ? " big" : ""}` }, days.map((d) => {
    const t = dayDate(d.day);
    const today = d.today ? " today" : "";
    if (d.st === "miss") return h("span", { class: `d miss${today}`, title: `${t}: not signed`, "aria-label": `${t}: not signed` });
    if (d.st === "held") return h("span", { class: `d miss held${today}`, title: `${t}: held back`, "aria-label": `${t}: held back` });
    // not signed here, signed by another of the account's validators
    // (21 Nov): filled and quiet, apart from a day the account missed
    if (d.st === "covered") {
      const said = `${t}: ${d.held ? "held back here, and signed" : "signed"} by another of your validators`;
      return h("span", { class: `d covered${today}`, title: said, "aria-label": said });
    }
    // a slot kept for a day before this key could vote: quiet, never a miss
    if (d.st === "pre") return h("span", { class: `d pre${today}`, title: `${t}: before this key counted`, "aria-label": `${t}: before this key counted` });
    // a slot of the month still ahead
    if (d.st === "ahead") return h("span", { class: "d ahead", "aria-hidden": "true" });
    // a day whose signers are not known here (another computer's, while
    // this one catches up or was off): a short dash, never a miss's dashed
    // ring (rc.26: a day not known read as not signed)
    if (d.st === "unknown") return h("span", { class: `d unknown${today}`, title: `${t}: ${d.label || "not known here"}`, "aria-label": `${t}: ${d.label || "not known here"}` });
    // signed, its result's picture not held here
    if (d.st === "signed" && !d.root) return h("span", { class: `d okdot${today}`, title: `${t}: signed`, "aria-label": `${t}: signed` });
    if (d.st !== "signed" || !d.root) return h("span", { class: `d none${today}`, title: `${t}: not signed yet`, "aria-label": `${t}: not signed yet` });
    const name = rootName(d.root);
    // In the day's certificate, and not a day the account's
    // signatures stopped counting: it counts for the account (rc.10).
    const counted = d.counted ? ", counted for your identity" : "";
    return h("span", { class: `d${today}`, title: `${t}: signed${counted}`, "aria-label": `${t}: signed${counted}, ${name}` }, rosetteSvg(d.root, big ? 40 : 26, ""));
  }));
}
