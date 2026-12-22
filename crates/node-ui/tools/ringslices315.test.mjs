// 0.31.5, the day ring's slices. Since 0.31.1 Today's ring takes the 6529
// chain's tally, and the chain doesn't list who signed, so the ring drew
// the TDH that signed as one arc: "Agreed 80.3% of TDH" over one filled
// circle, where the ring before it drew an arc per identity. Now the arc
// that signed is split as far as this computer saw it: yours, each
// identity whose signature it holds in its own certificate of the chain's
// result, and the rest of the chain's TDH that signed in one paler arc.
// The totals, the 2/3 mark and the verdict stay the chain's. Every figure
// is made up.
//
//   node --test crates/node-ui/tools/ringslices315.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, outcome, rec, grant, status, state, actions, root } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const SH = await import("../assets/shield.js");
const L = await import("../assets/lib.js");

const T = 20792;
const ROOT = root(T), OTHER = "0x" + "a7".repeat(32);
// The chain's root of the day, a dayRoot: this computer's own, and the
// tally's unless o.root
const DAYROOT = "0x" + "0d".repeat(32);
const authorized = { grants: [grant({ from: V.MAINNET_FIRST_DAY, state: "EFFECTIVE" })] };
const O = { This: "This computer", this: "this computer", device: "PC" };
const M = 1000000;

// The TDH that counts: 100M, so needed is 66,666,667 and the ring's whole
// is the chain's bar's base, about 100M.
const X = 100 * M;
const NEEDED = Math.floor((2 * X) / 3) + 1;

// This computer's certificate of its own result: five other identities
// signed it (52M), and yours (8M); two didn't (o.seen to change them).
function certificate(o = {}) {
  const seen = o.seen || [20 * M, 15 * M, 10 * M, 5 * M, 2 * M];
  const ys = o.ys ?? 8 * M;
  const sw = seen.reduce((a, b) => a + b, 0) + ys;
  const unsigned = [30 * M, 10 * M];
  const w = sw + unsigned.reduce((a, b) => a + b, 0);
  return {
    cycle_day: T, cycle_root: ROOT, level: "STRONG", signed_weight: sw, w, weight_own_node: 0, weight_verified: sw, raw_signed_tdh: sw, raw_registered_tdh: w, network_tdh: 3 * w,
    signing_accounts: seen.length + 1, roster_count: seen.length + 3, roster_root: root(T + 1), weight_basis: root(T - 1), flags: ["FINAL"], excluded_accounts: 0, verified_here: true,
    ours: true, key_count: seen.length + 3, signed_keys: seen.length + 1, roster_accounts: seen.length + 3, signer_weights: seen, unsigned_weights: unsigned, own_weight: ys, own_signed: ys, reported_by: 0, strong_unix: null,
  };
}

// The chain's day: 80.3M of the TDH signed its result and it applied;
// o.root another result's, o.weight another figure, o.attest this
// computer's attestation's state.
const chainDays = (o = {}) => ({
  active: true, catching_up: false, agree_from_day: T - 10, agree_from_date: "x", next_day: T + 1,
  days: [{
    day: T, date: "2026-12-05", own: { state: "computed", root: DAYROOT }, attest: { state: o.attest || "included", round: T, block: 52001, keys: 1 },
    tally: { round: T, root: o.root || DAYROOT, weight: String(o.weight ?? 80.3 * M), needed: String(o.needed ?? NEEDED), by_class: [], passed: true },
    applied: { height: 52010, slot: 1, time: (T * DAY + 9000) * 1000 }, final: false,
    disagreeing: "0", abstaining: "0", withholding: [], withholding_weight: "0",
  }],
});

function scene(o = {}) {
  const key = outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 960 });
  const r = rec(T, "CERTIFIED", { computed: true, keys: [key], cert: certificate(o) });
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [r] }), authorized);
  S.details[T] = { record: r, votes_by_root: [], reports: [], accounts: [] };
  S.chainDays = chainDays(o);
  return S;
}

const A = () => {
  const a = actions();
  a.rerender = () => {};
  return a;
};
const svgOf = (main) => main.querySelector("svg.meter");
const ringText = (main) => all(svgOf(main), "text").map((t) => textOf(t));
const cls = (svg, c) => all(svg, "path").filter((p) => (p.getAttribute("class") || "").split(" ").includes(c));

// Each slice's start and end angle, clockwise from 12 o'clock, from its
// path (shield.js meter's sector: it starts at its outer edge's first
// point, and its arc runs to the second).
function angles(svg, p) {
  const c = Number(svg.getAttribute("viewBox").split(" ")[2]) / 2;
  const n = p.getAttribute("d").match(/-?[\d.]+/g).map(Number);
  const at = (x, y) => { const a = Math.atan2(x - c, c - y); return a < 0 ? a + 2 * Math.PI : a; };
  return [at(n[0], n[1]), at(n[7], n[8])];
}
// The slices in drawing order: yours, each identity's, the rest.
const slices = (svg) => all(svg, "path").filter((p) => /(^| )(m-you|m-lead)( |$)/.test(p.getAttribute("class") || ""));
const TAU = 2 * Math.PI;

test("a day agreed at 80.3% on the 6529 chain: the arc split into yours, each identity this computer saw sign, and the rest", () => {
  store.clear();
  const S = scene();
  const mm = V.dayMeterModel(S, V.machine(S), T, { tdh: true });
  // the chain's figures, unchanged
  assert.equal(mm.mode, "total");
  assert.equal(mm.lead, 80.3 * M);
  assert.equal(SH.tdhNeeded(mm.w), NEEDED);
  // the slices: yours, then the five others heaviest first, then the rest
  // of the chain's 80.3M
  assert.deepEqual(mm.slices, { you: 8 * M, seen: [20 * M, 15 * M, 10 * M, 5 * M, 2 * M], rest: 80.3 * M - 60 * M });
  const main = V.today(S, A()).main;
  const svg = svgOf(main);
  assert.equal(cls(svg, "m-you").length, 1, "yours");
  assert.equal(cls(svg, "m-lead").filter((p) => !p.getAttribute("class").includes("m-rest")).length, 5, "one arc per identity it saw sign");
  assert.equal(cls(svg, "m-rest").length, 1, "the rest, one paler arc");
  assert.equal(cls(svg, "m-rest")[0].getAttribute("fill-opacity"), ".45");
  // the paler arc's solid outer edge, in the agreed colour
  assert.equal(cls(svg, "m-rest-edge").length, 1);
  assert.equal(cls(svg, "m-rest-edge")[0].getAttribute("fill"), "var(--holds)");
  assert.equal(cls(svg, "m-rest-edge")[0].getAttribute("fill-opacity"), null);
  // the centre and the headline are the chain's; yours is labelled with its TDH
  const words = ringText(main);
  assert.ok(words.includes("Agreed") && words.includes("80.3% of TDH"), words.join(" | "));
  assert.ok(words.includes("Your identity") && words.includes("8.0M TDH · signed"), words.join(" | "));
  // yours 3 px wider than the others on each side: its outer and inner
  // radii (the sector's two arcs)
  const radii = (p) => { const n = p.getAttribute("d").match(/-?[\d.]+/g).map(Number); return [n[2], n[11]]; };
  const [yo, yi] = radii(cls(svg, "m-you")[0]), [lo, li] = radii(cls(svg, "m-lead")[0]);
  assert.ok(Math.abs(yo - (lo + 3)) < 0.02 && Math.abs(yi - (li - 3)) < 0.02, `yours ${yo}/${yi} against ${lo}/${li}`);
  assert.equal(textOf(all(main, "h1")[0]), `${L.dayDate(T)} is agreed.`);
  assert.match(textOf(main.querySelector("figcaption.ringcap")), /^Each solid arc is an identity this computer saw sign, sized by its TDH; the paler arc is the rest of the TDH that signed on the 6529 chain\. The whole is the TDH that counts today\./);
  assert.match(svg.getAttribute("aria-label"), /80\.3% of the TDH signed, more than 2\/3, so agreed; on the 6529 chain; this computer saw 6 identities sign it\.$/);
});

test("the slices run clockwise in order, yours, the identities heaviest first, then the rest, which ends at the chain's 80.3%", () => {
  store.clear();
  const S = scene();
  const mm = V.dayMeterModel(S, V.machine(S), T, { tdh: true });
  const svg = SH.meter(mm);
  const ps = slices(svg);
  assert.equal(ps.length, 7);
  assert.ok(ps[0].getAttribute("class").includes("m-you"), "yours first");
  assert.ok(ps[6].getAttribute("class").includes("m-rest"), "the rest last");
  const as = ps.map((p) => angles(svg, p));
  for (let i = 0; i < as.length; i++) {
    assert.ok(as[i][0] < as[i][1], `slice ${i} runs clockwise`);
    if (i) assert.ok(as[i - 1][1] <= as[i][0] + 1e-9, `slice ${i} starts after slice ${i - 1} ends`);
  }
  // the identities heaviest first: each narrower than the one before
  const spans = as.slice(1, 6).map(([a, b]) => b - a);
  for (let i = 1; i < spans.length; i++) assert.ok(spans[i] < spans[i - 1], `identity ${i} narrower than ${i - 1}: ${spans}`);
  // the rest ends at the chain's figure, but for the gap at its end
  assert.ok(Math.abs(as[6][1] - (mm.lead / mm.w) * TAU) < 0.015, `${as[6][1]} against ${(mm.lead / mm.w) * TAU}`);
});

test("half filled (t 0.5): no slice passes the fill, and the ones past it aren't drawn", () => {
  store.clear();
  const S = scene();
  const mm = V.dayMeterModel(S, V.machine(S), T, { tdh: true, t: 0.5 });
  const svg = SH.meter(mm);
  const fill = (mm.lead / mm.w) * TAU * 0.5;
  const ps = [...slices(svg), ...cls(svg, "m-rest-edge")];
  assert.ok(ps.length > 0, "the fill has begun");
  for (const p of ps) {
    const [a0, a1] = angles(svg, p);
    assert.ok(a0 < fill && a1 <= fill + 1e-4, `${p.getAttribute("class")} at ${a0}-${a1} past the fill at ${fill}`);
  }
  // 40.15% of the ring: yours (to 8%), the first identity (to 28%) and
  // the second (to 43%, cut at the fill) are drawn; the rest aren't
  assert.equal(slices(svg).length, 3);
});

test("a day of 90 small identities (1.457M each of 632.9M): one solid run, no gaps between them, before the paler rest", () => {
  store.clear();
  const S = scene({ seen: Array(90).fill(1457000), ys: 0, weight: 449470000, needed: 421930001 });
  const mm = V.dayMeterModel(S, V.machine(S), T, { tdh: true });
  assert.equal(mm.slices.seen.length, 90);
  const svg = SH.meter(mm);
  const ps = slices(svg);
  assert.equal(ps.length, 91, "90 identities and the rest");
  const as = ps.map((p) => angles(svg, p));
  // each small slice ends where the next begins
  for (let i = 1; i < 90; i++) assert.ok(Math.abs(as[i][0] - as[i - 1][1]) < 1e-6, `a gap before identity ${i}: ${as[i - 1][1]} to ${as[i][0]}`);
  assert.ok(Math.abs(as[0][0]) < 1e-6, "the run starts at 12 o'clock");
});

test("every identity it saw is the chain's whole figure: no paler arc, and the caption doesn't name one", () => {
  store.clear();
  const S = scene({ weight: 60 * M + 1 * M, seen: [20 * M, 15 * M, 10 * M, 5 * M, 3 * M] });
  const mm = V.dayMeterModel(S, V.machine(S), T, { tdh: true });
  assert.equal(mm.slices.rest, 0);
  const main = V.today(S, A()).main;
  assert.equal(cls(svgOf(main), "m-rest").length, 0);
  assert.match(textOf(main.querySelector("figcaption.ringcap")), /^Each solid arc is an identity this computer saw sign, sized by its TDH\. The whole is the TDH that counts today\./);
});

test("one identity seen signing: its slice, then the rest", () => {
  store.clear();
  const S = scene({ seen: [30 * M], ys: 0 });
  const mm = V.dayMeterModel(S, V.machine(S), T, { tdh: true });
  assert.deepEqual(mm.slices, { you: 0, seen: [30 * M], rest: 80.3 * M - 30 * M });
  const svg = svgOf(V.today(S, A()).main);
  assert.equal(cls(svg, "m-lead").filter((p) => !p.getAttribute("class").includes("m-rest")).length, 1);
  assert.equal(cls(svg, "m-rest").length, 1);
  assert.match(svg.getAttribute("aria-label"), /this computer saw 1 identity sign it\.$/);
});

test("no signer seen here: one arc, as before, never a ring of only the paler rest", () => {
  store.clear();
  const S = scene({ seen: [], ys: 0 });
  assert.equal(V.dayMeterModel(S, V.machine(S), T, { tdh: true }).slices, null);
  const main = V.today(S, A()).main;
  assert.equal(cls(svgOf(main), "m-lead").length, 1);
  assert.equal(cls(svgOf(main), "m-rest").length, 0);
  assert.match(textOf(main.querySelector("figcaption.ringcap")), /^The filled part is the TDH that signed on the 6529 chain\./);
});

test("the chain agreed another result than this computer's: one arc, as before, since its signers can't be matched with the chain's", () => {
  store.clear();
  const S = scene({ root: OTHER });
  const mm = V.dayMeterModel(S, V.machine(S), T, { tdh: true });
  assert.equal(mm.slices, null);
  const main = V.today(S, A()).main;
  assert.equal(cls(svgOf(main), "m-lead").length, 1);
  assert.equal(cls(svgOf(main), "m-rest").length, 0);
  assert.match(textOf(main.querySelector("figcaption.ringcap")), /^The filled part is the TDH that signed on the 6529 chain\./);
});

test("the identities it saw hold more TDH than the chain counted: one arc, never slices past the chain's figure", () => {
  store.clear();
  const S = scene({ weight: 50 * M });
  assert.equal(V.dayMeterModel(S, V.machine(S), T, { tdh: true }).slices, null);
  assert.equal(cls(svgOf(V.today(S, A()).main), "m-lead").length, 1);
});

test("the chain didn't take this computer's attestation: no arc of yours, your TDH left out of the slices", () => {
  store.clear();
  const S = scene({ attest: "signed" });
  const mm = V.dayMeterModel(S, V.machine(S), T, { tdh: true });
  assert.deepEqual(mm.slices, { you: 0, seen: [20 * M, 15 * M, 10 * M, 5 * M, 2 * M], rest: 80.3 * M - 52 * M });
  assert.equal(cls(svgOf(V.today(S, A()).main), "m-you").length, 0);
});

test("a ring that shows no yours (o.noYou) keeps your TDH as one of the identities", () => {
  store.clear();
  const S = scene();
  const mm = V.dayMeterModel(S, V.machine(S), T, { tdh: true, noYou: true });
  assert.deepEqual(mm.slices, { you: 0, seen: [20 * M, 15 * M, 10 * M, 8 * M, 5 * M, 2 * M], rest: 80.3 * M - 60 * M });
});

test("the certificate's ring is split the same way", () => {
  store.clear();
  const S = scene();
  const svg = svgOf(V.certificate(S, A(), T).main);
  const ids = cls(svg, "m-lead").filter((p) => !p.getAttribute("class").includes("m-rest"));
  assert.equal(ids.length + cls(svg, "m-you").length, 6, "yours and the five identities");
  assert.equal(cls(svg, "m-rest").length, 1);
});

test("without the chain's tally the ring is this computer's own, as before", () => {
  store.clear();
  const S = scene();
  S.chainDays = null;
  const mm = V.dayMeterModel(S, V.machine(S), T, { tdh: true });
  assert.equal(mm.slices, undefined);
  assert.equal(mm.chain, undefined);
});
