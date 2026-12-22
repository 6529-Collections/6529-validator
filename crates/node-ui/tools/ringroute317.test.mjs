// 0.31.7, the day ring's slices from the 6529 chain itself. The node reads
// who signed each day's result from the chain's blocks and lists them on
// GET /chain/days (`signing`, by identity, heaviest first, with
// `signing_weight` and `signing_root`). Today's ring draws one slice per
// identity from that list, yours drawn as yours, even where this computer
// holds no signature of the day in its own certificate (0.31.5's slices
// came only from there, so such a computer saw one arc). Where the node
// gives no list, or a list that isn't of the root the ring shows, or one
// above the chain's figure, the ring is split as 0.31.5's is. Every figure
// is made up.
//
//   node --test crates/node-ui/tools/ringroute317.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, KEY_ID, outcome, rec, grant, status, state, actions, root } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const SH = await import("../assets/shield.js");
const L = await import("../assets/lib.js");
const F = await import("../assets/family.js");

const T = 20792;
const ROOT = root(T), OTHER = "0x" + "a7".repeat(32);
// The chain's root of the day, a dayRoot: this computer's own and the
// tally's.
const DAYROOT = "0x" + "0d".repeat(32);
const authorized = { grants: [grant({ from: V.MAINNET_FIRST_DAY, state: "EFFECTIVE" })] };
const M = 1000000;
const X = 100 * M;
const NEEDED = Math.floor((2 * X) / 3) + 1;
// The TDH that signed the day's result on the chain.
const W = 80_300_000;
const SAM = "0x5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e12";
// Sam's key on this computer, beside the first identity's (KEY_ID).
const SAM_KEY = "0x" + "4c".repeat(32);

// A made-up identity's account on the chain, an ID.
const id = (n) => "0x" + n.toString(16).padStart(2, "0").repeat(32);
// The chain's list of who signed the day's result: eight identities,
// 80.3M in all, the chain's whole figure; the fifth holds this
// computer's keys.
const SIGNED = [
  { account: id(0x11), keys: 3, weight: 20 * M, own: false },
  { account: id(0x12), keys: 1, weight: 15 * M, own: false },
  { account: id(0x13), keys: 2, weight: 12_300_000, own: false },
  { account: id(0x14), keys: 1, weight: 10 * M, own: false },
  { account: id(0x15), keys: 1, weight: 8 * M, own: true, own_keys: [KEY_ID] },
  { account: id(0x16), keys: 1, weight: 5 * M, own: false },
  { account: id(0x17), keys: 1, weight: 5 * M, own: false },
  { account: id(0x18), keys: 2, weight: 5 * M, own: false },
];
const asRoute = (list) => list.map((x) => ({ ...x, weight: String(x.weight) }));

// This computer's certificate of its own result: o.seen the identities
// whose signatures it holds, o.ys its own keys' signed TDH. Without
// either it holds no signature of the day.
function certificate(o = {}) {
  const seen = o.seen || [];
  const ys = o.ys ?? 0;
  const sw = seen.reduce((a, b) => a + b, 0) + ys;
  const unsigned = [30 * M, 10 * M];
  const w = sw + unsigned.reduce((a, b) => a + b, 0);
  return {
    cycle_day: T, cycle_root: ROOT, level: "STRONG", signed_weight: sw, w, weight_own_node: 0, weight_verified: sw, raw_signed_tdh: sw, raw_registered_tdh: w, network_tdh: 3 * w,
    signing_accounts: seen.length + (ys > 0 ? 1 : 0), roster_count: seen.length + 3, roster_root: root(T + 1), weight_basis: root(T - 1), flags: ["FINAL"], excluded_accounts: 0, verified_here: true,
    ours: true, key_count: seen.length + 3, signed_keys: seen.length + 1, roster_accounts: seen.length + 3, signer_weights: seen, unsigned_weights: unsigned, own_weight: ys, own_signed: ys, reported_by: 0, strong_unix: null,
  };
}

// The chain's day: 80.3M of the TDH signed its result and it applied.
// o.signing the node's list (none: a node before 0.31.7), o.signingRoot
// and o.signingWeight its root and total where they differ from the
// tally's.
const chainDays = (o = {}) => {
  const weight = o.weight ?? W;
  const day = {
    day: T, date: "2026-12-05", own: { state: "computed", root: DAYROOT }, attest: { state: "included", round: T, block: 52001, keys: 1 },
    tally: { round: T, root: DAYROOT, weight: String(weight), needed: String(NEEDED), by_class: [], passed: true },
    applied: { height: 52010, slot: 1, time: (T * DAY + 9000) * 1000 }, final: false,
    disagreeing: "0", abstaining: "0", withholding: [], withholding_weight: "0",
  };
  if (o.signing) {
    day.signing = asRoute(o.signing);
    day.signing_weight = String(o.signingWeight ?? o.signing.reduce((a, x) => a + x.weight, 0));
    day.signing_root = o.signingRoot || DAYROOT;
  }
  return { active: true, catching_up: false, agree_from_day: T - 10, agree_from_date: "x", next_day: T + 1, days: [day] };
};

function scene(o = {}) {
  const key = outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 960 });
  const r = rec(T, "CERTIFIED", { computed: true, keys: [key], cert: certificate(o) });
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [r] }), authorized);
  S.details[T] = { record: r, votes_by_root: [], reports: [], accounts: [] };
  S.chainDays = chainDays(o);
  return S;
}

// Two identities on this computer: the first (ACCOUNT, its key KEY_ID) and
// Sam (SAM_KEY). S as the page about `address` sees it (family.js lens).
function twoHere(S, address) {
  const a = S.status.keys[0];
  a.account = ACCOUNT;
  S.status.keys = [a, { ...a, key: { ...a.key, key_id: SAM_KEY, account: SAM }, granted_for: SAM, account: SAM }];
  const view = (w, keys) => ({ address: w, wallets: [w], tdh: 1000, tdh_source: "own", tdh_day: T - 1, weight_ppm: 1000, is_contract: false, delegate_only: false,
    latest_grant: null, account_grant: null, wallets_known: true, tdh_state: "COUNTED", keys, record: null, day: null });
  S.status.accounts = [view(ACCOUNT, [KEY_ID]), view(SAM, [SAM_KEY])];
  S.session.account_names = { [SAM]: "Sam" };
  return F.lens(S, address);
}

const A = () => {
  const a = actions();
  a.rerender = () => {};
  return a;
};
const svgOf = (main) => main.querySelector("svg.meter");
const ringText = (main) => all(svgOf(main), "text").map((t) => textOf(t));
const cls = (svg, c) => all(svg, "path").filter((p) => (p.getAttribute("class") || "").split(" ").includes(c));
const solid = (svg) => cls(svg, "m-lead").filter((p) => !p.getAttribute("class").includes("m-rest"));
const model = (S, o = {}) => V.dayMeterModel(S, V.machine(S), T, { tdh: true, ...o });
// The other identities' TDH, heaviest first.
const OTHERS = SIGNED.filter((x) => !x.own).map((x) => x.weight);

test("this computer holds no signature of the day: the ring still has a slice per identity that signed, from the chain's list", () => {
  store.clear();
  const S = scene({ signing: SIGNED });
  const mm = model(S);
  assert.equal(mm.mode, "total");
  assert.equal(mm.lead, W, "the chain's figure, unchanged");
  assert.deepEqual(mm.slices, { you: 8 * M, seen: OTHERS, rest: 0, chain: true, count: 8 });
  const main = V.today(S, A()).main;
  const svg = svgOf(main);
  assert.equal(cls(svg, "m-you").length, 1, "yours");
  assert.equal(solid(svg).length, 7, "one arc per other identity that signed");
  assert.equal(cls(svg, "m-rest").length, 0, "every identity listed: no paler arc");
  const words = ringText(main);
  assert.ok(words.includes("Agreed") && words.includes("80.3% of TDH"), words.join(" | "));
  assert.ok(words.includes("Your identity") && words.includes("8.0M TDH · signed"), words.join(" | "));
  assert.match(textOf(main.querySelector("figcaption.ringcap")), /^Each solid arc is an identity that signed on the 6529 chain, sized by its TDH\. The whole is the TDH that counts today\./);
  assert.match(svg.getAttribute("aria-label"), /80\.3% of the TDH signed, more than 2\/3, so agreed; on the 6529 chain; 8 identities signed it\.$/);
});

test("the same day from a node that gives no list: one arc, as 0.31.5 draws it", () => {
  store.clear();
  const S = scene();
  assert.equal(model(S).slices, null);
  const main = V.today(S, A()).main;
  assert.equal(cls(svgOf(main), "m-lead").length, 1);
  assert.match(textOf(main.querySelector("figcaption.ringcap")), /^The filled part is the TDH that signed on the 6529 chain\./);
});

test("the chain's list comes first: with this computer's own certificate too, the slices are the chain's", () => {
  store.clear();
  const S = scene({ signing: SIGNED, seen: [20 * M, 15 * M], ys: 8 * M });
  assert.deepEqual(model(S).slices, { you: 8 * M, seen: OTHERS, rest: 0, chain: true, count: 8 });
});

test("the slices run clockwise, yours first, then the identities heaviest first, ending at the chain's 80.3%", () => {
  store.clear();
  const S = scene({ signing: SIGNED });
  const mm = model(S);
  const svg = SH.meter(mm);
  const ps = all(svg, "path").filter((p) => /(^| )(m-you|m-lead)( |$)/.test(p.getAttribute("class") || ""));
  assert.equal(ps.length, 8);
  assert.ok(ps[0].getAttribute("class").includes("m-you"), "yours first");
  const c = Number(svg.getAttribute("viewBox").split(" ")[2]) / 2;
  const at = (x, y) => { const a = Math.atan2(x - c, c - y); return a < 0 ? a + 2 * Math.PI : a; };
  const as = ps.map((p) => { const n = p.getAttribute("d").match(/-?[\d.]+/g).map(Number); return [at(n[0], n[1]), at(n[7], n[8])]; });
  for (let i = 1; i < as.length; i++) assert.ok(as[i - 1][1] <= as[i][0] + 1e-9, `slice ${i} starts after slice ${i - 1} ends`);
  assert.ok(Math.abs(as[7][1] - (mm.lead / mm.w) * 2 * Math.PI) < 0.015, "the last ends at the chain's figure");
});

test("a list of another root than the ring's: not taken, the ring is split as far as this computer saw it", () => {
  store.clear();
  const S = scene({ signing: SIGNED, signingRoot: OTHER, seen: [20 * M, 15 * M, 10 * M, 5 * M, 2 * M], ys: 8 * M });
  const mm = model(S);
  assert.deepEqual(mm.slices, { you: 8 * M, seen: [20 * M, 15 * M, 10 * M, 5 * M, 2 * M], rest: W - 60 * M });
  const main = V.today(S, A()).main;
  assert.match(textOf(main.querySelector("figcaption.ringcap")), /^Each solid arc is an identity this computer saw sign, sized by its TDH; the paler arc is the rest of the TDH that signed on the 6529 chain\./);
  assert.match(svgOf(main).getAttribute("aria-label"), /this computer saw 6 identities sign it\.$/);
  // and with no signature held here either: one arc
  assert.equal(model(scene({ signing: SIGNED, signingRoot: OTHER })).slices, null);
});

test("a list above the chain's figure (a key read back after the day applied): not taken, the ring as far as this computer saw it", () => {
  store.clear();
  const more = [...SIGNED, { account: id(0x19), keys: 1, weight: 4 * M, own: false }];
  const S = scene({ signing: more, seen: [20 * M, 15 * M, 10 * M, 5 * M, 2 * M], ys: 8 * M });
  assert.deepEqual(model(S).slices, { you: 8 * M, seen: [20 * M, 15 * M, 10 * M, 5 * M, 2 * M], rest: W - 60 * M });
  assert.equal(model(scene({ signing: more })).slices, null, "with no signature held here, one arc");
  // a total above the chain's though the slices listed fit
  assert.equal(model(scene({ signing: SIGNED, signingWeight: 81 * M })).slices, null);
  // a total below the slices listed
  assert.equal(model(scene({ signing: SIGNED, signingWeight: 70 * M })).slices, null);
});

test("a list below the chain's figure (a key the node missed): not taken, the ring as far as this computer saw it", () => {
  store.clear();
  const fewer = SIGNED.slice(0, 7);
  const S = scene({ signing: fewer, seen: [20 * M, 15 * M, 10 * M, 5 * M, 2 * M], ys: 8 * M });
  assert.deepEqual(model(S).slices, { you: 8 * M, seen: [20 * M, 15 * M, 10 * M, 5 * M, 2 * M], rest: W - 60 * M });
  assert.equal(model(scene({ signing: fewer })).slices, null, "with no signature held here, one arc");
  // the chain's figure as the total, though the seven listed fall short of it
  assert.equal(model(scene({ signing: fewer, signingWeight: W })).slices, null);
});

test("more identities than the list's 50: a slice each for the 50, the rest of the chain's TDH in one paler arc", () => {
  store.clear();
  const fifty = Array.from({ length: 50 }, (_, i) => ({ account: id(0x40 + i), keys: 1, weight: 1 * M, own: false }));
  const S = scene({ signing: fifty, signingWeight: W });
  const mm = model(S);
  assert.equal(mm.slices.seen.length, 50);
  assert.equal(mm.slices.you, 0);
  assert.ok(mm.slices.rest === W - 50 * M);
  const main = V.today(S, A()).main;
  assert.equal(cls(svgOf(main), "m-rest").length, 1);
  assert.match(textOf(main.querySelector("figcaption.ringcap")), /^Each solid arc is an identity that signed on the 6529 chain, sized by its TDH; the paler arc is the rest of the TDH that signed there\./);
  assert.match(svgOf(main).getAttribute("aria-label"), /; more than 50 identities signed it\.$/);
  // exactly 50: no paler arc, and the count as it is
  const just = scene({ signing: fifty, weight: 50 * M });
  assert.equal(model(just).slices.rest, 0);
  const jm = V.today(just, A()).main;
  assert.equal(cls(svgOf(jm), "m-rest").length, 0);
  assert.match(svgOf(jm).getAttribute("aria-label"), /; 50 identities signed it\.$/);
});

test("a ring that shows no yours (o.noYou) keeps your identity as one of the slices", () => {
  store.clear();
  const S = scene({ signing: SIGNED });
  const mm = model(S, { noYou: true });
  assert.deepEqual(mm.slices, { you: 0, seen: SIGNED.map((x) => x.weight), rest: 0, chain: true, count: 8 });
});

test("several identities on this computer: yours is the one the page is about, the others here as any other identity", () => {
  store.clear();
  // Sam (5M) signed too: both accounts hold this computer's keys.
  const two = SIGNED.map((x) => (x.account === id(0x16) ? { ...x, own: true, own_keys: [SAM_KEY] } : x));
  const sam = model(twoHere(scene({ signing: two }), SAM));
  assert.deepEqual(sam.slices, { you: 5 * M, seen: [20 * M, 15 * M, 12_300_000, 10 * M, 8 * M, 5 * M, 5 * M], rest: 0, chain: true, count: 8 });
  assert.equal(sam.you.label, "Sam");
  assert.equal(sam.you.sub, `${L.short(SAM)} · 5.0M TDH · signed`);
  // the first identity's page: its 8M yours, Sam's 5M one of the others
  const first = model(twoHere(scene({ signing: two }), ACCOUNT));
  assert.deepEqual(first.slices, { you: 8 * M, seen: [20 * M, 15 * M, 12_300_000, 10 * M, 5 * M, 5 * M, 5 * M], rest: 0, chain: true, count: 8 });
  assert.equal(first.you.label, L.short(ACCOUNT));
  assert.equal(first.you.sub, "8.0M TDH · signed");
  // Sam didn't sign: nothing of Sam's on the ring, the first identity's 8M
  // one of the others
  const none = model(twoHere(scene({ signing: SIGNED }), SAM));
  assert.deepEqual(none.slices, { you: 0, seen: [20 * M, 15 * M, 12_300_000, 10 * M, 8 * M, 5 * M, 5 * M, 5 * M], rest: 0, chain: true, count: 8 });
  assert.ok(!/TDH/.test(none.you.sub || ""), none.you.sub);
  // one identity here: "Your identity"
  const one = model(scene({ signing: SIGNED }));
  assert.equal(one.you.label, "Your identity");
  assert.equal(one.you.sub, "8.0M TDH · signed");
});

test("the certificate's ring is split the same way", () => {
  store.clear();
  const S = scene({ signing: SIGNED });
  const svg = svgOf(V.certificate(S, A(), T).main);
  assert.equal(solid(svg).length + cls(svg, "m-you").length, 8, "yours and the seven identities");
  assert.equal(cls(svg, "m-rest").length, 0);
});
