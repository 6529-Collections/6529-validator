// The day's agreement meter (B40), what peers report before the history
// (B41) and the Network page built around them (B46): every state the
// reports named, as the holder reads it.
//
//   node --test crates/node-ui/tools/meter.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const M = await import("../assets/shield.js");
const L = await import("../assets/lib.js");

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 5;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const O = { device: "Mac mini", This: "This computer", this: "this computer" };
const svgOf = (view) => all(view.main, "svg.shield")[0];
const sum = (v) => v.reduce((a, b) => a + b, 0);

// A certificate weighed account by account: W = 1,000; yours `own` (signed
// when `mine`), the other signers' and the rest's weights as given.
function weighed(day, { signed, unsigned, own = 0, mine = false, final = false, flags = [], ours = true, root } = {}) {
  const sw = sum(signed) + (mine ? own : 0);
  const w = sw + sum(unsigned) + (mine ? 0 : own);
  const c = cert(day, { final, flags, ours, root, acc: signed.length + (mine ? 1 : 0), signed: signed.length + (mine ? 1 : 0) });
  return { ...c, w, signed_weight: sw, level: 3 * sw > 2 * w ? "STRONG" : 2 * sw > w ? "MAJORITY" : "WEAK",
    signer_weights: signed, unsigned_weights: unsigned, own_weight: own || null, own_signed: mine ? own : 0 };
}
const signedRec = (day, c, o = {}) => rec(day, o.state || "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: o.inCert ?? true, published: day * DAY + 1800 })], cert: c });
const authorized = { grants: [grant({ from: D1, state: "EFFECTIVE" })] };

// ---------------------------------------------------------------- the meter, state by state
test("connecting: no peer, so the meter says why, never an empty ring with a status", () => {
  store.clear();
  const S = state(status({ today: D1 + 1, history: "NONE", peers: 0, cycles: [rec(D1 + 1, "CLOSED", { waiting: "WAITING_HISTORY" })] }), { grants: [grant({ from: D1 + 2 })] });
  const m = V.dayMeterModel(S, O, D1 + 1);
  assert.equal(m.mode, "connecting");
  assert.equal(m.reason, "Looking for other validators");
  const svg = M.meter(m);
  assert.match(textOf(svg), /Connecting to the network Looking for other validators/);
  assert.doesNotMatch(textOf(svg), /being signed|Agreed|%/);
  assert.equal(all(svg, ".m-lead").length + all(svg, ".m-none").length, 0, "no arcs drawn");
  assert.equal(M.meterCaption(m, "this computer"), "This computer shows the day's signatures once it reaches other validators.");
  // Tor blocked is the reason when it is the reason
  const B = state(status({ today: T, peers: 0, cycles: [rec(T, "OPEN")] }));
  B.status.tor.state = "BLOCKED";
  assert.equal(V.dayMeterModel(B, O, T).reason, "Tor is blocked on this network");
});

test("no signatures yet: today's roster as grey arcs, yours open at 12 o'clock", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 600, cycles: [rec(T, "OPEN")] }), authorized);
  Object.assign(S.network, { cycle_day: T, w: 1000, roster_weights: [400, 300, 200, 70], own_weight: 30 });
  const m = V.dayMeterModel(S, O, T);
  assert.equal(m.mode, "accounts");
  assert.deepEqual(M.meterTotals(m), { lead: 0, second: 0, w: 1000 });
  const svg = M.meter(m);
  assert.match(textOf(svg), /0% No signatures yet/);
  assert.equal(all(svg, ".m-none").length, 4, "one grey arc per other account");
  assert.equal(all(svg, ".m-open").length, 1, "yours, not signed yet");
  // language round 6: one total, the fixed phrase where the page's lede doesn't name it
  // 1 Dec: the arc is the identity's, by that name, its share "of TDH"
  assert.match(textOf(svg), /Your identity 3\.0% of TDH · not signed yet/);
  assert.doesNotMatch(textOf(svg), /counted TDH|Mac mini/);
});

test("partly signed, below two-thirds: the share signed, the mark not passed", () => {
  store.clear();
  const c = weighed(T, { signed: [250, 150], unsigned: [300, 200, 70], own: 30, mine: true });
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, cycles: [signedRec(T, c)] }), authorized);
  const m = V.dayMeterModel(S, O, T);
  const t = textOf(M.meter(m));
  // B91: what the share is of, in B91's words
  assert.match(t, /43\.0% of TDH signed so far/);
  assert.doesNotMatch(t, /Agreed/);
  assert.equal(m.level, "WEAK");
  // language round 6: one sentence, no "vote" (what voted means is What agreed means)
  // B91: what crossing the mark means, in one plain line
  assert.match(M.meterCaption(m), /^Each arc is an identity, sized by its TDH\. Past the 2\/3 mark, the day is agreed\.$/);
  // the arcs add up to W, the signers' before the rest
  const arcs = M.meterArcs(m);
  assert.equal(sum(arcs.map((a) => a[0])), 1000);
  assert.deepEqual(arcs.map((a) => a[1]), ["you", "lead", "lead", "none", "none", "none"]);
});

test("Strong: past the mark the meter says Agreed, by the protocol's integers", () => {
  store.clear();
  // 667 of 1,000 is more than two-thirds; 666 is not (P53 §9.2: 3 × signed > 2 × W)
  assert.equal(M.strongBy(667, 1000), true);
  assert.equal(M.strongBy(666, 1000), false);
  assert.equal(M.strongBy(2, 3), false);
  const c = weighed(T, { signed: [400, 200, 67], unsigned: [303], own: 30, mine: true, final: true });
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, cycles: [signedRec(T, c, { state: "CERTIFIED" })] }), authorized);
  const m = V.dayMeterModel(S, O, T);
  const svg = M.meter(m);
  // 1 Dec: "Agreed · 84.5% of TDH" and nothing else in the centre
  assert.match(textOf(svg), /Agreed 69\.7% of TDH/);
  assert.ok(all(svg, ".m-lead").length >= 3);
  assert.match(svg.getAttribute("aria-label"), /more than 2\/3, so agreed/);
});

test("your share: your arc is labelled with its share, never 'seat'", () => {
  store.clear();
  const c = weighed(T, { signed: [500, 200], unsigned: [250], own: 50, mine: true });
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, cycles: [signedRec(T, c)] }), authorized);
  const v = V.today(S, actions());
  const svg = svgOf(v);
  // one total on the page, by the phrase the ring's centre and the lede
  // use (language round 6; rc.18: "of that TDH" pointed at nothing near
  // the ring); its TDH first, as the certificate's ring (10 Nov)
  // 1 Dec: the identity's arc by that name, never this computer's
  // ("Mac mini · signed" on a day the Mac didn't sign), its TDH and what it did
  assert.match(textOf(svg), /Your identity 50 TDH · signed/);
  assert.equal(all(svg, ".m-you").length, 1);
  assert.match(svg.getAttribute("aria-label"), /Your identity: 5\.0%, signed/);
  assert.doesNotMatch(words(v), /\bseat\b/i);
  // a sliver of an account still has a share in words
  assert.equal(M.share(0.0003), "under 0.1%");
  assert.equal(M.share(0.0027), "0.3%");
});

test("a phone's ring: the TDH on a line short enough for its hole, what it is of beside the share", () => {
  store.clear();
  const c = weighed(T, { signed: [500, 200], unsigned: [250], own: 50, mine: true });
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, cycles: [signedRec(T, c)] }), authorized);
  const lines = () => all(svgOf(V.today(S, actions())), "text").map(textOf);
  // 10 Nov: "349.8M of 457.8M counted TDH" ran into the arcs at 390
  // px; 1 Dec: an agreed day's centre is "Agreed" and its share of
  // TDH, short enough for the hole at every width
  for (const width of [360, 390, 1440]) {
    window.innerWidth = width;
    try {
      const t = lines();
      const at = t.indexOf("Agreed");
      assert.deepEqual(t.slice(at, at + 2), ["Agreed", "75.0% of TDH"], `${width}: ${t.join(" | ")}`);
      assert.ok(!t.some((x) => /counted TDH|750 of 1,000/.test(x)), String(width));
    } finally {
      window.innerWidth = 1440;
    }
  }
});

test("the account line under the ring breaks between its parts or after a comma, in even lines", () => {
  store.clear();
  const c = weighed(T, { signed: [500, 200], unsigned: [250], own: 50, mine: true });
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, cycles: [signedRec(T, c)] }), authorized);
  const line = all(V.today(S, actions()).main, "p.youline")[0];
  // 1 Dec: the identity's arc by that name, its TDH, what it did
  assert.deepEqual(all(line, "span.part").map(textOf), ["Your identity", "50 TDH", "signed"]);
  // set lines, never a "·" at a line's end (rc.18), the name in the
  // holder's blue
  const yl = all(line, "span.yl");
  assert.equal(yl.length, 2);
  // its name alone on the first line, its TDH and what it did on the second
  assert.equal(textOf(yl[0]), "Your identity");
  assert.equal(textOf(yl[1]), "50 TDH · signed");
  assert.equal(all(line, "span.yname").map(textOf).join(), "Your identity");
  // 10 Nov: "held back" alone on the last line at 360 px
  const CSS = readFileSync(new URL("../assets/app.css", import.meta.url), "utf8");
  assert.match(CSS, /\.youline \{[^}]*text-wrap: balance; \}/);
  assert.match(CSS, /\.youline \.part \{ white-space: nowrap; \}/);
});

test("before your first day: nothing of yours on that day's ring (B91)", () => {
  store.clear();
  const c = weighed(D1, { signed: [600, 300], unsigned: [100], final: true, ours: false });
  const S = state(status({ today: D1, now: D1 * DAY + 20 * 3600, cycles: [rec(D1, "CERTIFIED", { computed: true, cert: c })] }), { grants: [grant({ from: D1 + 1 })] });
  const m = V.dayMeterModel(S, O, D1);
  // B91: "PC authorized" on a day it had no part in read as if it were part of it
  assert.equal(m.you, null);
  const svg = M.meter(m);
  assert.equal(all(svg, ".m-from").length, 0);
  assert.equal(all(svg, ".m-you").length, 0);
  assert.doesNotMatch(textOf(svg), /Mac mini|from Mon 2 Nov/);
  // words the state gives stay under the ring, never on it
  const w = V.dayMeterModel(S, O, D1, { idle: "authorized" });
  assert.equal(w.you.off, true);
  assert.equal(all(M.meter(w), ".m-from").length, 0);
});

test("SPLIT: a second result's arcs in rose from the other end, and the meter says Split", () => {
  store.clear();
  // most signed root A; this validator and one other signed root B
  const a = weighed(T, { signed: [400, 300], unsigned: [150, 100, 20], own: 30, root: "0x" + "aa".repeat(32), ours: false });
  const b = weighed(T, { signed: [20], unsigned: [400, 300, 150, 100], own: 30, mine: true, root: "0x" + "bb".repeat(32) });
  a.flags = ["SPLIT"]; b.flags = ["SPLIT"];
  const r = signedRec(T, b, { state: "CERTIFIED" });
  r.other_roots = [a];
  r.cycle_root = b.cycle_root;
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, cycles: [r] }), authorized);
  const m = V.dayMeterModel(S, O, T);
  assert.equal(m.mode, "accounts");
  assert.equal(m.you.side, "other");
  const tot = M.meterTotals(m);
  assert.deepEqual(tot, { lead: 700, second: 50, w: 1000 });
  const svg = M.meter(m);
  // Agreed first, though a second result has signatures (language round 2);
  // 1 Dec: the second result is the page's small line, never the centre's
  assert.match(textOf(svg), /Agreed 70\.0% of TDH/);
  assert.doesNotMatch(textOf(svg), /two results/);
  assert.equal(all(svg, ".m-other").length, 1, "the other signer");
  assert.match(textOf(svg), /Your identity 3\.0% of TDH · signed another result/);
  // Striped, never red: signing another result isn't a fault (round 3).
  // 1 Dec: "striped arcs signed the other result" was jargon
  assert.equal(M.meterCaption(m), "Each arc is an identity, sized by its TDH. Past the 2/3 mark, the day is agreed.");
  // the agreed result stays green beside the other (language round 5)
  assert.ok(all(svg, ".m-lead").every((p) => p.getAttribute("fill") === "var(--holds)"), "the agreed arcs in green");
  assert.ok(all(svg, "path").every((p) => p.getAttribute("fill") !== "var(--fails)"), "no red arc");
  assert.equal(V.derive(S).state, "differs");
});

test("reported, unchecked: what peers send before the history, hatched and labelled as such (B41)", () => {
  store.clear();
  const S = state(status({ today: D1, history: "NONE", peers: 2, now: D1 * DAY + 20 * 3600 + 600, cycles: [rec(D1, "CLOSED", { waiting: "WAITING_HISTORY" })] }), { grants: [grant({ from: D1 + 1 })] });
  S.network.reported = [{ ...cert(D1, { final: true, acc: 1, signed: 1, flags: ["CAP_INACTIVE"] }), w: 1000, signed_weight: 1000, level: "STRONG", verified_here: false, reported_by: 2 }];
  const m = V.dayMeterModel(S, O, D1);
  assert.equal(m.mode, "total");
  assert.equal(m.reported, 2);
  const svg = M.meter(m);
  assert.ok(all(svg, ".m-reported").length >= 1, "hatched, never the green of a checked day");
  assert.equal(all(svg, ".m-lead").length, 0);
  // language round 6: what they report in the circle, who reports it in the caption
  assert.match(textOf(svg), /Sun 1 Nov Agreed 1 identity signed/);
  // language round 5: who says so first, in one plain clause
  // language round 6: who reports it in the caption, how many signed in the circle
  assert.match(M.meterCaption(m, "this computer"), /^Two validators this computer reached report it\. This computer checks it once it has the history\.$/);
  // Today: never "being signed" for a day peers report agreed
  const t = words(V.today(S, actions()));
  assert.doesNotMatch(t, /being signed/);
  // lean (docs/ui-words.md): the headline is this computer's state; day one is the ring's
  assert.match(t, /Getting ready to sign\./);
  assert.match(t, /Two validators this computer reached report it\. This computer checks it once it has the history\./);
  // the network's list of checked certificates is never mixed with it
  assert.deepEqual(V.netFacts(S).days, []);
});

// ---------------------------------------------------------------- the Network page (B46)
test("Network, connecting: why, the frame of the page, never an empty page", () => {
  store.clear();
  const S = state(status({ today: D1, history: "NONE", peers: 0, now: D1 * DAY + 20 * 3600, cycles: [rec(D1, "CLOSED", { waiting: "WAITING_HISTORY" })] }), { grants: [grant({ from: D1 + 1 })] });
  const v = P.network(S, actions());
  const t = words(v);
  assert.match(t, /^The network · Sun 1 Nov .*Connecting to the network\. Looking for other validators\./);
  for (const part of ["The last days", "The validators", "How this computer is connected", "No other validator connected yet"]) assert.ok(t.includes(part), part);
  assert.doesNotMatch(t, /0 of 1/, "language round 4: no bare count beside the words");
  // B96: no ring and no figures while nothing is known of the day
  assert.equal(all(v.main, "svg.shield").length, 0);
  assert.equal(all(v.main, ".sizecard").length, 0);
});

test("Network, reported only: the day as peers report it, marked until checked here", () => {
  store.clear();
  const S = state(status({ today: D1, history: "NONE", peers: 2, now: D1 * DAY + 20 * 3600 + 600, cycles: [rec(D1, "CLOSED", { waiting: "WAITING_HISTORY" })] }), { grants: [grant({ from: D1 + 1 })] });
  S.network.reported = [{ ...cert(D1, { final: true, acc: 1, signed: 1 }), w: 1000, signed_weight: 1000, level: "STRONG", verified_here: false, reported_by: 2 }];
  const v = P.network(S, actions());
  const t = words(v);
  // language round 5: who says it first, then what
  // language round 6: the state in 8 words, who says it in the lede
  assert.match(t, /Day one is agreed, as reported\. 2 validators this computer reached say so\. This computer checks it itself once it has the network's history\./);
  // language round 4: one account deciding a day, said as Today says it,
  // once; language round 6: behind the ring's How? ("one whale decides")
  assert.match(t, /Who signed it 2 validators this computer reached say 1 identity signed day one\. Until six identities take part, one large identity can outweigh the rest\./);
  assert.equal((t.match(/one large identity can outweigh the rest/g) || []).length, 1, "said once");
  assert.doesNotMatch(t, /Reported by 2 validators this computer reached\./, "said by the lede and the ring");
  const rows = all(all(v.main, "table.daystable")[0], "tr").slice(1);
  assert.equal(rows.length, 1);
  assert.ok(rows[0].classList.contains("reported"), "muted until checked");
  assert.match(textOf(rows[0]), /The network's first day, Sun 1 Nov Reported 1 identity Agreed 100%/);
  assert.match(t, /1 identity Signed Sun 1 Nov, as 2 validators report/);
  assert.doesNotMatch(t, /being signed/);
});

test("Network, checked, one account: the day, its figures and your day to come", () => {
  store.clear();
  const c = { ...weighed(D1, { signed: [1000], unsigned: [], final: true, flags: ["CAP_INACTIVE"], ours: false }), roster_accounts: 1 };
  const S = state(status({ today: D1, now: D1 * DAY + 20 * 3600 + 600, cycles: [rec(D1, "NOT_SIGNED", { computed: true, cert: c, keys: [outcome({ outcome: "NOT_SIGNED", reason: "NOT_GRANTED" })] })] }), { grants: [grant({ from: D1 + 1 })], recent: [c] });
  const v = P.network(S, actions());
  const t = words(v);
  assert.match(t, /Day one is agreed\. 1 identity signed day one\./);
  // language round 6: what few accounts mean, behind the ring's How?
  assert.match(t, /Who signed it Until six identities take part, one large identity can outweigh the rest\./);
  // B96: the day's size, its accounts on the roster
  assert.match(t, /TDH taking part 1,000 TDH 1 identity · 5 validators Signed 1,000 TDH 100% 1 of 1 identity 2\/3 needed 667 TDH Passed/);
  assert.equal((t.match(/one large identity can outweigh the rest/g) || []).length, 1, "said once");
  assert.doesNotMatch(t, /all of the day's weight|could hold more/);
  assert.ok(all(v.main, "a").some((a) => a.getAttribute("href") === `/certificate/${D1}`));
});

test("Network, checked, many accounts: rows link to each day, the cap and places by the rule of five", () => {
  store.clear();
  const days = [T - 2, T - 1, T].map((d, i) => weighed(d, { signed: [300, 200, 150, 100], unsigned: [100, 70 - i * 10, 50 + i * 10], own: 30, mine: true, final: d < T }));
  const recs = days.map((c) => signedRec(c.cycle_day, c, { state: c.cycle_day < T ? "CERTIFIED" : "SIGNED" }));
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 15 * 3600, cycles: recs.slice().reverse() }), { ...authorized, recent: days.slice().reverse() });
  Object.assign(S.network, { continents: [["NorthAmerica", 6], ["EUROPE", 5], ["ASIA", 1]], places: [["Home", 7], ["Rack", 2], ["Office", 3]] });
  const v = P.network(S, actions());
  const t = words(v);
  // language round 3: the date, as Today's headline has it
  assert.match(t, new RegExp(`${L.dayDate(T)} is agreed\\.`));
  const rows = all(all(v.main, "table.daystable")[0], "tr").slice(1);
  assert.equal(rows.length, 6, "today back to day one");
  assert.ok(all(rows[0], "a")[0].getAttribute("href").endsWith(`/certificate/${T}`));
  // B96: without the members' reports the page draws no places, and never
  // the squares asked about ("what are these circles")
  assert.doesNotMatch(t, /Where they run|Validators by location|Others 1|Home 7/);
});

test("the shared card draws your arc as any other, so a picture never names your identity", () => {
  store.clear();
  const c = weighed(T, { signed: [500, 200], unsigned: [250], own: 50, mine: true, final: true });
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [signedRec(T, c, { state: "CERTIFIED" })] }), authorized);
  const v = V.card(S, actions(), T);
  const svg = svgOf(v);
  assert.equal(all(svg, ".m-you").length, 0);
  assert.equal(all(svg, ".m-from").length, 0);
  assert.equal(all(svg, ".m-lead").length, 3, "yours among the signers, unmarked");
  assert.doesNotMatch(textOf(v.main), /at the top/);
});

// ---------------------------------------------------------------- Today's plain words and timeline (B58)
test("Today: one headline, the figures and the rule, and a timeline in time order", () => {
  store.clear();
  const c = { ...weighed(T, { signed: [400, 200, 67], unsigned: [303], own: 30, mine: true, final: true }), strong_unix: T * DAY + 2 * 3600 + 300 };
  const r = rec(T, "CERTIFIED", { computed: true, keys: [{ ...outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 1800 }), signed_unix: T * DAY + 720 }], cert: c });
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [r] }), authorized);
  const v = V.today(S, actions());
  assert.equal(textOf(all(v.main, "h1")[0]), "Fri 6 Nov is agreed.");
  // 1 Dec: one count, identities, as the certificate says it
  assert.equal(textOf(all(v.main, "p.lede")[0]), "Of the 4 identities your validator sees, 4 signed it.");
  // and the holder's part in one line, the identity and this computer apart
  assert.equal(textOf(all(v.main, "p.yourpart")[0]), "This computer signed it for your identity.");
  // lean: the date is the headline's (docs/ui-words.md); 1 Dec: one
  // time state in the tag, the certificate's own (views.js dayTime)
  assert.match(textOf(all(v.main, ".eyebrow")[0]), /^Today Final$/);
  // in the open once (lean: the 2/3 rule is the ring's mark and its How?)
  const folded = all(v.main, "details").map(textOf).join(" ");
  // the ring's own line says what its share is of (B91), so outside it
  // (the line under the ring on a phone is the arc's own label, part of the ring)
  const ring = [...Array.from(all(v.main, "svg")).filter((x) => /meter/.test(x.getAttribute("class") || "")), ...all(v.main, "p.youline")].map(textOf).join(" ");
  // 1 Dec: no "counted TDH" on the page, open or folded
  assert.equal((words(v).match(/counted TDH/g) || []).length, 0, words(v));
  assert.ok(folded.length && ring.length);
  // lean (docs/ui-words.md): nothing to do, then the one button; no timeline, no card, no count
  assert.equal(all(v.main, "ol.timeline").length, 0);
  assert.match(textOf(all(v.main, ".hbody")[0]), /^Nothing to do\./);
  assert.deepEqual(all(all(v.main, ".hbody")[0], "a").map(textOf), ["See the certificate"]);
  assert.doesNotMatch(words(v), /Save today's card|your \w+ certificate|You're in it/);
  // a day missed (language round 6, lean): B35's "never a fault" first, no timeline, the week's rule behind How?
  const m = { ...c, strong_unix: null, own_weight: 30, own_signed: 0, signer_weights: [400, 200, 67], signing_accounts: 3, signed_weight: 667 };
  const missed = rec(T, "CERTIFIED", { computed: true, not_signed: "OFFLINE", keys: [outcome({ outcome: "NOT_SIGNED", reason: "OFFLINE" })], cert: m });
  const S2 = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, now: T * DAY + 20 * 3600, cycles: [missed] }), authorized);
  const v2 = V.today(S2, actions());
  assert.equal(all(v2.main, "ol.timeline").length, 0);
  assert.equal(textOf(all(v2.main, "p.lede")[0]), "It was off or asleep 00:00 to 19:00 UTC. Being offline is never a fault.");
  assert.match(textOf(all(all(v2.main, ".hbody")[0], "details.how")[0]), /^Missed days If no key of yours signs for 7 days in a row/);
});
