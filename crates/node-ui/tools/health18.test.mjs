// rc.18, from History's "The last days": "accounts, validators
// and TDH signing are important network health stats, should have a
// high-level position not hidden in history". The Network page leads with
// them: a row of tiles under its headline (on a phone above the lede, one
// row each), each a number with what it is out of beside it, one line
// against the day before and a line of the last 14 days, and the 6529
// chain today. Review round 1: short titles, "so far" until the day is
// final, "the day before" for a day that isn't today, a day only reported
// said so, no comparison beside a figure the day lacks, and the open day's
// point hollow.
//
//   node --test crates/node-ui/tools/health18.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, cert, rec, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const L = await import("../assets/lib.js");
const H = await import("../assets/health.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const css = readFileSync(join(HERE, "..", "assets", "app.css"), "utf8");
const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;

// Each day's certificate, as the node holds it: a network growing by two
// accounts and three keys a day, 80 to 82% of the counted TDH signing, and
// the lead day 76% (o.acc, o.tdh, o.w, o.oldKeys change the lead day's).
function certOf(d, lead, o) {
  const n = d - D1;
  const c = cert(d, { acc: d === lead && o.acc != null ? o.acc : 5 + n * 2, keys: 8 + n * 3, signed: 6 + n * 3, sw: d === lead ? (o.tdh ?? 76) : 80 + (n % 3), final: !(d === lead && o.open) });
  const out = { ...c, roster_accounts: 6 + n * 2 };
  if (d === lead && o.w === 0) Object.assign(out, { w: 0, signed_weight: 0 });
  if (d === lead && o.oldKeys) Object.assign(out, { key_count: 0, signed_keys: 0 });
  return out;
}
// The 6529 chain: 58,453 blocks in 59,951 slots, its final block 9
// minutes behind its newest.
const chainAt = (now, lag = 540) => ({ state: "live", reason: null, head: { height: 58452, slot: 59950, time: now * 1000, root: "0x" + "ab".repeat(32) }, finalized: { height: 58436, slot: 59933, time: (now - lag) * 1000, root: "0x" + "cd".repeat(32), epoch: 7491 }, slot_ms: 30000, epoch_slots: 8, final_after_ms: 600000 });
// o.hour: the time of day (20:00, or 15:00 while open); o.today: the day
// this computer is on, o.lead the day it shows (a joiner's older day, with
// its members); o.gone: days it holds nothing of; o.reported: the lead day
// only from other validators' reports.
function scene(o = {}) {
  const lead = o.lead ?? o.today ?? T;
  const today = o.today ?? lead;
  const days = (o.days ?? Array.from({ length: lead - D1 + 1 }, (_, i) => D1 + i)).filter((d) => !(o.gone || []).includes(d));
  const now = today * DAY + (o.hour ?? (o.open ? 15 : 20)) * 3600;
  const certs = new Map(days.map((d) => [d, certOf(d, lead, o)]));
  const held = o.reported ? days.filter((d) => d !== lead) : days;
  const st = status({ today, now, cycles: [rec(today, today === lead && certs.has(today) && !o.reported ? (o.open ? "SIGNED" : "CERTIFIED") : "OPEN", { computed: today === lead && certs.has(today) && !o.reported, cert: today === lead && !o.reported ? certs.get(today) || null : null })] });
  const S = state(st, { cycles: held.map((d) => rec(d, "CERTIFIED", { computed: true, cert: certs.get(d) })) });
  S.network = { ...S.network, cycle_day: today, recent: [], history_held: true };
  if (o.reported) S.network.reported = [{ ...certs.get(lead), verified_here: false, reported_by: 2 }];
  if (o.members) S.network.members = { cycle_day: lead, w: 100, signers_from: D1, accounts: [{ wallet: ACCOUNT, tdh: 100, weight: 100, own: true, machines: [{ key_id: "0x" + "9f3a2c71".repeat(8), code: "9f3a2c71", weight: 100, own: true, today: "SIGNED", signed_unix: lead * DAY + 600, first_signed_day: D1, last_signed_day: lead, signed_7: 7, signed_30: 13, link: null, report: null }] }] };
  S.chain = o.chain === undefined ? chainAt(now) : o.chain;
  return S;
}
const block = (S) => all(P.network(S, actions()).main, "section.health")[0];
const tile = (S, cls) => all(block(S), `div.${cls}`)[0];

test("the tiles' figures are the lead day's certificate: accounts, validators and the counted TDH that signed", () => {
  store.clear();
  const S = scene();
  // day 14: 31 of 32 identities, 45 of 47 keys, 76 of 100; short titles
  assert.equal(textOf(tile(S, "hacc")), "Identities 31 of 32 signed Up from 29 yesterday");
  assert.equal(textOf(tile(S, "hkey")), "Validators 45 of 47 signed Up from 42 yesterday");
  assert.equal(textOf(tile(S, "htdh")), "TDH signed 76.0% Down from 80.0% yesterday");
  // the number is the headline; what it is out of beside it
  assert.equal(textOf(all(all(tile(S, "hacc"), "div.hnum")[0], "span.num")[0]), "31");
  assert.equal(textOf(all(tile(S, "hacc"), "span.hqual")[0]), "of 32 signed");
  // "from 28" kept on one line
  assert.match(all(tile(S, "hacc"), "p.hline1")[0].childNodes[0].data, /^Up from\u00a029/);
  // each with a line of the last 14 days, the TDH's with its 2/3 line
  for (const c of ["hacc", "hkey", "htdh"]) assert.equal(all(tile(S, c), "svg.hspark").length, 1, c);
  assert.equal(all(all(tile(S, "htdh"), "svg.hspark")[0], "line.hmark").length, 1);
  assert.equal(all(all(tile(S, "hacc"), "svg.hspark")[0], "line.hmark").length, 0);
  assert.equal(textOf(all(block(S), "p.cap")[0]), "The lines run from day one to today. The dashed line is 2/3 of the counted TDH.");
  // the model: 14 days, oldest first
  const M = H.healthModel(new Map(V.netFacts(S).days.map((c) => [c.cycle_day, c])), new Map(), T, D1, T, null, false);
  assert.deepEqual(M.days.map((d) => d.day), Array.from({ length: 14 }, (_, i) => D1 + i));
  assert.deepEqual([M.last.accounts, M.last.ofAccounts, M.last.keys, M.last.ofKeys, M.last.tdh], [31, 32, 45, 47, 0.76]);
});

test("the day's figures say so far until the day is final, and only then compare up or down", () => {
  store.clear();
  const open = scene({ open: true });
  assert.equal(textOf(tile(open, "hacc")), "Identities 31 of 32 signed so far 29 yesterday");
  assert.equal(textOf(tile(open, "htdh")), "TDH signed 76.0% so far 80.0% yesterday");
  assert.doesNotMatch(textOf(block(open)), /Up from|Down from/, "no trend from a day half signed");
  // its last point hollow, a figure that will still grow
  assert.equal(all(all(tile(open, "hacc"), "svg.hspark")[0], "path.hdot.hole").length, 1);
  // signing closed at 19:00, the day final at 19:30: so far until then,
  // as the day's TDH card says it isn't final yet
  const closing = scene({ open: true, hour: 19.25 });
  assert.match(textOf(tile(closing, "hacc")), /so far/);
  assert.match(textOf(all(P.network(closing, actions()).main, "section.tdhcard")[0]), /Final at 19:30 UTC/);
  const closed = scene();
  assert.doesNotMatch(textOf(block(closed)), /so far/);
  assert.equal(all(all(tile(closed, "hacc"), "svg.hspark")[0], "path.hdot.hole").length, 0);
});

test("the line against the day before: up, down, the same; the first day; no figure for it", () => {
  store.clear();
  const M = { open: false, lead: T, today: T };
  assert.equal(H.tileLine(31, [29], M, String), "Up from\u00a029 yesterday");
  assert.equal(H.tileLine(0.76, [0.8], M, (x) => `${(x * 100).toFixed(1)}%`), "Down from\u00a080.0% yesterday");
  assert.equal(H.tileLine(29, [29], M, String), "Same as yesterday");
  assert.equal(H.tileLine(29, null, M, String), "First day");
  assert.equal(H.tileLine(29, "gap", M, String), "No figure for yesterday");
  assert.equal(H.tileLine(29, [null], M, String), "No figure for yesterday");
  assert.equal(H.tileLine(31, [29], { ...M, open: true }, String), "29 yesterday");
  assert.equal(H.tileQual("of 32 signed", { open: true }), "of 32 signed so far");
  assert.equal(H.tileQual(null, { open: false }), null);
  // on the page, a figure the same as the day before's says so
  assert.equal(textOf(tile(scene({ acc: 29 }), "hacc")), "Identities 29 of 32 signed Same as yesterday");
});

// Review round 1: a joiner showing an older day compared it with "yesterday".
test("a day that isn't today compares with the day before, never yesterday", () => {
  store.clear();
  // this computer is on day 19; its members are day 14's
  const S = scene({ today: T + 5, lead: T, members: true });
  assert.equal(all(P.network(S, actions()).main, "div.acct, li.acard").length > 0, true);
  assert.equal(textOf(tile(S, "hacc")), "Identities 31 of 32 signed Up from 29 the day before");
  assert.doesNotMatch(textOf(block(S)), /yesterday|so far|today/);
  assert.equal(textOf(all(block(S), "p.cap")[0]), `The lines run from day one to ${L.dayDate(T)}. The dashed line is 2/3 of the counted TDH.`);
  assert.equal(H.tileLine(31, "gap", { open: false, lead: T, today: T + 5 }, String), "No figure for the day before");
});

test("a day known only from other validators' reports says so on each tile", () => {
  store.clear();
  const S = scene({ reported: true });
  assert.equal(textOf(tile(S, "hacc")), "Identities 31 of 32 signed Up from 29 yesterday · as other validators report");
  assert.equal(textOf(tile(S, "hkey")), "Validators 45 of 47 signed Up from 42 yesterday · as other validators report");
});

test("a figure the day doesn't have: a dash, and nothing beside it", () => {
  store.clear();
  // W of 0: no share
  assert.equal(textOf(tile(scene({ w: 0 }), "htdh")), "TDH signed –");
  // keys from a build before they were counted
  assert.equal(textOf(tile(scene({ oldKeys: true }), "hkey")), "Validators –");
  // and the day after one of those compares with nothing
  assert.equal(H.tileLine(45, [null], { open: false, lead: T, today: T }, String), "No figure for yesterday");
});

test("on day one: the first day, a single point, no line to explain", () => {
  store.clear();
  const S = scene({ today: D1 });
  assert.equal(textOf(tile(S, "hacc")), "Identities 5 of 6 signed First day");
  assert.equal(textOf(tile(S, "htdh")), "TDH signed 76.0% First day");
  assert.equal(all(all(tile(S, "hacc"), "svg.hspark")[0], "path.hline").length, 0);
  assert.equal(all(all(tile(S, "hacc"), "svg.hspark")[0], "path.hdot").length, 1);
  assert.equal(all(block(S), "p.cap").length, 0);
  // day two: up from day one
  assert.equal(textOf(tile(scene({ today: D1 + 1 }), "hacc")), "Identities 7 of 8 signed Up from 5 yesterday");
});

test("a joiner: a gap for each day this computer holds nothing of, said once", () => {
  store.clear();
  // joined on day 7, and off on day 11
  const gone = [0, 1, 2, 3, 4, 5, 10].map((n) => D1 + n);
  const S = scene({ gone });
  const spark = all(tile(S, "hacc"), "svg.hspark")[0];
  // days 7 to 10 and 12 to 14: two lines, the last day a dot
  assert.equal(all(spark, "path.hline").length, 2);
  assert.match(textOf(all(block(S), "p.cap")[0]), /^The lines run from day one to today\. A gap is a day this \w+ doesn't have\. The dashed line is 2\/3 of the counted TDH\.$/);
  // yesterday not held: said, never compared with something else
  const noYesterday = scene({ gone: [...gone, T - 1] });
  assert.equal(textOf(tile(noYesterday, "hacc")), "Identities 31 of 32 signed No figure for yesterday");
  // a day standing alone between two gaps is a dot
  const lone = scene({ gone: [T - 2, T - 4] });
  assert.equal(all(all(tile(lone, "hacc"), "svg.hspark")[0], "path.hdot.lone").length, 1);
});

test("the 6529 chain tile: today only, the share of its slots with a block and its final block's lag, no line of days", () => {
  store.clear();
  const S = scene();
  const c = tile(S, "hchain");
  // as the Chain page says it
  assert.equal(textOf(c), "6529 chain 97.5% Slots with a block Final block 9 min behind");
  assert.equal(all(c, "svg").length, 0, "no line of days: the chain's view holds today only");
  assert.doesNotMatch(textOf(c), /yesterday/);
  // further behind than usual: said with the usual
  assert.equal(textOf(all(tile(scene({ chain: chainAt(T * DAY + 20 * 3600, 1800) }), "hchain"), "p.hline2")[0]), "Final block 30 min behind, usually 10");
  // not live: what it is doing, in words
  const catching = scene({ chain: { ...chainAt(T * DAY + 20 * 3600), state: "catching_up" } });
  assert.match(textOf(tile(catching, "hchain")), /^6529 chain 97\.5% Catching up$/);
  // no chain on this computer: three tiles
  const none = scene({ chain: null });
  assert.equal(all(block(none), "div.hchain").length, 0);
  assert.equal(block(none).getAttribute("class"), "card health mt24 three");
  assert.equal(all(block(none), "div.htile").length, 3);
  // the share: blocks over slots since the chain started; the lag, the
  // newest block's time less the final one's
  assert.equal(H.chainToday(chainAt(1000)).share, 58453 / 59951);
  assert.equal(H.chainToday(chainAt(1000)).lag, 540000);
  assert.equal(H.chainToday(null), null);
});

test("no tiles before this computer holds a figure of the lead day", () => {
  store.clear();
  const S = scene({ days: [] });
  assert.equal(all(P.network(S, actions()).main, "section.health").length, 0);
  assert.equal(H.healthBlock(null), null);
});

// Review round 1: the lede repeated the tiles' figures beside them.
test("with the tiles, the lede says only what they don't", () => {
  store.clear();
  const lede = (S) => all(P.network(S, actions()).main, "p.lede").map(textOf)[0] || null;
  // without members the headline says the state, and the lede that only
  // counted who signed goes
  assert.equal(lede(scene()), null);
  assert.equal(lede(scene({ open: true })), null);
  assert.match(textOf(all(P.network(scene(), actions()).main, "h1")[0]), /is agreed\.$/);
  // with members: the headline is the network's size, the lede whether
  // the day is agreed
  assert.equal(lede(scene({ members: true })), "Today is agreed.");
  assert.equal(lede(scene({ members: true, open: true, tdh: 60 })), "Not agreed yet. A day is agreed above 2/3.");
  // no tiles: the lede as before
  assert.match(lede(scene({ days: [] })) || "", /^(?!Today is agreed)/);
});

test("where the tiles sit: under the headline, on a phone above the lede, one row each; The last days stays lower down", () => {
  store.clear();
  const main = P.network(scene(), actions()).main;
  const head = all(main, "div.nethead")[0];
  // the headline and lede, the tiles, then tomorrow's line at every width
  // (review round 2: between the lede and the tiles it belonged to neither)
  assert.deepEqual([...head.childNodes].map((n) => n.getAttribute("class")), ["pagehead", "card health mt24", "small mt16 tomorrowline"]);
  // the phone's order: eyebrow, headline, tiles, lede
  assert.match(css, /\.nethead > \.pagehead, \.nethead > \.pagehead > div \{ display: contents; \}/);
  assert.match(css, /\.nethead h1 \{ order: 2; \}\n\s*\.nethead \.health \{ order: 3;[^}]*\}\n\s*\.nethead \.lede \{ order: 4;/);
  // a phone: one row a tile, its line of days at the right
  assert.match(css, /\.htiles, \.health\.three \.htiles \{ grid-template-columns: minmax\(0, 1fr\); \}/);
  assert.match(css, /grid-template-areas: "label spark" "num spark" "line line";/);
  // a wide screen: tiles of one width, their rules in the gaps
  assert.match(css, /\.htiles \{ display: grid; grid-template-columns: repeat\(4, minmax\(0, 1fr\)\); column-gap: 48px; \}/);
  assert.match(css, /\.htile \+ \.htile::before \{ content: ""; position: absolute; left: -24px;/);
  // figures a holder scans: counted apart from the page's words
  assert.equal(all(main, "div.htiles")[0].getAttribute("data-words"), "data");
  // the days in detail, in the fold
  assert.ok(all(main, "h3.foldhead").some((x) => textOf(x) === "The last days"));
});

test("the occupied-slot figure includes the first block and distinguishes a missing head", () => {
  store.clear();
  const first = { ...chainAt(1000), head: { height: 0, slot: 0, time: 1000000 }, finalized: null };
  assert.equal(H.chainToday(first).share, 1);
  assert.match(textOf(tile(scene({ chain: first }), "hchain")), /^6529 chain 100% Slots with a block$/);
  assert.equal(H.chainToday({ ...first, head: null }).share, null);
  assert.equal(H.chainToday({ ...first, head: { ...first.head, slot: 3, height: 1 } }).share, 2 / 4);
  for (const head of [{ slot: null, height: 0 }, { slot: -1, height: 0 }, { slot: 1, height: null },
    { slot: 1 }, { slot: "0", height: 0 }, { slot: 1.5, height: 0 }]) {
    assert.equal(H.chainToday({ ...first, head }).share, null);
  }
});
