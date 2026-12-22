// rc.18, on History's list: "LLM-slop, out of order and why is
// pick my country in the middle of this". The days newest first in one
// order, the older ones opening in place under "N more"; no line over the
// list saying what it holds; the country notice out of it; each row short,
// in columns (the day, this computer, the network); and a strip of the
// last 30 days above it, one bar a day, with its legend and a text
// equivalent.
//
//   node --test crates/node-ui/tools/history18.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");

const CSS = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "assets", "app.css"), "utf8");
const D1 = V.MAINNET_FIRST_DAY;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const signedIn = (day, o = {}) => rec(day, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 900 })], cert: cert(day, { final: true, acc: o.acc ?? 5, signed: 5 }) });
const notSigned = (day, reason) => rec(day, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason })], cert: cert(day, { final: true, ours: false }) });

// 40 days of a network: today open, every day before it signed but two
// off, one held back; the key counts from day one.
function longRecord(o = {}) {
  const T = D1 + 40;
  const cycles = [rec(T, "OPEN")];
  for (let d = T - 1; d >= D1 + 1; d--) cycles.push(d === T - 6 || d === T - 20 ? notSigned(d, "WINDOW_CLOSED") : d === T - 12 ? notSigned(d, "DUAL_RUN_MISMATCH") : signedIn(d, { acc: 100 + d - D1 }));
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: cycles.slice(0, 8), alerts: o.alerts || [] });
  st.keys[0].first_signed_day = D1 + 1;
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })], cycles });
  if (o.alerts) S.alerts = o.alerts;
  return { S, T };
}
const rowDates = (v) => all(all(v.main, "#evdays")[0], "li").map((li) => textOf(all(li, ".ddate")[0]));

test("History's days: newest first in one order, a week in view, the older ones in place under N more", () => {
  store.clear();
  const { S, T } = longRecord();
  const v = P.history(S, actions());
  const dates = rowDates(v);
  assert.equal(dates.length, 7, "a week in view");
  assert.deepEqual(dates, [1, 2, 3, 4, 5, 6, 7].map((k) => L.dayDate(T - k)), "newest first, unbroken");
  // the control is last in the card, after the list
  const card = all(v.main, "#evdays")[0].parentNode;
  const kids = card.children;
  const more = all(v.main, "#evmore")[0];
  assert.equal(kids[kids.length - 1], more, "N more is the card's last line");
  assert.match(textOf(more), /^\d+ more$/);
  assert.equal(more.getAttribute("aria-expanded"), "false");
  assert.equal(more.getAttribute("aria-controls"), "evdays");
  more.click();
  const open = P.history(S, actions());
  const all30 = rowDates(open);
  // the older rows join the same list, after the week, still newest first:
  // the 29 days before today, then the first certificate and the
  // authorization, each on its own day
  const back = Array.from({ length: 29 }, (_, i) => L.dayDate(T - 1 - i));
  assert.deepEqual(all30, [...back, L.dayDate(D1 + 1), L.dayDate(D1)]);
  assert.match(words(open), new RegExp(`${L.dayDate(D1 + 1)} Signed and counted Your first certificate\\. Network: `));
  // review, rc.18: an event is one short line, the rest in its fold
  assert.match(words(open), new RegExp(`${L.dayDate(D1)} Your wallet authorized key \\w+ It signs for your identity from this day\\. Its first signature came on ${L.dayDate(D1 + 1)}`));
  const auth = all(all(open.main, "#evdays")[0], "details.devfold").find((d) => /authorized key/.test(textOf(d)));
  assert.ok(auth && !auth.open, "the detail is one tap away");
  assert.match(textOf(all(auth, "summary")[0]), new RegExp(`^${L.dayDate(D1)} Your wallet authorized key [0-9a-f]{8}$`));
  assert.doesNotMatch(words(open), /authorization #1/);
  const ks = all(open.main, "#evdays")[0].parentNode.children;
  assert.equal(textOf(ks[ks.length - 1]), "Show fewer", "the control stays last");
});

test("History: no line over the list says what it holds, and the country notice is never in it", () => {
  store.clear();
  const loc = { id: "LOCATION", level: "AL4", code: "LOCATION", cycle_day: null, message: "location lookup failed", raised_unix: (D1 + 36) * DAY, acknowledged: false, needs_you: false };
  const { S } = longRecord({ alerts: [loc] });
  const t = words(P.history(S, actions()));
  assert.doesNotMatch(t, /The last 7 days|the days this \w+ missed|your first ones/);
  assert.doesNotMatch(t, /couldn't find its country|Pick your country/);
  assert.ok(!all(P.history(S, actions()).main, "a").some((a) => /privacy/.test(a.getAttribute("href") || "")));
  // it isn't an alert of the page either
  assert.doesNotMatch(t, /\d+ alerts?\./);
});

test("History's rows: the day, this computer, the network, the shared words once as column labels", () => {
  store.clear();
  const { S, T } = longRecord();
  const v = P.history(S, actions());
  const head = all(v.main, ".dhead")[0];
  assert.equal(textOf(head), "Day This computer Network");
  assert.equal(head.getAttribute("aria-hidden"), "true");
  const t = words(v);
  // the old rows' words once per row: gone
  assert.doesNotMatch(t, /counted for your identity|accounts signed\./);
  assert.match(t, new RegExp(`${L.dayDate(T - 1)} Signed and counted Network: Agreed, 139 identities`));
  // a day off and a held-back day say so in the row, why on its second line
  assert.match(t, new RegExp(`${L.dayDate(T - 6)} Not signed The signing time ended without its signature\\. Network: Agreed, 4 identities`));
  S.historyAll = true;
  assert.match(words(P.history(S, actions())), new RegExp(`${L.dayDate(T - 12)} Held back Its two TDH programs disagreed\\. Network: Agreed, 4 identities`));
  // each row opens its certificate; rows of data (docs/ui-words.md)
  const row = all(v.main, "a.drow")[0];
  assert.equal(row.getAttribute("href"), `/certificate/${T - 1}`);
  assert.equal(row.parentNode.getAttribute("data-words"), "data");
});

test("History's strip: the last 30 days, one bar a day, a legend with counts and a text equivalent", () => {
  store.clear();
  const { S, T } = longRecord();
  const v = P.history(S, actions());
  const bars = all(v.main, ".dbars")[0];
  const cells = all(bars, ".dmark");
  assert.equal(cells.length, 30);
  assert.equal(cells[29].getAttribute("title"), `${L.dayDate(T)}: not yet`);
  assert.ok(cells[29].classList.contains("today"));
  assert.equal(cells[23].getAttribute("title"), `${L.dayDate(T - 6)}: not signed`);
  assert.equal(cells[17].getAttribute("title"), `${L.dayDate(T - 12)}: held back`);
  assert.equal(bars.getAttribute("role"), "img");
  assert.equal(bars.getAttribute("aria-label"), `30 days, oldest first: 26 signed and counted, 1 held back (${L.dayDate(T - 12)}), 2 not signed (${L.dayDate(T - 20)}, ${L.dayDate(T - 6)}), today not yet.`);
  assert.match(textOf(all(v.main, ".dlegend")[0]), /^26 signed and counted 1 held back 2 not signed not yet$/);
  assert.match(words(v), /What happened Last 30 days/);
  assert.match(words(v), /A day not signed is never a fault\./);
  // the strip comes before the rows
  const t = words(v);
  assert.ok(t.indexOf("signed and counted") < t.indexOf("Day This computer Network"));
});

test("History's strip starts at the first day the key could sign, and a young network's is short", () => {
  store.clear();
  const T = D1 + 4;
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "OPEN"), signedIn(T - 1), signedIn(T - 2)] });
  const v = P.history(state(st, { grants: [grant({ from: D1 + 2, state: "EFFECTIVE" })] }), actions());
  const cells = all(all(v.main, ".dbars")[0], ".dmark");
  assert.equal(cells.length, 3);
  assert.equal(cells[0].getAttribute("title"), `${L.dayDate(T - 2)}: signed and counted`);
  // its ticks say from when, in one line under a short strip (review,
  // rc.18: "Mon 2 Nov Today" ran together); "Last 30 days" only over 30
  assert.equal(textOf(all(v.main, ".dticks")[0]), `Since ${L.dayDate(T - 2)}`);
  assert.ok(!all(v.main, ".dstrip")[0].classList.contains("full"));
  assert.doesNotMatch(words(v), /Last \d+ days?/);
  assert.doesNotMatch(words(v), /before this key counted/);
});

test("History: another result, signed not counted, and not final yet each have their own mark and words", () => {
  store.clear();
  const T = D1 + 6;
  // this computer's result has 1 identity; the most-signed one, 5 (Today's "Agreed on a result this computer didn't sign")
  const other = rec(T - 1, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: (T - 1) * DAY + 900 })], cert: cert(T - 1, { final: true, acc: 1, sw: 5, level: "WEAK" }) });
  other.other_roots = [cert(T - 1, { final: true, acc: 5, sw: 75, root: "0x" + "5e".repeat(32), ours: false })];
  const pending = rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", published: T * DAY + 900 })], cert: cert(T, { acc: 3 }) });
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 10 * 3600, cycles: [pending, other, signedIn(T - 2)] });
  st.keys[0].first_signed_day = T - 2;
  const v = P.history(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions());
  const t = words(v);
  assert.match(t, new RegExp(`${L.dayDate(T)} Signed Network: Final at 19:30 UTC`));
  assert.match(t, new RegExp(`${L.dayDate(T - 1)} Signed another result Network: Agreed, 5 identities 2 results`));
  assert.match(t, new RegExp(`${L.dayDate(T - 2)} Signed and counted Your first certificate\\. Network: Agreed, 5 identities`));
  const kinds = all(all(v.main, ".dbars")[0], ".dmark").map((c) => c.getAttribute("class"));
  assert.deepEqual(kinds, ["dmark counted", "dmark other", "dmark pending today"]);
  // the day's SPLIT alert is the row's "2 results", said once
  const split = { id: "SPLIT", code: "SPLIT", level: "AL1", cycle_day: T - 1, message: "x", raised_unix: T * DAY, acknowledged: false };
  const S2 = state({ ...st, alerts: [split] }, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  S2.alerts = [split];
  assert.doesNotMatch(words(P.history(S2, actions())), /Validators signed more than one result/);
});

test("History: an alert that needs the holder leads the card, above the strip and the days", () => {
  store.clear();
  const { S } = longRecord();
  const tor = { id: "TOR", code: "TOR_BLOCKED", level: "AL1", cycle_day: null, message: "", raised_unix: S.status.now_unix - 9 * DAY, acknowledged: false, needs_you: true };
  S.alerts = [tor];
  S.status.alerts = [tor];
  const v = P.history(S, actions());
  const t = words(v);
  assert.ok(t.indexOf("Tor is blocked on this network") < t.indexOf("signed and counted"));
  assert.ok(t.indexOf("Tor is blocked on this network") < t.indexOf("Day This computer Network"));
  // a nine-day-old alert that needs the holder is never folded away
  assert.ok(!all(v.main, "#evdays li").some((li) => /Tor is blocked/.test(textOf(li))));
});

test("History: an exclusion already seen is said by its days' rows, never a second line on the same day", () => {
  store.clear();
  const { S, T } = longRecord();
  const ex = { id: "KEY_EXCLUDED:x", code: "KEY_EXCLUDED", level: "AL1", cycle_day: T - 3, message: "x", raised_unix: (T - 2) * DAY + 3600, acknowledged: true, needs_you: false };
  S.alerts = [ex];
  S.status.alerts = [ex];
  S.status.keys[0].excluded_until = T + 27;
  const v = P.history(S, actions());
  const t = words(v);
  assert.match(t, new RegExp(`${L.dayDate(T - 3)} Signed, not counted One of your identity's keys signed a second result this day\\.`));
  assert.match(t, new RegExp(`${L.dayDate(T - 2)} Signed, not counted Your identity is excluded until ${L.dayDate(T + 27)}\\.`));
  assert.doesNotMatch(t, /The network doesn't count your identity/);
  // each day once in the list
  const dates = rowDates(v);
  assert.equal(new Set(dates).size, dates.length);
});

test("History: anything else that happened is one short line in the columns, its words in a fold", () => {
  store.clear();
  const { S, T } = longRecord();
  const panic = { id: "PANIC:x", code: "PANIC", level: "AL3", cycle_day: null, message: "x", raised_unix: (T - 2) * DAY + 3600, acknowledged: true, needs_you: false };
  S.alerts = [panic];
  S.status.alerts = [panic];
  const v = P.history(S, actions());
  const fold = all(all(v.main, "#evdays")[0], "details.devfold")[0];
  assert.ok(fold, "a fold in the list");
  assert.equal(fold.getAttribute("data-key").startsWith(`ev:${T - 2}:`), true, "kept open across redraws");
  assert.equal(textOf(all(fold, "summary")[0]), `${L.dayDate(T - 2)} Part of the validator hit a program error, restarted and carried on`);
  assert.match(textOf(all(fold, ".devmore")[0]), /^You don't need to do anything\. If it shows on two days in a row, report it/);
  // its place in the order: after that day's own row
  const lis = all(all(v.main, "#evdays")[0], "li").map((li) => textOf(li));
  const at = lis.findIndex((x) => /program error/.test(x));
  assert.match(lis[at - 1], new RegExp(`^${L.dayDate(T - 2)} Signed and counted`));
});

test("History: one graphic, the strip; the month's pictures under the list in a fold, closed until opened", () => {
  store.clear();
  const { S } = longRecord();
  for (const v of [P.history(S, actions()), (() => { const S2 = longRecord().S; S2.alerts = S2.status.alerts = [{ id: "TOR", code: "TOR_BLOCKED", level: "AL1", cycle_day: null, message: "", raised_unix: S2.status.now_unix, acknowledged: false, needs_you: true }]; return P.history(S2, actions()); })()]) {
    const fold = all(v.main, "details.foldcard").find((d) => d.getAttribute("data-key") === "daypics");
    assert.ok(fold, "a fold");
    assert.ok(!fold.open, "closed by default");
    assert.equal(textOf(all(fold, "summary")[0]), "Each day's picture");
    // the calendar, its legend and the copy sweep's two folds inside it
    assert.equal(all(fold, ".monthgrid").length, 1);
    assert.equal(all(fold, ".evlegend").length, 1);
    assert.equal(all(fold, "div.howrow").length, 1);
    assert.match(textOf(fold), /Each signed day has a small picture of that day's result\. It isn't an NFT\./);
    // under the list, whatever the page leads with
    const t = words(v);
    assert.ok(t.indexOf("Day This") < t.indexOf("Each day's picture"));
    assert.ok(t.indexOf("signed and counted") < t.indexOf("Each day's picture"), "the strip first");
  }
  // the lede no longer speaks of pictures the page doesn't show
  assert.equal(all(P.history(S, actions()).main, "p.lede").length, 0);
});

test("History's strip over 30 days fills the card; another result is hatched, not a paler green", () => {
  store.clear();
  const { S } = longRecord();
  assert.ok(all(P.history(S, actions()).main, ".dstrip")[0].classList.contains("full"));
  assert.match(CSS, /\.dstrip\.full \{ display: grid; grid-template-columns: minmax\(0, 1fr\); \}/);
  assert.match(CSS, /\.dmark\.other \{ background: repeating-linear-gradient\(135deg, var\(--holds\) 0 2px, transparent 2px 5px\);/);
});

test("History's strip and rows: the marks are the stylesheet's, in both themes, and a phone keeps two lines", () => {
  for (const k of ["counted", "pending", "other", "void", "held", "miss", "open", "pre"]) assert.match(CSS, new RegExp(`\\.dmark\\.${k}[ ,{]`), k);
  // tokens only: no colour of its own
  const rules = CSS.split("\n").filter((l) => /^\.(dmark|dbars|dticks|dlegend|dhead|drow|daylist)\b/.test(l));
  assert.ok(rules.length > 10);
  assert.ok(rules.every((l) => !/#[0-9a-f]{3,6}\b|rgba?\(/i.test(l)), "colours from the tokens");
  // a phone: the day keeps its width, the network's words wrap beside it
  assert.match(CSS, /\.dhead, \.drow \{ grid-template-columns: auto minmax\(0, 1fr\) 12px; grid-template-areas: "date net chev" "me me chev";/);
  assert.match(CSS, /\.drow \.ddate \{ color: var\(--ink-3\); white-space: nowrap; \}/);
});
