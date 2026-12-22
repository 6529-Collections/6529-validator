// 0.31.5: Today's "Your validator" card speaks for the whole identity, not
// for this computer only. A holder's card read "Your identity signed 23 of
// 28 days, 5 not known here. This computer signed 22. Of the 6 days it
// missed, your other validators covered 1, and 5 aren't known here." Its
// 28 were this computer's days. The card's big line now counts the days
// any of the identity's validators could sign, and a line under it says,
// for each validator, what it signed of the days since it started, with
// the date where it isn't the card's own "Since" date, or of the card's
// last days where it started before them. A day is "not known here" only
// where no record here says who signed it. Every key and figure is made up.
//
//   node --test crates/node-ui/tools/account315.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 40;
const span = (a, b) => Array.from({ length: b - a + 1 }, (_, i) => a + i);
const signed = (day) => rec(day, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 900 })], cert: cert(day, { final: true }) });
const missed = (day) => rec(day, "CERTIFIED", { computed: true, not_signed: "OFFLINE", keys: [outcome({ outcome: "NOT_SIGNED", reason: "OFFLINE" })], cert: cert(day, { final: true }) });
// Another computer's key of the identity, as the node lists it.
const other = (o) => ({ key_id: "0x" + "2".repeat(64), pubkey: "0x" + "3".repeat(96), standing: "AUTHORIZED", listed_since_settled: true, place: null, ...o });

// This computer's records from `from` to today, `off` the days it missed;
// the identity's other keys as given.
function holder(from, off, keys) {
  store.clear();
  const cycles = span(from, T).map((d) => (off.includes(d) ? missed(d) : signed(d)));
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  S.keys = { ...S.keys, account_keys: keys };
  return S;
}
function card(S) {
  const c = all(V.today(S, actions()).main, "div.card").find((x) => /^Your validator /.test(textOf(x)));
  assert.ok(c, "the card is on Today");
  return { c, t: textOf(c), big: textOf(all(c, "div.big")[0]), lines: all(c, "p.acctline").map(textOf) };
}

test("the holder's case: 28 days, 22 signed here, one covered, five whose signers aren't known here", () => {
  // This computer missed T-20 to T-16 (off) and T-10; its own records of
  // those days say it didn't sign. The node knows who signed each day
  // only from T-15 (days_from), the run after the days it was off; its
  // record of who signed still lists the other key's days before (T-27 to
  // T-21). The
  // other key signed T-10 and every day it could but T-12.
  const off = [...span(T - 20, T - 16), T - 10];
  const theirs = [...span(T - 27, T - 21), ...span(T - 15, T).filter((d) => d !== T - 12)];
  const S = holder(T - 27, off, [other({ counts_from_day: T - 27, listed_since_day: T - 27, days_from: T - 15, days_to: T, signed_days: theirs })]);
  const { big, lines, t } = card(S);
  assert.equal(big, "Your identity signed 23 of 28 days, 5 not known here");
  assert.deepEqual(lines, ["This computer signed 22 of the 28 days since it started.", "Your other validator (key 33333333) signed 22 of the 28 days since it started, 5 not known here."]);
  // the five are the days this computer was off: within the 45 days the
  // node keeps, before its run of known days
  const A = V.accountRecord(S);
  assert.deepEqual([A.signed, A.total, A.unknown, A.missed], [23, 28, 5, 0]);
  assert.match(t, new RegExp(`Since ${L.dayDate(T - 27)}`));
  assert.doesNotMatch(t, /covered|your other validators/);
  // the start date once, on the identity's "Since" line: not again on
  // each validator's line, nor as the key's "signing since"
  assert.equal(t.split(L.dayDate(T - 27)).length - 1, 1, t);
  // "days it could" is gone from the card, its words and its labels
  const { c } = card(S);
  const walk = (e) => [e, ...(e.children || []).flatMap(walk)];
  const els = walk(c);
  assert.ok(els.length > 10, "every element of the card");
  const labels = els.flatMap((e) => ["aria-label", "title"].map((a) => e.getAttribute(a) || ""));
  assert.ok(labels.some((x) => x), "the strip's marks are labelled");
  assert.doesNotMatch([t, ...labels].join(" | "), /could/);
});

test("several other validators: each unnamed one is another of your validators, with its key's code as Keys shows it", () => {
  const S = holder(T - 13, [T - 5], [other({ counts_from_day: T - 13, listed_since_day: T - 13, days_from: T - 13, days_to: T, signed_days: [T - 5] }),
    other({ key_id: "0x" + "4".repeat(64), pubkey: "0x" + "5".repeat(96), counts_from_day: T - 30, listed_since_day: T - 30, days_from: T - 13, days_to: T, signed_days: span(T - 13, T) })]);
  const { big, lines } = card(S);
  assert.equal(big, "Your identity signed 14 of 14 days");
  assert.deepEqual(lines.slice(1), ["Another of your validators (key 33333333) signed 1 of the 14 days since it started.", "Another of your validators (key 55555555) signed all of the last 14 days."]);
});

test("the card's words a newcomer could misread: the other validator named as one, the identity's date under its line, this computer's strip", () => {
  const S = holder(T - 13, [T - 5], [other({ counts_from_day: T - 13, listed_since_day: T - 13, days_from: T - 13, days_to: T, signed_days: [T - 5] })]);
  const { c, lines } = card(S);
  // never a bare key code just above this computer's own key's row
  assert.equal(lines[1], "Your other validator (key 33333333) signed 1 of the 14 days since it started.");
  assert.ok(!lines.some((l) => /^Key /.test(l)), lines.join(" | "));
  // the identity's "Since" right under its big line, before the validators' lines
  const kids = c.children;
  const big = kids.indexOf(all(c, "div.big")[0]);
  assert.equal(textOf(kids[big + 1]), `Since ${L.dayDate(T - 13)}`);
  assert.ok(kids.indexOf(all(c, "p.acctline")[0]) > big + 1);
  // the strip is this computer's days
  assert.equal(textOf(all(all(c, "div.qlab")[0], "span.cap")[0]), "This computer's last 7 days");
});

test("two validators: the identity's days start where the other key's do, before this computer's", () => {
  // This computer started at T-9 and signed every day; the other key has
  // signed since T-30, all but T-25, and the node knows those days.
  const theirs = span(T - 30, T).filter((d) => d !== T - 25);
  const S = holder(T - 9, [], [other({ counts_from_day: T - 30, listed_since_day: T - 30, days_from: T - 30, days_to: T, signed_days: theirs })]);
  const { big, lines, t } = card(S);
  assert.equal(big, "Your identity signed 30 of 31 days");
  assert.deepEqual(lines, [`This computer signed all 10 days since it started on ${L.dayDate(T - 9)}.`, "Your other validator (key 33333333) signed 30 of the 31 days since it started."]);
  // the card's date is the identity's first day, not this computer's
  assert.match(t, new RegExp(`Since ${L.dayDate(T - 30)}`));
  assert.doesNotMatch(t, new RegExp(`Since ${L.dayDate(T - 9)}`));
  // this computer's start once, on its line: not again as its key's "signing since"
  assert.equal(t.split(L.dayDate(T - 9)).length - 1, 1, t);
  // Days no record here covers aren't counted at all, never "not known":
  // the node knows the other key's days only from T-9.
  const fresh = holder(T - 9, [], [other({ counts_from_day: T - 30, listed_since_day: T - 30, days_from: T - 9, days_to: T, signed_days: span(T - 9, T) })]);
  const f = card(fresh);
  assert.equal(f.big, "Your identity signed 10 of 10 days");
  assert.deepEqual(f.lines, ["This computer signed all 10 days since it started.", "Your other validator (key 33333333) signed all of the last 10 days."]);
  assert.doesNotMatch(f.t, /not known here/);
});

test("a key added in the middle counts from its own first day, by the name the holder gave it", () => {
  // This computer since T-20, missing T-15 and T-3; a second computer
  // listed from T-6, which signed all its days but T-4. The holder named it.
  const S = holder(T - 20, [T - 15, T - 3], [other({ counts_from_day: T - 6, listed_since_day: T - 6, days_from: T - 20, days_to: T, signed_days: span(T - 6, T).filter((d) => d !== T - 4) })]);
  S.session.key_names = { "33333333": "Office PC" };
  const { big, lines } = card(S);
  // T-3: covered by the other computer; T-15: before it was listed, the
  // identity's miss
  assert.equal(big, "Your identity signed 20 of 21 days");
  assert.deepEqual(lines, ["This computer signed 19 of the 21 days since it started.", `Office PC signed 6 of the 7 days since it started on ${L.dayDate(T - 6)}.`]);
  const A = V.accountRecord(S);
  assert.deepEqual([A.first, A.signed, A.total, A.unknown, A.missed], [T - 20, 20, 21, 0, 1]);
});

test("not known here only where no record says who signed: after the newest day the node knows, never a day it holds", () => {
  // The node knows the other key's days up to T-4 (days_to); this
  // computer missed T-5 (the other signed it) and T-2 (after days_to).
  const S = holder(T - 13, [T - 5, T - 2], [other({ counts_from_day: T - 13, listed_since_day: T - 13, days_from: T - 13, days_to: T - 4, signed_days: [T - 6, T - 5] })]);
  const { big, lines } = card(S);
  assert.equal(big, "Your identity signed 13 of 14 days, 1 not known here");
  assert.deepEqual(lines, ["This computer signed 12 of the 14 days since it started.", "Your other validator (key 33333333) signed 2 of the 13 days since it started, 3 not known here."]);
});

test("a computer older than the records loaded: its line says the card's last days, never their first day as its start", () => {
  // The page reads the last 41 days of records; this computer has signed
  // since the network's first day, 60 days ago.
  const T2 = D1 + 60;
  store.clear();
  const S = state(status({ today: T2, grantedFor: ACCOUNT, lastSigned: T2, now: T2 * DAY + 20 * 3600, cycles: span(T2 - 40, T2).map(signed) }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  S.status.keys[0].first_signed_day = D1;
  // the other key's days known and signed from T2-44: the card still
  // counts its last 41 days (CARD_DAYS), never 45
  S.keys = { ...S.keys, account_keys: [other({ counts_from_day: D1, listed_since_day: D1, days_from: T2 - 44, days_to: T2, signed_days: span(T2 - 44, T2) })] };
  const { big, lines, t } = card(S);
  assert.equal(big, "Your identity signed 41 of 41 days");
  assert.equal(V.accountRecord(S).first, T2 - 40);
  assert.deepEqual(lines, ["This computer signed all of the last 41 days.", "Your other validator (key 33333333) signed all of the last 41 days."]);
  assert.doesNotMatch(t, /since it started/);
  // while only the status's last 8 days are loaded, the same: no start of their own
  S.cycles = [];
  S.status.cycles = S.status.cycles.filter((r) => r.day >= T2 - 7);
  assert.equal(card(S).lines[0], "This computer signed all of the last 8 days.");
});

test("other keys: an unsettled start, one no longer counted, one authorized that signed none", () => {
  const base = { counts_from_day: T - 13, listed_since_day: T - 13, days_from: T - 13, days_to: T };
  const two = (k) => [other(base), other({ key_id: "0x" + "4".repeat(64), pubkey: "0x" + "5".repeat(96), ...k })];
  // its listing day not settled: not its start for sure, so the card's last days
  let { lines } = card(holder(T - 13, [], two({ ...base, listed_since_day: T - 6, listed_since_settled: false, signed_days: span(T - 6, T) })));
  assert.equal(lines[2], "Another of your validators (key 55555555) signed all of the last 7 days.");
  // no longer counted for the identity: to its last signed day, never as running to today
  const gone = { ...base, signed_days: span(T - 13, T - 6).filter((d) => d !== T - 10) };
  for (const standing of ["REMOVED", "ENDED", "NONE"]) {
    ({ lines } = card(holder(T - 13, [], two({ ...gone, standing }))));
    assert.equal(lines[2], `Another of your validators (key 55555555) signed 7 of the 8 days to ${L.dayDate(T - 6)}. It no longer signs for your identity.`, standing);
  }
  // counted from a later day, or left out of today's roster: its days end
  // at its last signed day too, never "since it started" as if to today,
  // and it isn't said to have stopped
  for (const standing of ["AUTHORIZED_LATER", "NOT_COUNTED"]) {
    ({ lines } = card(holder(T - 13, [], two({ ...gone, standing }))));
    assert.equal(lines[2], `Another of your validators (key 55555555) signed 7 of the 8 days to ${L.dayDate(T - 6)}.`, standing);
  }
  // authorized, and signed none of its days the node knows
  ({ lines } = card(holder(T - 13, [], two({ ...base, signed_days: [] }))));
  assert.equal(lines[2], "Another of your validators (key 55555555) signed none of the 14 days since it started.");
});
