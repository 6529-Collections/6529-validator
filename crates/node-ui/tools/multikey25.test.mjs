// rc.25 (21 Nov, with a screenshot): "for people with multiple
// validators on an account, this could be more clear because one
// validator may be offline but the rest may have worked". Today's "Your
// validator" card said "11 of 14 days signed" for this computer's key and
// showed three days as empty dashed circles, though the account's other
// validators signed them. With other validators on the account, the card
// now speaks for the account, says what this computer signed, and marks a
// day another validator covered apart from a day the account missed.
//
//   node --test crates/node-ui/tools/multikey25.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 20;
const signed = (day) => rec(day, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 900 })], cert: cert(day, { final: true }) });
const missed = (day) => rec(day, "CERTIFIED", { computed: true, not_signed: "OFFLINE", keys: [outcome({ outcome: "NOT_SIGNED", reason: "OFFLINE" })], cert: cert(day, { final: true }) });
// This computer's last 14 days, today among them: three missed. It has
// signed since the network's first day (holder: first_signed_day), so its
// line says the card's last days, never a start of its own.
const MISSED = [T - 5, T - 3, T - 1];
const days = () => Array.from({ length: 14 }, (_, i) => T - 13 + i).map((d) => (MISSED.includes(d) ? missed(d) : signed(d)));
const otherKey = (signedDays, standing = "AUTHORIZED", n = 2) => ({
  key_id: "0x" + String(n).repeat(64), pubkey: "0x" + String(n + 1).repeat(96), standing, counts_from_day: D1, listed_since_day: D1, listed_since_settled: true,
  days_from: T - 13, signed_days: signedDays, place: null,
});

// The days from a to b; a validator's line as accountRecord gives it.
const span = (a, b) => Array.from({ length: b - a + 1 }, (_, i) => a + i);
const mine = (signed, total, since = null) => ({ name: "This computer", mid: "this computer", signed, total, unknown: 0, since, until: null, stopped: false, one: null });
const key = (signed, total, unknown = 0, n = 2, since = null) => ({ name: `Your other validator (key ${String(n + 1).repeat(8)})`, mid: `your other validator (key ${String(n + 1).repeat(8)})`, signed, total, unknown, since, until: null, stopped: false, one: null });

function holder(accountKeys) {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: days() }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  S.status.keys[0].first_signed_day = D1;
  if (accountKeys) S.keys = { ...S.keys, account_keys: accountKeys };
  return S;
}
// The "Your validator" card on Today, and its last 7 days' markers.
function card(S) {
  const c = all(V.today(S, actions()).main, "div.card").find((x) => /^Your validator /.test(textOf(x)));
  assert.ok(c, "the card is on Today");
  const marks = all(c, "span.d");
  return { c, t: textOf(c), marks, cls: (k) => marks.filter((m) => (m.getAttribute("class") || "").split(" ").includes(k)) };
}

test("several validators on the account, every missed day covered: the account signed every day", () => {
  // Two other computers, as one holder had: one covered two days, the other one.
  const { c, t, cls } = card(holder([otherKey([T - 6, T - 5, T - 3]), otherKey([T - 1], "AUTHORIZED", 4)]));
  assert.equal(textOf(all(c, "div.big")[0]), "Your identity signed 14 of 14 days");
  // 0.31.5: a line for each of the identity's validators
  assert.deepEqual(all(c, "p.acctline").map(textOf), ["This computer signed 11 of the last 14 days.", "Another of your validators (key 33333333) signed 3 of the last 14 days.", "Another of your validators (key 55555555) signed 1 of the last 14 days."]);
  assert.doesNotMatch(t, /11 of 14 days signed/);
  // The days another validator signed: filled, quiet, labelled; none
  // stays an empty dashed circle.
  const covered = cls("covered");
  assert.equal(covered.length, 3);
  assert.deepEqual(covered.map((m) => m.getAttribute("aria-label")), [T - 5, T - 3, T - 1].map((d) => `${L.dayDate(d)}: signed by another of your validators`));
  assert.equal(cls("miss").length, 0);
  assert.equal(cls("covered").filter((m) => m.childNodes.length).length, 0, "a mark, not a result's picture");
});

test("several validators, some missed days covered: the days the whole account missed stay empty", () => {
  const { c, cls } = card(holder([otherKey([T - 5, T - 1])]));
  assert.equal(textOf(all(c, "div.big")[0]), "Your identity signed 13 of 14 days");
  assert.deepEqual(all(c, "p.acctline").map(textOf), ["This computer signed 11 of the last 14 days.", "Your other validator (key 33333333) signed 2 of the last 14 days."]);
  assert.equal(cls("covered").length, 2);
  const miss = cls("miss");
  assert.equal(miss.length, 1);
  assert.equal(miss[0].getAttribute("aria-label"), `${L.dayDate(T - 3)}: not signed`);
  // Another validator that covered none of them: said as such.
  const none = card(holder([otherKey([T - 6])]));
  assert.equal(textOf(all(none.c, "div.big")[0]), "Your identity signed 11 of 14 days");
  assert.deepEqual(all(none.c, "p.acctline").map(textOf), ["This computer signed 11 of the last 14 days.", "Your other validator (key 33333333) signed 1 of the last 14 days."]);
  assert.equal(none.cls("miss").length, 3);
});

test("several validators and this computer missed nothing: the account's line, and all of its days", () => {
  const S = holder([otherKey([T - 2])]);
  for (const d of MISSED) S.status.cycles = S.status.cycles.map((r) => (r.day === d ? signed(d) : r));
  const { c, cls } = card(S);
  assert.equal(textOf(all(c, "div.big")[0]), "Your identity signed 14 of 14 days");
  assert.deepEqual(all(c, "p.acctline").map(textOf), ["This computer signed all of the last 14 days.", "Your other validator (key 33333333) signed 1 of the last 14 days."]);
  assert.equal(cls("covered").length + cls("miss").length, 0);
});

test("one key on the account: the card is as before", () => {
  for (const S of [holder(null), holder([])]) {
    const { c, t, cls } = card(S);
    assert.equal(textOf(all(c, "div.big")[0]), "11 of 14 days signed");
    assert.equal(all(c, "p.acctline").length, 0);
    // the strip's label as before: this computer is the identity's one validator
    assert.equal(textOf(all(all(c, "div.qlab")[0], "span.cap")[0]), "Last 7 days");
    assert.doesNotMatch(t, /Your identity signed|other validators/);
    assert.equal(cls("miss").length, 3);
    assert.equal(cls("covered").length, 0);
  }
  // An earlier key of the account that ended and signed none of these
  // days is no other validator, and nor is a second computer added today
  // that counts from tomorrow: nothing it could have signed yet.
  for (const k of [otherKey([], "REMOVED"), { ...otherKey([], "AUTHORIZED_LATER"), counts_from_day: T + 1, days_from: null }]) {
    const { c, cls } = card(holder([k]));
    assert.equal(textOf(all(c, "div.big")[0]), "11 of 14 days signed", k.standing);
    assert.equal(cls("miss").length, 3, k.standing);
  }
});

test("days whose signers among the other validators aren't known here are said so, never counted as missed", () => {
  // The node doesn't know the other key's days yet (a joiner without its
  // history): the account's line says how many days aren't known, and
  // their marks are the quiet "not known" one, saying this computer
  // didn't sign them.
  const fresh = card(holder([{ ...otherKey([]), days_from: null }]));
  assert.equal(textOf(all(fresh.c, "div.big")[0]), "Your identity signed 11 of 14 days, 3 not known here");
  // its own line: none of its days known here; today not yet one of them
  assert.deepEqual(all(fresh.c, "p.acctline").map(textOf), ["This computer signed 11 of the last 14 days.", "Whether your other validator (key 33333333) signed the last 13 days isn't known here."]);
  assert.equal(fresh.cls("miss").length + fresh.cls("covered").length, 0);
  // rc.26: their own mark, never a slot before the key counted
  assert.deepEqual(fresh.cls("unknown").map((m) => m.getAttribute("aria-label")), MISSED.map((d) => `${L.dayDate(d)}: not signed here; whether another of your validators did isn't known`));
  assert.equal(fresh.cls("pre").length, 0);
  // The node's list of a key's signed days is full (45): its first is
  // older than any day the card counts (41), so each of them is known.
  // The identity's days start where the other key's do, before this
  // computer's (0.31.5): from the network's first day here.
  const list = Array.from({ length: 47 }, (_, i) => T - 46 + i).filter((d) => d !== T - 1 && d !== T - 3);
  assert.equal(list.length, 45);
  const cut = holder([{ ...otherKey(list), days_from: T - 60, listed_since_day: T - 60, counts_from_day: T - 60 }]);
  const R = { signed: 12, total: 14, missed: [T - 5, T - 1], counted: span(T - 13, T) };
  const A = V.accountRecord(cut, R);
  assert.deepEqual(A, { first: D1, signed: 20, total: 21, unknown: 0, missed: 1, each: [mine(12, 14), key(19, 21)] });
  assert.deepEqual(V.accountWords(A), {
    head: "Your identity signed 20 of 21 days",
    lines: ["This computer signed 12 of the last 14 days.", "Your other validator (key 33333333) signed 19 of the last 21 days."],
  });
});

test("a key authorized again counts from its first listing: the days it signed before still cover", () => {
  // Listed since T-30, signing every day; a later authorization (a third
  // computer added) moved its counts_from_day to T-2. This computer
  // missed T-20 and T-18, which it signed.
  // The card counts from the network's first day, D1 = T-20.
  const every = Array.from({ length: 31 }, (_, i) => T - 30 + i);
  const again = { ...otherKey(every), days_from: T - 30, listed_since_day: T - 30, counts_from_day: T - 2 };
  const R = { signed: 19, total: 21, missed: [T - 20, T - 18], counted: span(T - 20, T) };
  // its own line from its first listing too, never from counts_from_day
  assert.deepEqual(V.accountRecord(holder([again]), R), { first: T - 20, signed: 21, total: 21, unknown: 0, missed: 0, each: [mine(19, 21, T - 20), key(21, 21)] });
  // A day it didn't sign, after it was listed and with its days known, is
  // the account's miss.
  const gap = { ...again, signed_days: every.filter((d) => d !== T - 20) };
  assert.deepEqual(V.accountRecord(holder([gap]), R), { first: T - 20, signed: 20, total: 21, unknown: 0, missed: 1, each: [mine(19, 21, T - 20), key(20, 21)] });
});

test("today covered by another validator keeps today's ring, and a held-back day says so", () => {
  const S = holder([otherKey([T, T - 5, T - 3, T - 1])]);
  S.status.cycles = S.status.cycles.map((r) => (r.day === T ? missed(T) : r.day === T - 5 ? rec(T - 5, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "DUAL_RUN_MISMATCH" })], cert: cert(T - 5, { final: true }) }) : r));
  const { c, cls } = card(S);
  assert.equal(textOf(all(c, "div.big")[0]), "Your identity signed 14 of 14 days");
  assert.deepEqual(all(c, "p.acctline").map(textOf), ["This computer signed 10 of the last 14 days.", "Your other validator (key 33333333) signed 4 of the last 14 days."]);
  const today = cls("covered").find((m) => m.getAttribute("class").split(" ").includes("today"));
  assert.ok(today, "today's mark is covered and ringed");
  assert.equal(today.getAttribute("aria-label"), `${L.dayDate(T)}: signed by another of your validators`);
  assert.equal(cls("covered").find((m) => /held back/.test(m.getAttribute("aria-label"))).getAttribute("aria-label"), `${L.dayDate(T - 5)}: held back here, and signed by another of your validators`);
});

test("the account's words in the cases a card can meet", () => {
  // its days since it started, with the date; or the card's last days
  // where it started before them (0.31.5: "what does it mean 'days it could'")
  const S2 = T - 4;
  const w = (v) => V.accountWords({ signed: 0, total: 5, unknown: 0, each: [{ name: "Office PC", mid: "Office PC", signed: 0, total: 5, unknown: 0, since: S2, ...v }] }).lines[0];
  const on = L.dayDate(S2);
  assert.equal(w({ signed: 4 }), `Office PC signed 4 of the 5 days since it started on ${on}.`);
  assert.equal(w({ signed: 5 }), `Office PC signed all 5 days since it started on ${on}.`);
  assert.equal(w({}), `Office PC signed none of the 5 days since it started on ${on}.`);
  assert.equal(w({ signed: 2, unknown: 2 }), `Office PC signed 2 of the 5 days since it started on ${on}, 2 not known here.`);
  assert.equal(w({ unknown: 5 }), `Whether Office PC signed the 5 days since it started on ${on} isn't known here.`);
  assert.equal(w({ total: 1, signed: 1, since: T }), `Office PC signed the day it started, ${L.dayDate(T)}.`);
  assert.equal(w({ total: 1, since: T }), `Office PC didn't sign the day it started, ${L.dayDate(T)}.`);
  assert.equal(w({ total: 1, unknown: 1, since: T }), `Whether Office PC signed the day it started, ${L.dayDate(T)}, isn't known here.`);
  // started before the card's first day
  assert.equal(w({ since: null, signed: 4 }), "Office PC signed 4 of the last 5 days.");
  assert.equal(w({ since: null, signed: 5 }), "Office PC signed all of the last 5 days.");
  assert.equal(w({ since: null, signed: 2, unknown: 3 }), "Office PC signed 2 of the last 5 days, 3 not known here.");
  assert.equal(w({ since: null, name: "Your other validator (key 9f3a2c71)", mid: "your other validator (key 9f3a2c71)", unknown: 5 }), "Whether your other validator (key 9f3a2c71) signed the last 5 days isn't known here.");
  // one day: by its date
  assert.equal(w({ since: null, total: 1, signed: 1, one: T - 1 }), `Office PC signed ${L.dayDate(T - 1)}.`);
  assert.equal(w({ since: null, total: 1, unknown: 1, one: T - 1 }), `Whether Office PC signed ${L.dayDate(T - 1)} isn't known here.`);
  // started on the card's first day: its "Since" line has the date
  const at = (v) => V.accountWords({ first: S2, signed: 0, total: 5, unknown: 0, each: [{ name: "Office PC", mid: "Office PC", signed: 4, total: 5, unknown: 0, since: S2, ...v }] }).lines[0];
  assert.equal(at({}), "Office PC signed 4 of the 5 days since it started.");
  assert.equal(at({ signed: 5 }), "Office PC signed all 5 days since it started.");
  assert.equal(at({ total: 1, signed: 1, one: S2 }), "Office PC signed the day it started.");
  // no longer counted for the identity: to its last signed day, said so
  assert.equal(w({ since: T - 8, until: T - 4, stopped: true, signed: 4 }), `Office PC signed 4 of the 5 days from ${L.dayDate(T - 8)} to ${L.dayDate(T - 4)}. It no longer signs for your identity.`);
  assert.equal(at({ until: T - 1, stopped: true, signed: 5 }), `Office PC signed all 5 days to ${L.dayDate(T - 1)}. It no longer signs for your identity.`);
  assert.equal(w({ since: null, until: T - 2, stopped: true, signed: 3 }), `Office PC signed 3 of the 5 days to ${L.dayDate(T - 2)}. It no longer signs for your identity.`);
  // not counted today but not stopped (counted from a later day, or left
  // out of today's roster): its days end at its last signed day, nothing more
  assert.equal(w({ since: T - 8, until: T - 4, signed: 4 }), `Office PC signed 4 of the 5 days from ${L.dayDate(T - 8)} to ${L.dayDate(T - 4)}.`);
  assert.equal(at({ until: T - 1, signed: 5 }), `Office PC signed all 5 days to ${L.dayDate(T - 1)}.`);
  for (const v of [{ signed: 4 }, { signed: 5 }, {}, { unknown: 5 }, { total: 1, since: T }, { since: null }]) assert.doesNotMatch(w(v), /could/);
  assert.equal(V.accountWords({ signed: 4, total: 5, unknown: 1, each: [] }).head, "Your identity signed 4 of 5 days, 1 not known here");
  // a count of none said as on the validators' lines
  assert.equal(V.accountWords({ signed: 0, total: 5, unknown: 2, each: [] }).head, "Your identity signed none of 5 days, 2 not known here");
});

test("today, while its signing time is open, isn't counted against the account", () => {
  // This computer is paused today; the other one can still sign until the
  // window closes at 19:00.
  const S = holder([otherKey([T - 5])]);
  S.status.now_unix = T * DAY + 15 * 3600;
  const R = { signed: 12, total: 14, missed: [T - 3, T], counted: span(T - 13, T) };
  // the other key's today isn't one of its days yet either
  assert.deepEqual(V.accountRecord(S, R), { first: T - 13, signed: 12, total: 14, unknown: 1, missed: 1, each: [mine(12, 14), key(1, 13)] });
  S.status.now_unix = T * DAY + 20 * 3600;
  assert.deepEqual(V.accountRecord(S, R), { first: T - 13, signed: 12, total: 14, unknown: 0, missed: 2, each: [mine(12, 14), key(1, 14)] }, "closed: a miss");
});

test("the account's record, worked out apart from the card", () => {
  const R = { signed: 11, total: 14, missed: MISSED, counted: span(T - 13, T) };
  const S = holder([otherKey([T - 5, T - 3])]);
  assert.deepEqual(V.accountRecord(S, R), { first: T - 13, signed: 13, total: 14, unknown: 0, missed: 1, each: [mine(11, 14), key(2, 14)] });
  // as the card works it out from this computer's records
  assert.deepEqual(V.accountRecord(S), V.accountRecord(S, R));
  assert.equal(V.accountRecord(holder(null), R), null);
  assert.equal(V.accountRecord(S, { signed: 0, total: 0, missed: [], counted: [] }), null, "no day to count yet");
  assert.equal(V.accountRecord(S, { signed: 0, total: 1, missed: [T - 3], counted: [T - 3] }), null, "one day: the card's first-day words");
});

test("rc.26: the days after the newest one the node knows aren't the account's misses", () => {
  // This computer was off T-3 to T-1 and is back today: the node knows the
  // other key's days up to T-4 (days_to), and none after yet.
  const back = holder([{ ...otherKey([T - 6, T - 5, T - 4]), days_to: T - 4 }]);
  const { c, cls } = card(back);
  assert.equal(textOf(all(c, "div.big")[0]), "Your identity signed 12 of 14 days, 2 not known here");
  assert.deepEqual(all(c, "p.acctline").map(textOf), ["This computer signed 11 of the last 14 days.", "Your other validator (key 33333333) signed 3 of the last 13 days, 3 not known here."]);
  assert.equal(cls("miss").length, 0);
  assert.deepEqual(cls("unknown").map((m) => m.getAttribute("aria-label")), [T - 3, T - 1].map((d) => `${L.dayDate(d)}: not signed here; whether another of your validators did isn't known`));
  // A node before rc.26 says no days_to: every day from days_from known.
  const old = card(holder([otherKey([T - 6, T - 5, T - 4])]));
  assert.equal(old.cls("miss").length, 2);
});
