// rc.26 (22 Nov): his laptop was off 3 of the last 7 days. On its
// Keys page every key of the account showed the laptop's own pattern and
// "4 of the last 7 days signed", though the account's cloud computers
// signed all 7: the laptop doesn't know who signed the days it was off, and
// the row counted those days as missed. And the Network page said where
// the cloud computers run while Keys named them in generic words.
//
//   node --test crates/node-ui/tools/keysoff26.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, KEY_ID, PUB, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const L = await import("../assets/lib.js");

const T = V.MAINNET_FIRST_DAY + 30;
const CLOUD = "0x" + "c1".repeat(32);
const CLOUD_PUB = "0x" + "c2".repeat(44) + "b10f8947";
const marks = (v) => all(v, "span.d");
const cls = (v, k) => marks(v).filter((m) => (m.getAttribute("class") || "").split(" ").includes(k));

// The laptop's Keys page: its key and a cloud computer's in the account's
// authorization; the laptop knows the cloud key's days only while it was on.
function laptop(cloud = {}) {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600 });
  const g = grant({ version: 2, state: "EFFECTIVE", from: T - 20, keys: [[KEY_ID, 5000], [CLOUD, 5000]] });
  g.pubkeys = [PUB, CLOUD_PUB];
  const S = state(st, { grants: [g] });
  S.path = "/keys";
  S.keys.account_keys = [{ key_id: CLOUD, pubkey: CLOUD_PUB, standing: "AUTHORIZED", counts_from_day: T - 20, listed_since_day: T - 20, listed_since_settled: true,
    // off T - 4 to T - 2: the days it holds signers of start again at T - 1
    days_from: T - 1, signed_days: [T - 6, T - 5, T - 1, T], place: null, ...cloud }];
  return S;
}

test("days this computer doesn't know are 'not known here', never a miss, and never counted", () => {
  const S = laptop();
  const ak = S.keys.account_keys[0];
  const days = P.accountKeyDays(S, ak, T - 20);
  assert.deepEqual(days.map((d) => d.st), ["signed", "signed", "unknown", "unknown", "unknown", "signed", "signed"]);
  const line = V.daysLine(days, T - 20, T);
  assert.equal(textOf(all(line, "span.cap")[0]), "4 of 4 known days signed, 3 not known here");
  assert.doesNotMatch(textOf(line), /of the last 7/);
  // Their own mark, a short dash, apart from a miss's dashed ring and from
  // a day before the key counted.
  assert.equal(cls(line, "unknown").length, 3);
  assert.equal(cls(line, "miss").length + cls(line, "pre").length, 0);
  assert.deepEqual(cls(line, "unknown").map((m) => m.getAttribute("aria-label")), [T - 4, T - 3, T - 2].map((d) => `${L.dayDate(d)}: not known here`));
  // On the Keys page, the cloud computer's row says the same.
  const t = textOf(P.keys(S, actions()).main);
  assert.match(t, /4 of 4 known days signed, 3 not known here/);
  assert.doesNotMatch(t, /4 of the last 7 days signed/);
});

test("off until yesterday: the days after the newest one the node knows are 'not known here', never misses", () => {
  // Off T-3 to T-1, back today: the node knows up to T-4 (days_to), and
  // its unbroken run of known days ends there.
  const S = laptop({ days_from: T - 30, days_to: T - 4, signed_days: [T - 6, T - 5, T - 4] });
  const days = P.accountKeyDays(S, S.keys.account_keys[0], T - 20);
  assert.deepEqual(days.map((d) => d.st), ["signed", "signed", "signed", "unknown", "unknown", "unknown", "open"]);
  const t = textOf(P.keys(S, actions()).main);
  assert.match(t, /3 of 3 known days signed, 3 not known here/);
  assert.doesNotMatch(t, /3 of the last 6 days signed/);
});

test("with every day known, a day not signed is a miss and counts, as before", () => {
  const S = laptop({ days_from: T - 30, signed_days: [T - 6, T - 5, T - 3, T - 2, T - 1, T] });
  const line = V.daysLine(P.accountKeyDays(S, S.keys.account_keys[0], T - 20), T - 20, T);
  assert.equal(textOf(all(line, "span.cap")[0]), "6 of the last 7 days signed");
  assert.equal(cls(line, "miss").length, 1);
  assert.equal(cls(line, "unknown").length, 0);
  // Nothing known at all: said so, with no count.
  const none = V.daysLine([T - 2, T - 1].map((d) => ({ day: d, st: "unknown" })).concat([{ day: T, st: "unknown", today: true }]), T - 20, T);
  assert.equal(textOf(all(none, "span.cap")[0]), "No day known here yet");
});

test("another computer is named where the Network page says it runs, until the holder names it", () => {
  const row = (S) => all(P.keys(S, actions()).main, ".keyitem").map(textOf).find((x) => x.includes("b10f8947")) || "";
  // The data center this computer reaches it at directly, as the Network
  // page's list names it.
  const dc = laptop({ link_place: "Frankfurt (europe-west3) · data center · Google", place: { cycle_day: T - 1, infrastructure: "Rack", continent: "Europe", country: "DE" } });
  assert.match(row(dc), /^Frankfurt \(europe-west3\) · data center · Google/);
  assert.equal(P.accountKeyPlace(dc.keys.account_keys[0]), "Frankfurt (europe-west3) · data center · Google");
  // Else its newest report's place.
  const rep = laptop({ place: { cycle_day: T - 1, infrastructure: "Rack", continent: "Europe", country: "DE" } });
  assert.match(row(rep), /^Data center · Germany/);
  // Neither: the plain words, and why.
  assert.match(row(laptop()), /^Another computer/);
  // A name the holder gave it wins.
  const named = laptop({ link_place: "Frankfurt (europe-west3) · data center · Google" });
  named.session.key_names = { b10f8947: "Cloud one" };
  assert.match(row(named), /^Cloud one/);
  assert.doesNotMatch(row(named), /Frankfurt/);
});

test("'Signing since' a day the node isn't sure was the key's first says 'on or before', as the node says", () => {
  // The node's word (KeyView.first_signed_sure, the Network page's rule):
  // the page works nothing out itself.
  const at = (sure) => {
    const S = laptop();
    Object.assign(S.status.keys[0], { first_signed_day: T - 3, first_signed_sure: sure, listed_since_day: T - 20, listed_since_settled: true, counts_from_day: T - 20 });
    return textOf(all(P.keys(S, actions()).main, ".keyitem")[0]);
  };
  assert.match(at(false), new RegExp(`First signed on or before ${L.dayDate(T - 3)}`));
  assert.doesNotMatch(at(false), /Signing since/);
  assert.match(at(true), new RegExp(`Signing since ${L.dayDate(T - 3)}`));
  // A node that doesn't say: the day as it is.
  assert.match(at(undefined), new RegExp(`Signing since ${L.dayDate(T - 3)}`));
  assert.equal(P.signingSince(null, T - 3), `Signing since ${L.dayDate(T - 3)}`);
});

test("Retire is never offered for a key a list counts, for any account, as the node says", () => {
  const S = laptop();
  const k = { ...S.status.keys[0], unlisted: true, granted_for: null };
  // The day's first minutes: today's list isn't worked out, yesterday's
  // counted it (KeyView.counted_lately).
  assert.equal(P.retirable(S, { ...k, counted_lately: true }), false);
  assert.equal(P.retirable(S, { ...k, departed_only: true, unlisted: false, counted_lately: true }), false, "counting for a wallet that left too");
  assert.equal(P.retirable(S, { ...k, counted_lately: false }), true, "no list counts it: Retire");
  assert.equal(P.retirable(S, { ...k, counted_lately: false, unlisted: false }), false, "an authorization lists it");
});
