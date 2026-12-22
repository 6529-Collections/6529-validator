// One rule for every time (B42: "Sun 1 Nov, 21:30 here" read as two
// and a half hours after the 19:00 UTC close): the holder's own time, as
// "your time", then UTC in brackets. Athens is UTC+2 in November. The New
// York (UTC-5) and Tokyo files check the same rule west and east of UTC,
// and every other file runs on UTC.
//
//   node --test crates/node-ui/tools/zone-athens.test.mjs

process.env.TZ = "Europe/Athens";

const { test } = await import("node:test");
const assert = (await import("node:assert/strict")).default;
const { installDom, textOf } = await import("./dom.mjs");
const { DAY, rec, grant, status, state, actions } = await import("./fixtures.mjs");

installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const E = await import("../assets/explain.js");
const D1 = V.MAINNET_FIRST_DAY;
// These read the page with Settings › Show this computer's time on (B134:
// UTC alone by default; zone-newyork.test.mjs checks that).
L.setLocalTime(true);

test("the zone is Athens", () => {
  assert.equal(L.timeZone, "Europe/Athens");
});

test("a network event: your time, then UTC in brackets, never 'here'", () => {
  const fin = D1 * DAY + 19 * 3600 + 1800;
  assert.equal(L.here(fin), "21:30 your time (19:30 UTC)");
  assert.equal(L.whenHere(fin), "Sun 1 Nov, 21:30 your time (19:30 UTC)");
  assert.equal(L.whenFull(fin), "Sun 1 Nov, 21:30 your time (19:30 UTC)");
  // signing closes
  assert.equal(L.here(D1 * DAY + 19 * 3600), "21:00 your time (19:00 UTC)");
  // a window across nothing: one date
  assert.equal(L.spanHere(D1 * DAY, D1 * DAY + 19 * 3600), "02:00 to 21:00 your time (00:00 to 19:00 UTC)");
  // the top bar
  assert.equal(L.clockText(fin), "21:30 your time (19:30 UTC)");
  // UTC's own weekday where its date is another: 01:00 Monday here is 23:00 Sunday UTC
  assert.equal(L.here((D1 + 1) * DAY - 3600), "01:00 your time (Sun 23:00 UTC)");
});

test("day one's checklist says the certificate's time both ways", () => {
  const R0 = D1 - 1;
  const S = state(status({ today: R0, history: "NONE", peers: 4, now: R0 * DAY + 20 * 3600, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })] });
  const t = textOf(V.today(S, actions()).main);
  assert.match(t, /21:30 your time \(19:30 UTC\)/);
  assert.doesNotMatch(t, /\d here\b/);
  const h = textOf(E.topic(S, actions(), "day").main);
  assert.match(h, /Each day's TDH is taken at 02:00 your time \(00:00 UTC\)\./);
  assert.match(h, /Signing closes at 21:00 your time \(19:00 UTC\), and at 21:30 your time \(19:30 UTC\) each validator publishes the day's final certificate\./);
  // and the chain's day: the payout and the list
  assert.match(textOf(E.topic(S, actions(), "awards").main), /Every day at 02:04 your time \(00:04 UTC\)\./);
  assert.match(textOf(E.topic(S, actions(), "chain").main), /The chain fixes each day's list at 00:00 your time \(22:00 UTC\) the day before\./);
});
