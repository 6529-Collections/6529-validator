// Dates and times west of UTC (subjects round 2, New York): every "date,
// time here" label names one instant on this machine's calendar, and
// Today's eyebrow says UTC where the calendars disagree.
//
//   node --test crates/node-ui/tools/

process.env.TZ = "America/New_York";

const { test } = await import("node:test");
const assert = (await import("node:assert/strict")).default;
const { installDom, textOf, all } = await import("./dom.mjs");
const { DAY, ACCOUNT, outcome, rec, cert, grant, status, state, actions } = await import("./fixtures.mjs");

installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const U = await import("../assets/setup.js");
const E = await import("../assets/explain.js");
const D1 = V.MAINNET_FIRST_DAY;
// These read the page with Settings › Show this computer's time on (B134:
// UTC alone by default; the test below).
L.setLocalTime(true);

test("the zone is New York", () => {
  assert.equal(L.timeZone, "America/New_York");
});

// B134: off, the default, New York's evening reads as UTC's next morning,
// in UTC alone, on UTC's calendar: no time zone to read off a screenshot.
test("B134: with Show this computer's time off, New York's times are UTC alone", () => {
  L.setLocalTime(false);
  try {
    const t = (D1 + 1) * DAY + 900;
    assert.equal(L.whenFull(t), "Mon 2 Nov, 00:15 UTC");
    assert.equal(L.here(t), "00:15 UTC");
    assert.equal(L.clockText(t), "00:15 UTC");
    assert.equal(L.hhmm(t), "00:15");
    assert.equal(L.localDay(t), D1 + 1, "UTC's date");
    assert.equal(L.relDay(D1 + 1, t), "today");
    assert.equal(L.spanHere((D1 + 1) * DAY, (D1 + 1) * DAY + 19 * 3600), "00:00 to 19:00 UTC");
    const S = state(status({ today: D1 + 1, now: t, cycles: [rec(D1 + 1, "OPEN")] }), { grants: [grant({ from: D1 + 2, state: "EFFECTIVE" })] });
    const words = textOf(V.today(S, actions()).main);
    assert.doesNotMatch(words, /your time|America\/New_York/);
  } finally {
    L.setLocalTime(true);
  }
});

test("a time and its date are one instant, local first", () => {
  // Mon 2 Nov 00:15 UTC is Sun 1 Nov 19:15 in New York (EST)
  const t = (D1 + 1) * DAY + 900;
  // round 3: UTC carries its own weekday where its date is another
  // B42: "your time", never "here", with UTC in brackets
  assert.equal(L.whenFull(t), "Sun 1 Nov, 19:15 your time (Mon 00:15 UTC)");
  assert.equal(L.whenHere(t), "Sun 1 Nov, 19:15 your time (Mon 00:15 UTC)");
  assert.equal(L.here((D1 + 1) * DAY + 19 * 3600 + 1800), "14:30 your time (19:30 UTC)");
  assert.equal(L.clockText(t), "19:15 your time (00:15 UTC)");
  assert.equal(L.localDate(t), "Sun 1 Nov");
});

test("the first signature reads on New York's calendar", () => {
  const R0 = D1 - 1;
  const S = state(status({ today: R0, history: "NONE", peers: 4, now: R0 * DAY + 22 * 3600, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })] });
  const t = textOf(V.today(S, actions()).main);
  // day one's first signatures (Mon 2 Nov 00:15 UTC for a node without the history) are Sunday evening here;
  // round 3: no minute is promised before the history checks out
  // 2026-11-01: no date before it is ready; day one's certificate
  // (Sun 1 Nov 19:30 UTC) is 14:30 on New York's Sunday
  assert.match(t, /It comes once day one's result is final, tomorrow at 14:30/);
  assert.doesNotMatch(t, /Mon 2 Nov, about 19:15/);
});

// B134, a tester at UTC-5 at 15:47 UTC on Thu 5 Nov: "This computer signs Fri 6
// Nov at about 19:15 your time (Fri 00:15 UTC)", the UTC date beside the
// local time, read as Friday evening. In UTC: "Fri 6 Nov at about 00:15
// UTC". In this computer's time, both local: "Thu 5 Nov at about 19:15".
test("B134: a first signature's date and time are one instant on one calendar, at UTC-5", () => {
  const thu = D1 + 4;
  const S = state(status({ today: thu, now: thu * DAY + 15 * 3600 + 47 * 60, cycles: [rec(thu, "NOT_SIGNED", { computed: true, cert: cert(thu, { acc: 3, sw: 70 }) }), rec(thu - 1, "CERTIFIED", { computed: true, cert: cert(thu - 1, { final: true }) })] }), { grants: [grant({ from: thu + 1, state: "EFFECTIVE" })] });
  try {
    L.setLocalTime(false);
    const utc = textOf(V.today(S, actions()).main);
    assert.match(utc, /Authorized\. It starts signing tomorrow, Fri 6 Nov\. Its first signature is at about 00:15 UTC\./);
    assert.doesNotMatch(utc, /your time|19:15/);
    assert.equal(V.firstSignShort(S), "First signature Fri 6 Nov, about 00:15 UTC");
    L.setLocalTime(true);
    const local = textOf(V.today(S, actions()).main);
    assert.match(local, /Authorized\. It starts signing today, Thu 5 Nov\. Its first signature is at about 19:15 your time \(Fri 00:15 UTC\)\./);
    assert.doesNotMatch(local, /Fri 6 Nov,? at about 19:15/);
    assert.equal(V.firstSignShort(S), "First signature Thu 5 Nov, about 19:15 your time (Fri 00:15 UTC)");
    // a day that starts the evening before here says so ("Fri 6 Nov starts
    // at Thu 19:00 your time (Fri 00:00 UTC)")
    assert.equal(V.hereOn((thu + 1) * DAY, thu + 1), "Thu 19:00 your time (Fri 00:00 UTC)");
  } finally {
    L.setLocalTime(true);
  }
});

test("Today's eyebrow says UTC when New York's date is the day before", () => {
  // 01:30 UTC on day n is 20:30 the evening before in New York
  const n = D1 + 4;
  const S = state(status({ today: n, grantedFor: ACCOUNT, lastSigned: n - 1, now: n * DAY + 5400, cycles: [rec(n, "OPEN"), rec(n - 1, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true })], cert: cert(n - 1, { final: true }) })] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const t = textOf(V.today(S, actions()).main);
  // the day before is today here, so it is named by its date, never "Yesterday's"
  assert.doesNotMatch(t, /yesterday's certificate/i);
  assert.match(t, /See the last certificate/);
});

test("a day's eyebrow names the network's day, without UTC, while this calendar is a day behind", () => {
  const n = D1 + 4;
  const signed = rec(n, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: n * DAY + 1800 })], cert: cert(n, { acc: 4, sw: 80 }) });
  const S = state(status({ today: n, grantedFor: ACCOUNT, lastSigned: n, now: n * DAY + 5400, cycles: [signed] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  // round 3: never "Today" beside a clock on another date
  const t = textOf(V.today(S, actions()).main);
  // round 5: no "UTC" date in an eyebrow; language round 4: an
  // agreed day's tag gives its final time in B42's form
  // lean (docs/ui-words.md): the eyebrow names the network's day, the headline its date
  // rc.9: the signature said over the headline, by the network's date here
  // 1 Dec: one time state in the tag, then the verdict, the one
  // count and the holder's part
  assert.match(t, new RegExp(`The network's day Signing until 14:00 your time \\(19:00 UTC\\) ${L.dayDate(n)} is agreed\\. Of the 4 identities your validator sees, 4 have signed it\\. This computer signed it for your identity\\.`));
  assert.doesNotMatch(textOf(all(all(V.today(S, actions()).main, ".eyebrow")[0], ".label")[0]), /UTC/);
  assert.match(textOf(all(V.today(S, actions()).main, ".eyebrow")[0]), /Signing until 14:00 your time \(19:00 UTC\)/);
  assert.doesNotMatch(t, /Today · /);
});

test("the peak's next steps keep their order and their local dates", () => {
  const R0 = D1 - 1;
  const S = state(status({ today: R0, history: "NONE", peers: 4, now: R0 * DAY + 22 * 3600, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })] });
  const P = U.peakPlan(S);
  const next = U.peakNext(S, P, { This: "This computer", this: "this computer" });
  // round 5: a title that fits its column
  assert.deepEqual(next.map((x) => x[1]), ["You don't need to do anything", "First certificate", "Its first signature"]);
  // 22:00 UTC Sat is 18:00 here: evening, so "Tonight"
  assert.equal(next[0][0], "Tonight");
  // round 3: without the history, a date and no promised minute
  assert.equal(next[2][0], "From Mon 2 Nov");
});

// Round 3: a window that crosses midnight here names the second date.
test("a window across New York's midnight carries its closing weekday", async () => {
  const P = await import("../assets/pages.js");
  const n = D1 + 4;
  // off for the whole window: 19:00 the evening before to 14:00 here
  const missed = rec(n, "NOT_SIGNED", { keys: [outcome({ outcome: "NOT_SIGNED", reason: "OFFLINE" })], cert: cert(n, { final: true }) });
  const S = state(status({ today: n, grantedFor: ACCOUNT, now: n * DAY + 20 * 3600, cycles: [missed] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const t = textOf(V.today(S, actions()).main);
  const wd = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][new Date(n * DAY * 1000).getUTCDay()];
  assert.ok(t.includes(`off or asleep 19:00 to ${wd} 14:00 your time (00:00 to 19:00 UTC)`), t);
  assert.equal(L.hereFrom(n * DAY + 19 * 3600, n * DAY), `${wd} 14:00 your time (19:00 UTC)`);
  // Help's day: a time that comes every day, said with no weekday
  const h = textOf(E.topic(S, actions(), "day").main);
  assert.match(h, /Each day's TDH is taken at 19:00 your time \(00:00 UTC\)\./);
  assert.match(h, /Signing closes at 14:00 your time \(19:00 UTC\)/);
  assert.doesNotMatch(h, /\d here\b/);
});
