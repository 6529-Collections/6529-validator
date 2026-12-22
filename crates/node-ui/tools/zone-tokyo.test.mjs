// Dates and times east of UTC (round 2, Paris; here Tokyo): the
// peak's stamp and the release-night words follow this machine's calendar.
//
//   node --test crates/node-ui/tools/

process.env.TZ = "Asia/Tokyo";

const { test } = await import("node:test");
const assert = (await import("node:assert/strict")).default;
const { installDom, textOf } = await import("./dom.mjs");
const { DAY, ACCOUNT, outcome, cert, rec, grant, status, state, actions } = await import("./fixtures.mjs");

installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const U = await import("../assets/setup.js");
const D1 = V.MAINNET_FIRST_DAY;
// These read the page with Settings › Show this computer's time on (B134:
// UTC alone by default; zone-newyork.test.mjs checks that).
L.setLocalTime(true);

test("the zone is Tokyo", () => {
  assert.equal(L.timeZone, "Asia/Tokyo");
});

test("23:05 UTC on Saturday is Sunday morning here, said once", () => {
  const t = (D1 - 1) * DAY + 23 * 3600 + 300;
  // round 3: UTC's own weekday where its date is another
  assert.equal(L.whenFull(t), "Sun 1 Nov, 08:05 your time (Sat 23:05 UTC)");
  assert.equal(L.here(t), "08:05 your time (Sat 23:05 UTC)");
  assert.equal(L.relDay(D1, t), "today", "the first day is today on this calendar");
});

test("after local midnight the peak says the first day is today, not tomorrow", () => {
  const R0 = D1 - 1;
  const now = R0 * DAY + 23 * 3600 + 300;
  const S = state(status({ today: R0, history: "NONE", peers: 4, now, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })], lastGrant: { effective_from_day: D1, version: 1, at: now } });
  const t = textOf(U.peak(S, actions()).main);
  // B91: by its relation to today
  assert.match(t, /Authorized Today, 08:05 your time \(Sat 23:05 UTC\)/);
  assert.doesNotMatch(t, /\d here\b/);
  // day one's certificate, Sun 1 Nov 19:30 UTC, is Monday 04:30 in Tokyo
  // language round 4: said on the peak; the steps are on Today. Language
  // round 6: as the ready card's one line
  assert.match(t, /The network's history comes once day one's result is final, tomorrow at 04:30 your time \(Sun 19:30 UTC\)\./);
  assert.doesNotMatch(t, /first day is tomorrow/);
});

test("Today's eyebrow says yesterday's result when Tokyo's date is already the next day", () => {
  const n = D1 + 3;
  const signed = rec(n, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: n * DAY + 1800 })], cert: cert(n, { acc: 4, sw: 80 }) });
  const S = state(status({ today: n, grantedFor: ACCOUNT, lastSigned: n, now: n * DAY + 20 * 3600, cycles: [signed] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  // round 5: in this machine's words, never "UTC" in an eyebrow
  // lean (docs/ui-words.md): the eyebrow says yesterday's result, the headline its date
  assert.match(textOf(V.today(S, actions()).main), new RegExp(`Yesterday's result .*${L.dayDate(n)} is agreed\\.`));
});

test("What's new after an automatic update dates it by this machine's calendar", async () => {
  const N = await import("../assets/notes.js");
  // 23:00 UTC on Fri 13 Nov is already Sat 14 Nov in Tokyo
  const at = 20770 * DAY + 23 * 3600;
  const ver = "0.1.0-rc.17";
  const st = status({ today: 20771, now: at + 3600 });
  st.update = { state: "CURRENT", check: true, current: ver, latest: ver, newer: false, whats_new: { version: ver, releases: [ver] }, auto: { on: true, state: "IDLE", last: { outcome: "UPDATED", from: "0.1.0-rc.16", to: ver, at_unix: at, line: `Updated to ${ver}.` } } };
  const S = state(st);
  S.releases = { current: ver, listed: true, channel: "test", sequence: 9, releases: [{ version: ver, channel: "test", date: "2026-11-12", severity: null, reason: null, summary: "One line.", notes_url: null, full: "HELD", text: "- One line.\n", why: null }] };
  const card = N.whatsNewCard(S, null);
  assert.ok(card, "the card shows");
  assert.equal(textOf(card.querySelector("p.wnkick")).replace(/\s*·\s*/g, " · "), `Updated to ${ver} · Sat 14 Nov`);
});
