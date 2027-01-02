// London alternates between UTC and UTC+1. The same record should read
// the same way on either side of a clock change.
process.env.TZ = "Europe/London";

const { test } = await import("node:test");
const assert = (await import("node:assert/strict")).default;
const { installDom, textOf } = await import("./dom.mjs");
const { DAY, ACCOUNT, KEY_ID, status, state, actions } = await import("./fixtures.mjs");

installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");

const unix = (iso) => Date.parse(iso) / 1000;
const spring = unix("2027-03-28T00:00:00Z");
const autumn = unix("2027-10-31T00:00:00Z");

test("a signing window uses the offset at each end, even when one end is in UTC", (t) => {
  t.after(() => L.setLocalTime(false));
  t.mock.timers.enable({ apis: ["Date"], now: (spring + 600) * 1000 });
  L.setLocalTime(true);
  assert.equal(L.signingHours(spring / DAY), "00:00 to 20:00 your time (00:00 to 19:00 UTC)");
  assert.equal(L.signingHours(autumn / DAY), "01:00 to 19:00 your time (00:00 to 19:00 UTC)");
});

test("a missed summer window keeps its local hours after the clocks go back", (t) => {
  t.after(() => L.setLocalTime(false));
  t.mock.timers.enable({ apis: ["Date"], now: (autumn + 600) * 1000 });
  L.setLocalTime(true);
  const alert = { code: "OFFLINE", cycle_day: autumn / DAY - 1 };
  const S = state(status({ today: autumn / DAY }));
  const hours = /01:00 to 20:00 your time \(00:00 to 19:00 UTC\)/;
  assert.match(P.alertText(alert, S), hours);
  t.mock.timers.tick(3600 * 1000);
  assert.match(P.alertText(alert, S), hours);
});

test("summer dates cross midnight and winter times show UTC once", (t) => {
  t.after(() => L.setLocalTime(false));
  t.mock.timers.enable({ apis: ["Date"], now: spring * 1000 });
  L.setLocalTime(true);
  const late = unix("2027-07-01T23:30:00Z");
  assert.equal(L.whenFull(late), "Fri 2 Jul, 00:30 your time (Thu 23:30 UTC)");
  assert.equal(L.clockText(late), "00:30 your time (23:30 UTC)");
  t.mock.timers.setTime(late * 1000);
  assert.equal(L.whenFull(spring), "Sun 28 Mar, 00:00 UTC");
  assert.equal(L.clockText(spring), "00:00 UTC");
  L.setLocalTime(false);
  assert.equal(L.whenFull(late), "Thu 1 Jul, 23:30 UTC");
  assert.equal(L.signingHours(spring / DAY), "00:00 to 19:00 UTC");
});

test("the signature caption and event label follow the recorded instant", (t) => {
  t.after(() => L.setLocalTime(false));
  t.mock.timers.enable({ apis: ["Date"], now: (autumn + 7200) * 1000 });
  L.setLocalTime(true);
  const today = autumn / DAY;
  const scene = (signed) => {
    const machine = { key_id: KEY_ID, code: "9f3a2c71", weight: 100, own: true, today: "SIGNED", signed_unix: signed };
    const account = { wallet: ACCOUNT, tdh: 100, weight: 100, own: true, machines: [machine] };
    const S = state(status({ today, now: autumn + 7200 }));
    S.network.members = { cycle_day: today, w: 100, accounts: [account] };
    S.progress = { events: [{ unix_ms: signed * 1000, text: "Started" }] };
    return S;
  };
  const bst = scene(autumn + 900);
  const localBst = P.network(bst, actions()).main;
  assert.equal(textOf(localBst.querySelector("div.mtoday")), "Signed 01:15");
  assert.match(textOf(localBst), /when it signed, in your time zone/);
  assert.match(textOf(V.eventsFold(bst)), /01:15 Started/);

  // Same setting on, after the clocks fell back: UTC+0 shows UTC in the label and omits the caption.
  const gmt = scene(autumn + 4500);
  const localGmt = P.network(gmt, actions()).main;
  assert.equal(textOf(localGmt.querySelector("div.mtoday")), "Signed 01:15 UTC");
  assert.doesNotMatch(textOf(localGmt), /when it signed, in your time zone/);
  assert.match(textOf(V.eventsFold(gmt)), /01:15 UTC Started/);

  L.setLocalTime(false);
  const utc = P.network(bst, actions()).main;
  assert.equal(textOf(utc.querySelector("div.mtoday")), "Signed 00:15 UTC");
  assert.doesNotMatch(textOf(utc), /when it signed, in your time zone/);
  assert.match(textOf(V.eventsFold(bst)), /00:15 UTC Started/);
});

test("Tor restart wording states both zones when a clock change splits the two times", (t) => {
  t.after(() => L.setLocalTime(false));
  const scene = (now, last, next) => ({
    now: () => now,
    status: {
      tor: {
        onion_trouble: {
          restarts_tor: true,
          restarts: 1,
          last_restart_unix: last,
          next_offer_unix: next,
        },
      },
    },
  });
  const fallBack = scene(autumn + 3900, autumn + 2700, autumn + 4500);
  const springForward = scene(spring + 3000, spring + 2700, spring + 4500);

  L.setLocalTime(true);
  assert.match(V.onionWords(fallBack), /at 01:45 your time \(00:45 UTC\) and won't restart it again before 01:15 UTC\.$/);
  assert.match(V.onionWords(springForward), /at 00:45 UTC and won't restart it again before 02:15 your time \(01:15 UTC\)\.$/);

  L.setLocalTime(false);
  assert.match(V.onionWords(fallBack), /at 00:45 and won't restart it again before 01:15 UTC\.$/);
  assert.match(V.onionWords(springForward), /at 00:45 and won't restart it again before 01:15 UTC\.$/);
});

test("hhmm and shortTime stay in UTC if the machine moves to UTC+0 after load", async (t) => {
  t.after(() => { process.env.TZ = "Europe/London"; });
  process.env.TZ = "Europe/Paris";
  const LParis = await import("../assets/lib.js?tz=paris");
  t.after(() => LParis.setLocalTime(false));
  LParis.setLocalTime(true);
  const dec24 = unix("2026-12-24T13:00:00Z");
  assert.equal(LParis.hhmm(dec24), "14:00");
  process.env.TZ = "Europe/London";
  assert.equal(LParis.hhmm(dec24), "13:00");
  assert.equal(LParis.shortTime(dec24), "13:00 UTC");
});
