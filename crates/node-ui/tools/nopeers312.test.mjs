// Release 0.31.2, T12: the NO_PEERS card's Tor restart times are this
// spell's, and the page's own. The connect machine's record of its
// restarts lasts a day, across spells; the card names only the restarts of
// the spell with no peer it is about, says the next one only while it is
// still ahead, and gives every time by the page's one rule (UTC said once,
// on the last time named; with Show this computer's time on, "your time"
// then UTC in brackets).
//
//   node --test crates/node-ui/tools/nopeers312.test.mjs

// Athens, two hours ahead of UTC in December, where the zone takes
process.env.TZ = "Europe/Athens";

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom.mjs";
import { DAY, ACCOUNT, status, state } from "./fixtures.mjs";

installDom();
const L = await import("../assets/lib.js");
const P = await import("../assets/pages.js");

const T = 20760; // Thu 3 Dec 2026 is 20790; any day will do
const H = 3600;
const ALERT = { id: "NO_PEERS", code: "NO_PEERS", level: "AL3", cycle_day: null, message: "no other validator is connected", raised_unix: T * DAY + 600, acknowledged: false, needs_you: false };
const BASE = "**No other validators connected.** Tor is working, but none of the validators this computer knows can be reached through it.";
// NO_PEERS at `now`, the node's status.net.alone `alone` and
// status.tor.onion_trouble `trouble`.
function at(now, alone, trouble, os = "windows") {
  const st = status({ today: T, now, peers: 0, grantedFor: ACCOUNT, lastSigned: T - 1, alerts: [ALERT] });
  st.net.alone = alone;
  if (trouble) st.tor.onion_trouble = trouble;
  return state(st, { setup: { detected_mode: "home", os, device: "This computer", headless: false } });
}
const both = (f) => { for (const local of [false, true]) { L.setLocalTime(local); try { f(local); } finally { L.setLocalTime(false); } } };

test("must fail on 18d849c86: a second spell the same day names none of the morning's restarts, nor their service advice", () => {
  // the morning: restarts at 09:12 and 09:27, the next not before 09:42; now 14:00, a new spell
  const now = T * DAY + 14 * H;
  const alone = { since_unix: now - 360, cause: "ONIONS_ONLY" };
  for (const trouble of [
    // as this node sends it: none in this spell
    { since_unix: now - 60, restarts: 0, restarts_tor: true },
    // as a record of the morning would read
    { since_unix: now - 60, restarts: 2, restarts_tor: true, last_restart_unix: T * DAY + 9 * H + 1620, next_offer_unix: T * DAY + 9 * H + 2520 },
  ]) {
    both(() => assert.equal(P.alertText(ALERT, at(now, alone, trouble)), `${BASE} It restarts its Tor connection in a few minutes and keeps trying.`));
  }
});

test("must fail on 18d849c86: a next restart already past is never said", () => {
  // restarted at 15:00, the next not before 15:15; now 15:20
  const now = T * DAY + 15 * H + 1200;
  const alone = { since_unix: T * DAY + 15 * H - 600, cause: "ONIONS_ONLY" };
  const trouble = { since_unix: alone.since_unix, restarts: 1, restarts_tor: true, last_restart_unix: T * DAY + 15 * H, next_offer_unix: T * DAY + 15 * H + 900 };
  L.setLocalTime(false);
  assert.equal(P.alertText(ALERT, at(now, alone, trouble)), `${BASE} It restarted its Tor connection at 15:00 UTC, and keeps trying.`);
  L.setLocalTime(true);
  assert.equal(P.alertText(ALERT, at(now, alone, trouble)), `${BASE} It restarted its Tor connection at ${L.hhmm(T * DAY + 15 * H)} your time (15:00 UTC), and keeps trying.`);
  L.setLocalTime(false);
  // the same at 15:10, the next still ahead
  const soon = T * DAY + 15 * H + 600;
  assert.equal(P.alertText(ALERT, at(soon, alone, trouble)), `${BASE} It restarted its Tor connection at 15:00 and won't restart it again before 15:15 UTC.`);
});

test("must fail on 18d849c86: the restart times follow the page's one time rule, UTC said once", () => {
  const now = T * DAY + 15 * H + 600;
  const alone = { since_unix: T * DAY + 14 * H, cause: "ONIONS_ONLY" };
  const two = { since_unix: alone.since_unix, restarts: 2, restarts_tor: true, last_restart_unix: T * DAY + 15 * H, next_offer_unix: T * DAY + 15 * H + 1800 };
  const menu = "If this lasts, stop and start the validator service: open the 6529 Validator icon's menu, choose Stop the validator service, then Start the validator service. Windows asks for permission first. Closing the app window doesn't restart it.";
  L.setLocalTime(false);
  assert.equal(P.alertText(ALERT, at(now, alone, two)), `${BASE} It restarted its Tor connection at 15:00 and won't restart it again before 15:30 UTC. ${menu}`);
  L.setLocalTime(true);
  assert.equal(P.alertText(ALERT, at(now, alone, two)), `${BASE} It restarted its Tor connection at ${L.hhmm(T * DAY + 15 * H)} and won't restart it again before ${L.hhmm(T * DAY + 15 * H + 1800)} your time (15:30 UTC). ${menu}`);
  L.setLocalTime(false);
  // a new spell the day's record still holds back: the earliest, never "at"
  const held = { since_unix: now - 60, restarts: 0, restarts_tor: true, next_offer_unix: now + 900 };
  assert.equal(P.alertText(ALERT, at(now, { since_unix: now - 360, cause: "ONIONS_ONLY" }, held)), `${BASE} It won't restart its Tor connection before 15:25 UTC, and keeps trying.`);
  L.setLocalTime(true);
  assert.equal(P.alertText(ALERT, at(now, { since_unix: now - 360, cause: "ONIONS_ONLY" }, held)), `${BASE} It won't restart its Tor connection before ${L.hhmm(now + 900)} your time (15:25 UTC), and keeps trying.`);
  L.setLocalTime(false);
});

test("must fail on 18d849c86: while a restart's new Tor isn't ready, the card never says Tor is working", () => {
  // the redial plan's cause is Tor not ready; the spell's restart is on record
  const alone = { since_unix: T * DAY, cause: "TOR_NOT_READY" };
  const trouble = { since_unix: T * DAY, restarts: 1, restarts_tor: true, last_restart_unix: T * DAY + 600, next_offer_unix: T * DAY + 1500 };
  const said = P.alertText(ALERT, at(T * DAY + 700, alone, trouble));
  assert.doesNotMatch(said, /Tor is working/);
  assert.match(said, /Tor isn't connected yet/);
});
