// Final copy pass before rc.5: "Nothing to do." never shows while
// anything needs the holder, on Today and on the page after authorizing
// (an edit of the round 7 words: Today said "Nothing to do."
// under a red strip that said to pause or install).
//
//   node --test crates/node-ui/tools/final.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");

const D1 = V.MAINNET_FIRST_DAY;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const authorized = { grants: [grant({ from: D1, state: "EFFECTIVE" })] };
const update = (newer, o = {}) => ({ state: newer ? "AVAILABLE" : "CURRENT", check: true, current: "0.1.0-rc.5", listed: true, latest: newer ? "0.1.1" : "0.1.0-rc.5", newer, download_url: "https://6529.io/validator", files: [], deadline_unix: null, unsafe_reason: null, ...o });
// A signed, final day: Today's calm state.
const signedIn = (day) => rec(day, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 900 })], cert: cert(day, { final: true, acc: 5, signed: 5 }) });
const finalDay = (day, now, o = {}) => {
  const st = status({ today: day, grantedFor: ACCOUNT, lastSigned: day, now, cycles: [signedIn(day)], alerts: o.alerts });
  st.update = o.update || update(false);
  return state(st, authorized);
};

test("Today says the install and its date, never Nothing to do, once a newer release is due by the list's deadline", () => {
  store.clear();
  // The release list's deadline for this version: Wed 16 Dec 2026.
  const due = V.FORK_HORIZON - 30 * DAY;
  for (const days of [8, 2]) {
    const near = due - days * DAY;
    const day = Math.floor(near / DAY);
    const S = finalDay(day, near + 20 * 3600, { update: update(true, { deadline_unix: due }) });
    assert.equal(V.deadlineNeeds(S), true);
    assert.equal(P.deadlineNeeds(S), true, "pages.js gives the same answer as views.js");
    const v = V.today(S, actions());
    const t = words(v);
    assert.doesNotMatch(t, /Nothing to do/);
    // the strip's words, then Today's slot with the same step and Update
    assert.match(t, /Install 0\.1\.1 before Wed 16 Dec\./);
    assert.match(textOf(all(v.main, ".updateact")[0]), /^Install 0\.1\.1 before Wed 16 Dec\. Update/);
  }
  // nothing newer listed: nothing to install yet, so nothing to do
  const near = due - 8 * DAY;
  const S = finalDay(Math.floor(near / DAY), near + 20 * 3600, { update: update(false, { deadline_unix: due }) });
  assert.equal(V.deadlineNeeds(S), false);
  assert.match(words(V.today(S, actions())), /Nothing to do\./);
});

test("Today shows the exact UTC cutoff and keeps the morning's day distinct from tomorrow", () => {
  store.clear();
  const at = Date.UTC(2027, 0, 26, 14, 40, 23) / 1000;
  const day = Math.floor(at / DAY);
  for (const now of [at - 1, at, at + 1]) {
    const line = "Update to 0.1.1, a test version. This validator " +
      (now < at ? "stops" : "stopped") + " reading Ethereum on Tue 26 Jan 2027 at 14:40:23 UTC. " +
      (now < at ? "Daily signing stops then." : "Daily signing has stopped.") +
      " It can vote until a block needs missing Ethereum data.";
    const al = { id: "UPDATE_DEADLINE", code: "UPDATE_DEADLINE", level: "AL2", cycle_day: null, message: line, raised_unix: now, acknowledged: false, needs_you: true };
    const S = finalDay(day, now, { update: update(true), alerts: [al] });
    S.status.update_by_unix = at;
    assert.equal(V.horizonAlert(S).message, line);
    assert.equal(V.deadlineNeeds(S), true);
    assert.equal(V.signsNoMore(S), now >= at);
    assert.equal(V.pastHorizon(S, day), false);
    assert.equal(V.pastHorizon(S, day + 1), false);
    const v = V.today(S, actions());
    assert.ok(textOf(all(v.main, ".updateact")[0]).startsWith(line), words(v));
    assert.doesNotMatch(words(v), /Nothing to do/);
  }
  const next = finalDay(day + 1, (day + 1) * DAY, { update: update(true) });
  next.status.update_by_unix = at;
  assert.equal(V.pastHorizon(next, day), false);
  assert.equal(V.pastHorizon(next, day + 1), true);
});

// rc.25: the horizon says nothing until the node's alert does,
// from 48 hours before it with a newer release listed; then Today's slot
// gives that alert's words and Update.
test("Today gives the horizon's line and Update while the node says it, and nothing of the horizon before", () => {
  store.clear();
  const line = "Update to 0.1.1: this validator stops reading Ethereum on Fri 15 Jan 2027. From then it makes no daily signatures and stops following the chain.";
  // Thu 14 Jan, 20:00 UTC: 28 hours before.
  const now = V.FORK_HORIZON - DAY + 20 * 3600;
  const al = { id: "UPDATE_DEADLINE", code: "UPDATE_DEADLINE", level: "AL2", cycle_day: null, message: line, raised_unix: now - 600, acknowledged: false, needs_you: true };
  const S = finalDay(Math.floor(now / DAY), now, { update: update(true), alerts: [al] });
  assert.equal(V.deadlineNeeds(S), true);
  assert.equal(V.holderStep(S), "due");
  const v = V.today(S, actions());
  const t = words(v);
  assert.doesNotMatch(t, /Nothing to do/);
  assert.ok(textOf(all(v.main, ".updateact")[0]).startsWith(`${line} Update`), textOf(all(v.main, ".updateact")[0]));
  assert.equal(v.top.status, "need");
  assert.doesNotMatch(t.replace(line, ""), /signs until|can't read|stops reading|Install 0\.1\.1 before/, t);
  // Seen: it no longer needs the holder.
  const seen = finalDay(Math.floor(now / DAY), now, { update: update(true), alerts: [{ ...al, acknowledged: true }] });
  assert.equal(V.deadlineNeeds(seen), false);
  // Eight days before, and three: the node says nothing, nor does the page.
  for (const days of [8, 3]) {
    const early = V.FORK_HORIZON - days * DAY + 20 * 3600;
    const E = finalDay(Math.floor(early / DAY), early, { update: update(true) });
    assert.equal(V.deadlineNeeds(E), false);
    const te = words(V.today(E, actions()));
    assert.doesNotMatch(te, /15 Jan|signs until|stops reading|Install 0\.1\.1 before/, te);
  }
});

test("Today says the urgent or unsafe release's step, never Nothing to do", () => {
  store.clear();
  const day = D1 + 13;
  for (const u of [update(true, { state: "URGENT" }), update(true, { state: "URGENT", unsafe_reason: "After a restart it can sign one day twice." })]) {
    const v = V.today(finalDay(day, day * DAY + 20 * 3600, { update: u }), actions());
    assert.doesNotMatch(words(v), /Nothing to do/);
    assert.equal(v.top.status, "need");
    assert.ok(all(v.main, ".updateact").length === 1);
  }
});

test("Today points to History, never Nothing to do, while an alert needs the holder", () => {
  store.clear();
  const day = D1 + 13;
  const now = day * DAY + 20 * 3600;
  // The node's codes and levels (driver.rs): a signing record that refuses
  // for good is AL1; a daily report not signed is REPORT_UNSIGNED.
  const alert = (message, code = "SIGNER_STATE", level = "AL1") => ({ code, level, cycle_day: day - 1, message, raised_unix: now - 3600, acknowledged: false });
  const S = finalDay(day, now, { alerts: [alert("Key 9f3a2c71 didn't sign that day, because its signing record is missing")] });
  assert.equal(P.needsYou(S.status.alerts), 1);
  const v = V.today(S, actions());
  const t = words(v);
  assert.doesNotMatch(t, /Nothing to do/);
  assert.match(t, /See what needs you/);
  assert.equal(all(v.main, "a.btn").find((a) => /See what needs you/.test(textOf(a))).getAttribute("href"), "/history");
  assert.equal(v.top.status, "need");
  // a report that wasn't signed needs nobody: nothing to do
  const quiet = V.today(finalDay(day, now, { alerts: [alert("This computer couldn't sign its daily report", "REPORT_UNSIGNED", "AL2")] }), actions());
  assert.match(words(quiet), /Nothing to do\./);
  assert.notEqual(quiet.top.status, "need");
});

test("the page after authorizing says Nothing to do only while nothing needs the holder", () => {
  store.clear();
  const T = D1 + 12;
  const mk = (u) => {
    const st = status({ today: T, history: "NETWORK_AGREED", peers: 8, now: T * DAY + 15 * 3600, cycles: [rec(T, "OPEN", { waiting: "WAITING_HISTORY" })] });
    st.keys[0].standing = "AUTHORIZED_LATER";
    st.keys[0].counts_from_day = T + 1;
    if (u) st.update = u;
    return state(st, { grants: [grant({ from: T + 1 })], recent: [] });
  };
  assert.match(words(U.peak(mk(null), actions())), /Go to Today Nothing to do\./);
  const urgent = words(U.peak(mk(update(true, { state: "URGENT", unsafe_reason: "After a restart it can sign one day twice." })), actions()));
  assert.match(urgent, /Go to Today/);
  assert.doesNotMatch(urgent, /Nothing to do/);
});

test("History's headline says nothing needs the holder without a count of alerts", () => {
  store.clear();
  const T = D1 + 13;
  const now = T * DAY + 3 * 3600;
  const err = rec(T, "NOT_SIGNED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "DUAL_RUN_MISMATCH" })], cert: cert(T, { acc: 4, sw: 70 }) });
  const st = status({ today: T, grantedFor: ACCOUNT, now, cycles: [err], alerts: [{ code: "DUAL_RUN_MISMATCH", level: "AL2", cycle_day: T, message: "held back", raised_unix: now - 600, acknowledged: false }] });
  const S = state(st, authorized);
  S.alerts = st.alerts;
  const v = P.history(S, actions());
  assert.equal(textOf(all(v.main, "h1")[0]), "Nothing needs you.");
  assert.doesNotMatch(words(v), /1 alert\./);
});

test("automatic time is turned on in the CLI's words on each system, on Today and in History", async () => {
  store.clear();
  const { readFileSync } = await import("node:fs");
  const cli = readFileSync(new URL("../../validator/src/status.rs", import.meta.url), "utf8");
  const T = D1 + 13;
  const want = { macos: "Turn on automatic time in System Settings › General › Date & Time.", windows: "Turn on automatic time in Settings › Time & language.", linux: "Turn on automatic time (timedatectl set-ntp true)." };
  for (const [os, fix] of Object.entries(want)) {
    // the same words as validator status.rs clock_fix, which adds the full stop
    assert.ok(cli.includes(`"${fix.replace(/\.$/, "")}"`), `status.rs says ${fix}`);
    const st = status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 3 * 3600, cycles: [rec(T, "OPEN")] });
    st.clock = { health: "OFF", offset_secs: 600, scale: 1 };
    const S = state(st, { ...authorized, setup: { detected_mode: "home", reason: "", os, device: os === "linux" ? "Desktop" : "PC", headless: false, cores: 8, ram_gb: 16, disk_free_gb: 412, tier: "GOOD", continent_guess: "EUROPE", own_node_found: false, key_password: false, forget_password: false, configurable: [], settings: null } });
    assert.ok(words(V.today(S, actions())).includes(`It won't sign until the clock is right. ${fix}`), os);
    assert.ok(P.alertText({ code: "CLOCK", level: "AL2", message: "off", acknowledged: false }, S).endsWith(`so it won't sign. ${fix}`), os);
  }
});
