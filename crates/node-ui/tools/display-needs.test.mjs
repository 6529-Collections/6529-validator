// "Needs you" is the node's word on each alert (alerts[].needs_you, the
// node's table; inventory D7, LB7, LB16): the top bar's count,
// History's count, its rows' colour and button, and their words all follow
// it. Each test here fails on a page that kept its own list of codes, or
// its words for the old list (display review, slice 2b).
//
//   node --test crates/node-ui/tools/display-needs.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, rec, grant, outcome, status, state, actions } from "./fixtures.mjs";
import { needsOf } from "./nodeview.mjs";

const { win } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");

const T = V.MAINNET_FIRST_DAY + 12;
const NOW = T * DAY + 15 * 3600;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const alert = (code, level, o = {}) => ({ id: `${code}-${o.day ?? "x"}`, code, level, cycle_day: o.day ?? null, message: o.message ?? "", raised_unix: NOW - (o.age ?? 600), acknowledged: false, ...(o.needs !== undefined ? { needs_you: o.needs } : {}) });
// A signer whose day is open, with these alerts in its status and in
// History's own list.
function signer(alerts) {
  const st = status({ today: T, now: NOW, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "OPEN")], alerts });
  return state(st, { grants: [grant({ from: T - 5, state: "EFFECTIVE" })], alerts: st.alerts });
}
const history = (S) => P.history(S, actions());
// Every primary button or link: one per screen.
const primaries = (v) => all(v.main, ".btn-primary").map((a) => textOf(a));

test("a barred key needs the holder: the top bar and History count it (LB16)", () => {
  const S = signer([alert("KEY_BARRED", "AL1", { day: T })]);
  assert.equal(V.needsYou(S.status.alerts), 1);
  const v = history(S);
  assert.match(words(v), /1 alert\. 1 needs you\./);
  assert.deepEqual(primaries(v), ["Make a new key"]);
});

test("the node's word wins: a clock alert it says needs nothing isn't counted", () => {
  const S = signer([alert("CLOCK", "AL2", { needs: false })]);
  assert.equal(V.needsYou(S.status.alerts), 0);
  assert.doesNotMatch(words(history(S)), /needs? you\./);
});

test("an alert that fixes itself needs the holder only once it has lasted a day, and then says to report it", () => {
  const young = signer([alert("DATA_SOURCE", "AL2", { age: 23 * 3600 })]);
  assert.equal(V.needsYou(young.status.alerts), 0);
  const y = words(history(young));
  assert.match(y, /You don't need to do anything\./);
  assert.doesNotMatch(y, /needs? you\./);
  const old = signer([alert("DATA_SOURCE", "AL2", { age: 25 * 3600 })]);
  assert.equal(V.needsYou(old.status.alerts), 1);
  const o = words(history(old));
  assert.match(o, /1 alert\. 1 needs you\./);
  assert.match(o, /This computer hasn't been able to read Ethereum's data for more than a day\. It keeps trying\. Please report it/);
  assert.doesNotMatch(o, /don't need to do anything/);
});

test("a wallet with no TDH needs the holder for two days, as Today says; then its row is grey", () => {
  // The key the note is about doesn't count (the node's NOT_COUNTED).
  const notCounted = (S) => { Object.assign(S.status.keys[0], { granted_for: null, standing: "NOT_COUNTED" }); return S; };
  const S = notCounted(signer([alert("NO_TDH", "AL4", { day: T })]));
  assert.equal(V.needsYou(S.status.alerts), 1);
  const v = history(S);
  assert.match(words(v), /1 alert\. 1 needs you\./);
  assert.deepEqual(primaries(v), ["Sign again"]);
  // past its two days: no red Sign again under "What your validator did"
  const old = notCounted(signer([alert("NO_TDH", "AL4", { day: T - 3, age: 3 * DAY })]));
  assert.equal(V.needsYou(old.status.alerts), 0);
  const o = history(old);
  assert.doesNotMatch(words(o), /needs? you\./);
  assert.deepEqual(primaries(o), []);
  // rc.26: once the key counts, the note asks for nothing: no Sign again,
  // even while the node still says it needs the holder.
  const counts = signer([alert("NO_TDH", "AL4", { day: T })]);
  assert.equal(all(history(counts).main, "a").filter((a) => textOf(a) === "Sign again").length, 0);
});

test("the signer's own error it retries is no new key", () => {
  const S = signer([alert("SIGNER_STATE", "AL2", { day: T - 1 })]);
  assert.equal(V.needsYou(S.status.alerts), 0);
  const t = words(history(S));
  assert.match(t, /tries again by itself/);
  assert.doesNotMatch(t, /Replace this key|won't sign again/);
  // refused for good (AL1): it does need a new key
  const R = signer([alert("SIGNER_STATE", "AL1", { day: T - 1 })]);
  assert.equal(V.needsYou(R.status.alerts), 1);
  assert.deepEqual(primaries(history(R)), ["Replace this key"]);
});

// Every row of the node's table that can need the holder, at a time it
// does: History's words for it never say there is nothing to do, and say
// more than that an alert was raised.
test("no alert that needs the holder says there is nothing to do", () => {
  const rows = JSON.parse(readFileSync(new URL("../../../vectors/display/needs_you.json", import.meta.url), "utf8")).rows;
  const checked = [];
  for (const r of rows) {
    if (r.needs === "NEVER") continue;
    if (["UPDATE_DEADLINE", "UPDATE_URGENT", "UNSAFE_RELEASE"].includes(r.code)) continue; // the release check's own strip says these
    const age = r.needs.AFTER_HELD != null ? r.needs.AFTER_HELD + 60 : 600;
    const a = alert(r.code, r.level, { day: r.dated ? T : undefined, age, message: "The node's own words for it." });
    if (!needsOf(a, NOW)) continue;
    const S = signer([a]);
    const t = P.alertText(a, S);
    assert.doesNotMatch(t, /don't need to do anything|raised an alert/, `${r.code} ${r.level}: ${t}`);
    checked.push(r.code);
  }
  assert.ok(checked.length >= 15, checked.join(" "));
});

// ---------------------------------------------------------------- paused, with something that needs the holder
test("a record the node couldn't read: Today says the node paused it, and to check the keys first", () => {
  const S = signer([alert("SETTINGS", "AL1", { age: 60 })]);
  S.status.signing_paused = true;
  S.status.paused_unix = NOW - 60;
  const v = V.today(S, actions());
  const t = words(v);
  assert.doesNotMatch(t, /You paused it/, t.slice(0, 300));
  assert.match(t, /This computer couldn't read which keys are retired or stopped, so it paused signing\. Resume once your keys look right\./);
  const lede = textOf(all(v.main, "p.lede")[0] || v.main).split(/\s+/).filter(Boolean);
  assert.ok(lede.length <= 20, `lede ${lede.length} words`);
  assert.equal(all(v.main, "a.btn-primary").map((a) => a.getAttribute("href"))[0], "/keys");
  assert.deepEqual(primaries(v), ["Check your keys"], "one primary: the check, Resume beside it");
  assert.ok(all(v.main, ".btn").some((b) => textOf(b) === "Resume"), "Resume beside it");
  assert.equal(v.top.status, "need");
  assert.match(words(history(S)), /1 alert\. 1 needs you\./);
  // acknowledged, the node still paused it: never "You paused it"
  S.status.alerts[0].acknowledged = true;
  assert.doesNotMatch(words(V.today(S, actions())), /You paused it/);
});

test("signed, then paused by a record the node couldn't read: today counts, and who paused it is right", () => {
  const st = status({ today: T, now: NOW, grantedFor: ACCOUNT, lastSigned: T, cycles: [rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", published: T * DAY + 3600 })] })], alerts: [alert("SETTINGS", "AL1", { age: 60 })] });
  st.signing_paused = true;
  st.paused_unix = NOW - 60;
  const S = state(st, { grants: [grant({ from: T - 5, state: "EFFECTIVE" })], alerts: st.alerts });
  const v = V.today(S, actions());
  const t = words(v);
  assert.match(t, /Today's signature was made before signing was paused, so today counts\./, t.slice(0, 400));
  assert.doesNotMatch(t, /before you paused/);
  // one primary button: what needs the holder; Resume beside it
  assert.deepEqual(primaries(v), ["See what needs you"]);
  assert.ok(all(v.main, ".btn").some((b) => textOf(b) === "Resume"));
});

test("paused, with another alert that needs the holder: Resume, and the way to it", () => {
  const S = signer([alert("NO_MESH", "AL3", { age: 4 * 3600 })]);
  S.status.signing_paused = true;
  S.status.paused_unix = NOW - 600;
  const v = V.today(S, actions());
  assert.match(words(v), /You paused it/);
  const btns = all(v.main, ".btn").map((b) => textOf(b));
  assert.ok(btns.includes("Resume") && btns.some((b) => /See what needs you/.test(b)), btns.join(" | "));
  // what needs the holder first, as the pill and validator status put it
  assert.deepEqual(primaries(v), ["See what needs you"]);
  assert.equal(v.top.status, "need");
});

test("the held words of the hour-long alerts", () => {
  const peers = signer([alert("NO_PEERS", "AL3", { age: 2 * 3600 })]);
  assert.match(P.alertText(peers.status.alerts[0], peers), /^\*\*No other validator has been connected for more than an hour\.\*\* Without one, this computer can't send its signature or hear the others'\.$/);
  // its button says what to do (14 Nov: never the sentence too)
  const mesh = signer([alert("NO_MESH", "AL3", { age: 4 * 3600 })]);
  assert.match(P.alertText(mesh.status.alerts[0], mesh), /^\*\*For more than three hours no validator has passed signatures straight to this computer\.\*\* Restart the validator service\.$/);
  // young: what it does by itself, and when it would need the holder
  const young = signer([alert("NO_MESH", "AL3", { age: 600 })]);
  assert.match(P.alertText(young.status.alerts[0], young), /If this lasts more than three hours, restart the validator service\./);
});

test("the node's own deadline row, past the list's day, is dated since it; the horizon's line by when it was raised", async () => {
  const S = signer([alert("UPDATE_DEADLINE", "AL2", { message: "Install 0.1.1 from 6529.io/validator now. It signs again once you do." })]);
  S.status.update = { state: "AVAILABLE", check: true, current: "0.1.0-rc.5", listed: true, latest: "0.1.1", newer: true, download_url: "https://6529.io/validator", files: [], deadline_unix: NOW - 2 * DAY, unsafe_reason: null, severity: "normal" };
  const t = words(history(S));
  assert.match(t, /Since [A-Z][a-z]{2} \d+ [A-Z][a-z]{2}/, t.slice(0, 300));
  assert.doesNotMatch(t, /Before [A-Z][a-z]{2} \d+ [A-Z][a-z]{2}/, t.slice(0, 300));
  // The horizon's line (rc.25): no date of the row's own, its
  // words say the date, and Update is its button.
  // The node's horizon, two days ago, named in the line as the node names it.
  const L = await import("../assets/lib.js");
  const past = L.dayDate(Math.floor((NOW - 2 * DAY) / DAY), true);
  const line = `Update to 0.1.1: this validator stopped reading Ethereum on ${past}. It makes no daily signatures and has stopped following the chain.`;
  const H = signer([alert("UPDATE_DEADLINE", "AL2", { message: line, needs: true })]);
  H.status.update_by_unix = Math.floor((NOW - 2 * DAY) / DAY) * DAY;
  H.status.update = { ...S.status.update, deadline_unix: null };
  const v = history(H);
  const h = words(v);
  assert.ok(h.includes(line), h.slice(0, 400));
  assert.doesNotMatch(h, /(Since|Before) [A-Z][a-z]{2} \d+ [A-Z][a-z]{2}/, h.slice(0, 400));
  assert.ok(all(v.main, "a.btn").some((x) => textOf(x) === "Update" && x.getAttribute("href") === "/update"), "its Update button");
});

// ---------------------------------------------------------------- review 2e
test("History's row for a record the node couldn't read leads to Keys", () => {
  const S = signer([alert("SETTINGS", "AL1", { age: 60 })]);
  const v = history(S);
  assert.match(words(v), /This computer couldn't read which keys are retired or stopped, so it paused signing\. Resume once your keys look right\./);
  const b = all(v.main, "a.btn").find((a) => textOf(a) === "Check your keys");
  assert.ok(b, "its button");
  assert.equal(b.getAttribute("href"), "/keys");
});

test("a fresh clock recheck after a clock change keeps the alert without claiming an hour or a measured offset", () => {
  const st = status({ today: T, now: NOW, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "CLOSED", { waiting: "CLOCK" })], alerts: [alert("CLOCK", "AL2", { age: 1 })] });
  st.clock = { health: "UNKNOWN", offset_secs: null, scale: 1 };
  const S = state(st, { grants: [grant({ from: T - 5, state: "EFFECTIVE" })], alerts: st.alerts });
  assert.equal(V.needsYou(st.alerts), 1);
  const v = V.today(S, actions());
  assert.equal(v.top.status, "need");
  assert.doesNotMatch(words(v), /more than an hour|clock is off/);
  assert.match(words(v), /can't check its clock/);
  assert.match(P.alertText(st.alerts[0], S), /can't check its clock/);
  st.clock = { health: "OFF", offset_secs: 120, scale: 1 };
  assert.match(P.alertText(st.alerts[0], S), /clock is off/);
  assert.match(words(V.today(S, actions())), /2 minutes off/);
});

test("the clock that can't be checked: a note while young; past the hour, the step on Today", () => {
  const young = signer([alert("CLOCK", "AL3", { age: 600 })]);
  assert.equal(V.needsYou(young.status.alerts), 0);
  assert.match(P.alertText(young.status.alerts[0], young), /^This computer can't check its clock yet, so it doesn't sign\. It tries again by itself\./);
  // the day held for the clock, the alert two hours old
  const st = status({ today: T, now: NOW, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "CLOSED", { waiting: "CLOCK" })], alerts: [alert("CLOCK", "AL3", { age: 2 * 3600 })] });
  st.clock = { health: "UNKNOWN", offset_secs: null, scale: 1 };
  const S = state(st, { grants: [grant({ from: T - 5, state: "EFFECTIVE" })], alerts: st.alerts });
  assert.equal(S.status.day.state, "CLOCK");
  const v = V.today(S, actions());
  const t = words(v);
  assert.match(t, /This computer can't check its clock\. It hasn't been able to for more than an hour, so it doesn't sign\. Check its internet connection\./, t.slice(0, 300));
  assert.doesNotMatch(t, /Nothing to do/);
  assert.equal(v.top.status, "need");
  assert.match(P.alertText(S.status.alerts[0], S), /^\*\*This computer hasn't been able to check its clock against Ethereum's servers for more than an hour, so it doesn't sign\.\*\* Check its internet connection\.$/);
  // Held, the clock is the step itself: no "See what needs you" that
  // leads to the same alert.
  assert.deepEqual(primaries(v), []);
  // History: the held clock's row is rose, with the step.
  assert.equal(all(history(S).main, "svg.g.you").length, 1, "a rose row");
  assert.equal(all(history(S).main, "svg.g.bad").length, 0, "never red");
});

test("an acknowledged record the node couldn't read: still the node's pause, no longer 'Needs you'", () => {
  const S = signer([alert("SETTINGS", "AL1", { age: 60 })]);
  S.status.signing_paused = true;
  S.status.paused_unix = NOW - 60;
  S.status.alerts[0].acknowledged = true;
  const v = V.today(S, actions());
  assert.match(words(v), /couldn't read which keys are retired or stopped/);
  assert.notEqual(v.top.status, "need");
});

test("evidence of an old day that arrives late counts from the day it came (FOR_DAYS)", () => {
  const late = signer([alert("NO_TDH", "AL4", { day: T - 3, age: 60 })]);
  assert.equal(V.needsYou(late.status.alerts), 1);
});

test("the day waiting for the clock, not held yet: another alert that needs the holder gets its step", () => {
  const make = (alerts) => {
    const st = status({ today: T, now: NOW, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "CLOSED", { waiting: "CLOCK" })], alerts });
    st.clock = { health: "UNKNOWN", offset_secs: null, scale: 1 };
    return state(st, { grants: [grant({ from: T - 5, state: "EFFECTIVE" })], alerts: st.alerts });
  };
  const young = make([alert("CLOCK", "AL3", { age: 600 })]);
  const yv = V.today(young, actions());
  assert.notEqual(yv.top.status, "need");
  assert.deepEqual(primaries(yv), []);
  const both = make([alert("CLOCK", "AL3", { age: 600 }), alert("NO_PEERS", "AL3", { age: 2 * 3600 })]);
  assert.equal(both.status.day.state, "CLOCK");
  const v = V.today(both, actions());
  assert.deepEqual(primaries(v), ["See what needs you"]);
  assert.equal(v.top.status, "need");
});


test("History's rows: the young clock check is grey and quiet; Ethereum's data that won't open is red with the node's words", () => {
  const young = signer([alert("CLOCK", "AL3", { age: 600 })]);
  const y = history(young);
  assert.doesNotMatch(words(y), /needs? you\./);
  assert.equal(all(y.main, "svg.g.you, svg.g.bad").length, 0, "no red or rose row");
  const store = signer([alert("DATA_STORE", "AL2", { age: 60, message: "The validator can't open its Ethereum data. Another program may be using its folder, or its files may be damaged; the log says which. It tries again every 30 seconds." })]);
  const v = history(store);
  assert.match(words(v), /1 alert\. 1 needs you\./);
  assert.match(words(v), /Another program may be using its folder, or its files may be damaged; the log says which\./);
  assert.equal(all(v.main, "svg.g.bad").length, 1, "a red row");
});

test("Ethereum's data that won't open leads Today, before the history the status then can't read", () => {
  const st = status({ today: T, now: NOW, grantedFor: ACCOUNT, lastSigned: T - 1, history: "NONE", cycles: [rec(T, "OPEN")], alerts: [alert("DATA_STORE", "AL2", { age: 60, message: "The validator can't open its Ethereum data. Another program may be using its folder, or its files may be damaged; the log says which. It tries again every 30 seconds." })] });
  const S = state(st, { grants: [grant({ from: T - 5, state: "EFFECTIVE" })], alerts: st.alerts });
  assert.equal(S.status.day.state, "DATA_STORE");
  const v = V.today(S, actions());
  const t = words(v);
  assert.match(t, /This computer can't open its Ethereum data\. Another program holds its folder, or its files are damaged\. The log says which\. It tries again every 30 seconds\. Find the log at logs\/validator\.log in the data folder\./, t.slice(0, 300));
  assert.deepEqual(primaries(v), [], "a browser: nothing to press");
  // In the app's window: the log, one press away.
  const posted = [];
  S.session.app = true;
  win.ipc = { postMessage: (w) => posted.push(w) };
  try {
    const a = V.today(S, actions());
    assert.match(words(a), /Another program holds its folder, or its files are damaged\. The log says which\. It tries again every 30 seconds\./);
    assert.doesNotMatch(words(a), /Find the log at/);
    assert.deepEqual(primaries(a), ["Show the log"]);
    all(a.main, ".btn-primary")[0].click();
    assert.deepEqual(posted, ["show-log"]);
    // Paused as well: Resume beside it, the ghost, one primary only.
    S.status.signing_paused = true;
    S.status.paused_unix = S.status.now_unix - 60;
    const p = V.today(S, actions());
    assert.deepEqual(primaries(p), ["Show the log"]);
    assert.ok(all(p.main, ".btn-ghost").some((b) => /Resume/.test(textOf(b))), "Resume, the ghost");
  } finally {
    delete win.ipc;
    S.session.app = false;
    S.status.signing_paused = false;
  }
  assert.doesNotMatch(t, /Getting ready to sign|Looking for other validators|history/i, t.slice(0, 300));
  assert.equal(v.top.status, "need");
});

// History keeps one NOT_COUNTED row per day (the node raises it once per
// day), so its words never say "today" (final review).
test("an authorization that doesn't count: each day's row says so without 'today'", () => {
  const S = signer([alert("NOT_COUNTED", "AL4", { day: T - 1, age: 86_400 }), alert("NOT_COUNTED", "AL4", { day: T, age: 60 })]);
  for (const a of S.status.alerts) {
    assert.match(P.alertText(a, S), /^\*\*Your authorization doesn't count\.\*\* A newer one from another wallet in your identity replaced it/);
  }
  const t = words(history(S));
  assert.doesNotMatch(t, /doesn't count today/, t);
  assert.equal(t.match(/Your authorization doesn't count\./g).length, 2, t);
});
