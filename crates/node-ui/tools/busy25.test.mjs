// rc.25: the page sends one request per endpoint at a time. It refreshes
// every second, and a read that came due again while the one before still
// waited was sent again: the requests stacked up until the validator's 64
// page connections were all taken, and the app's check of the service was
// answered "busy" ("The validator service is not answering", a tester on
// Windows). Here app.js runs as the page runs it, against a node whose
// answers stop coming.
//
//   node --test crates/node-ui/tools/busy25.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf } from "./dom.mjs";
import { status } from "./fixtures.mjs";

const { win } = installDom();
// What app.js reaches for as it starts, beyond the shim: its root, the
// document's and the window's events, the timers it keeps, history.
const root = document.createElement("div");
document.getElementById = (id) => (id === "app" ? root : null);
document.addEventListener = () => {};
document.querySelector = () => null;
document.visibilityState = "visible";
const intervals = [];
win.setInterval = (f) => intervals.push(f);
// The window's events: a focus reads everything again, forced (app.js wake).
const listeners = {};
win.addEventListener = (t, f) => { (listeners[t] = listeners[t] || []).push(f); };
win.scrollTo = () => {};
win.removeEventListener = () => {};
globalThis.history = { replaceState() {}, pushState() {} };
globalThis.requestAnimationFrame = () => 0;
globalThis.cancelAnimationFrame = () => {};
location.hash = "";
// lib.js's 30 s give-up timer must not keep the test running.
const realTimeout = globalThis.setTimeout;
globalThis.setTimeout = (f, ms, ...a) => {
  const t = realTimeout(f, ms, ...a);
  if (t && t.unref) t.unref();
  return t;
};

// The page's clock, moved by hand.
let clock = Date.now();
Date.now = () => clock;

// The node: every request kept; status and keys answer until `stalled`
// names them, then never; `held` answers one when the test says.
const sent = [];
const stalled = new Set();
const held = {};
const ok = (body) => ({ ok: true, status: 200, json: async () => body });
const none = { ok: false, status: 404, json: async () => ({ error: "not here" }) };
const st = status({});
// The fields this release's node always sends (views.js missingField).
st.tor = { ...st.tor, use: "READY" };
st.data = { ...st.data, history_held: true };
globalThis.fetch = (path) => {
  sent.push(path);
  const name = String(path).split("?")[0];
  if (stalled.has(name)) return new Promise(() => {});
  if (held[name]) return held[name]();
  if (name === "/api/v1/session") return Promise.resolve(ok({ mode: "node", reads: true, admin: true, csrf: "c" }));
  if (name === "/api/v1/status") return Promise.resolve(ok(JSON.parse(JSON.stringify(st))));
  if (name === "/api/v1/keys") return Promise.resolve(ok({ keys: [] }));
  return Promise.resolve(none);
};
const settle = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
const count = (name) => sent.filter((p) => String(p).split("?")[0] === name).length;

await import("../assets/app.js");
await settle();

test("the page has started and refreshes every second", () => {
  assert.ok(count("/api/v1/session") >= 1);
  assert.equal(count("/api/v1/status"), 1);
  assert.equal(intervals.length, 2, "the clock's tick and the refresh");
});

test("Balance refreshes the estimate, daily awards and transfers independently", async (t) => {
  const { stories } = JSON.parse(readFileSync(new URL("./fakechain.json", import.meta.url), "utf8"));
  const { chain, awards, days } = stories.awardslinear;
  let estimate, daily, transfers;
  held["/api/v1/chain"] = async () => ok(chain);
  held["/api/v1/awards"] = async () => ok({ ...awards, today: { ...awards.today, estimate } });
  held["/api/v1/awards/days"] = async () => ok(daily);
  held["/api/v1/transfers"] = async () => ok(transfers);
  const visit = async (path) => {
    location.pathname = path;
    for (const f of listeners.popstate) f();
    await settle();
  };
  const refresh = async (ms) => {
    clock += ms;
    intervals[1]();
    await settle();
  };
  t.after(async () => {
    delete held["/api/v1/chain"];
    delete held["/api/v1/awards"];
    delete held["/api/v1/awards/days"];
    delete held["/api/v1/transfers"];
    await visit("/");
  });
  for (const path of ["/account", "/awards"]) {
    estimate = awards.today.estimate;
    daily = { ...days, days: days.days.slice(1) };
    transfers = stories.awardslinear.transfers;
    clock += 61000; // Both paths share the same refresh timers.
    await visit(path);
    assert.match(textOf(root), /Today so far · About 8,200/);
    estimate = "9500000000000000000000";
    await refresh(11000);
    assert.match(textOf(root), /Today so far · About 9,500/);

    await t.test(`${path} shows a new transfer`, async () => {
      assert.match(textOf(root), /Nothing sent or received yet/);
      transfers = stories.awards.transfers;
      await refresh(6000);
      assert.match(textOf(root), /Sent to/);
    });
    await t.test(`${path} shows the latest daily award`, async () => {
      assert.doesNotMatch(textOf(root), /13,608\.07/);
      daily = days;
      await refresh(61000);
      assert.match(textOf(root), /13,608\.07/);
    });
  }
});

test("a forced read waits for the one pending, then asks once for all the forced reads meanwhile", async () => {
  const refresh = intervals[1];
  let answer = null;
  held["/api/v1/status"] = () => new Promise((resolve) => { answer = () => resolve(ok(JSON.parse(JSON.stringify(st)))); });
  const before = count("/api/v1/status");
  clock += 6000;
  refresh();
  await settle();
  assert.equal(count("/api/v1/status") - before, 1, "one read waits");
  // The window comes into view three times meanwhile: each reads again,
  // forced, as after a change.
  for (let i = 0; i < 3; i++) {
    clock += 1500;
    for (const f of listeners.focus || []) f();
    await settle();
  }
  assert.ok((listeners.focus || []).length > 0, "app.js reads again on focus");
  assert.equal(count("/api/v1/status") - before, 1, "nothing more while one waits");
  delete held["/api/v1/status"];
  answer();
  await settle();
  assert.equal(count("/api/v1/status") - before, 2, "then one read, after the one that waited");
});

test("a status that never answers is asked once, however often the page refreshes", async () => {
  const refresh = intervals[1];
  stalled.add("/api/v1/status");
  const before = count("/api/v1/status");
  // A minute of refreshes, each 6 s on: the status is due at every one.
  for (let i = 0; i < 10; i++) {
    clock += 6000;
    refresh();
    await settle();
  }
  assert.equal(count("/api/v1/status") - before, 1, "one request, still waiting");
  // The other reads go on meanwhile.
  assert.ok(count("/api/v1/keys") >= 2);
});

test("so is any other read: the keys that stop answering are asked once", async () => {
  const refresh = intervals[1];
  stalled.add("/api/v1/keys");
  const before = count("/api/v1/keys");
  for (let i = 0; i < 10; i++) {
    clock += 16000;
    refresh();
    await settle();
  }
  assert.equal(count("/api/v1/keys") - before, 1);
});

test("once the waiting request ends, the read is sent again", async () => {
  // The browser gives up on a read after 30 s (lib.js READ_PATIENCE_MS):
  // a stalled fetch that then fails frees its endpoint.
  const refresh = intervals[1];
  stalled.clear();
  let fail;
  globalThis.fetch = ((inner) => (path) => {
    if (String(path).startsWith("/api/v1/session")) {
      sent.push(path);
      return new Promise((_, reject) => { fail = () => reject(new TypeError("aborted")); });
    }
    return inner(path);
  })(globalThis.fetch);
  const before = count("/api/v1/session");
  clock += 31000;
  refresh();
  await settle();
  clock += 31000;
  refresh();
  await settle();
  assert.equal(count("/api/v1/session") - before, 1, "one session read waits");
  fail();
  await settle();
  clock += 31000;
  refresh();
  await settle();
  assert.equal(count("/api/v1/session") - before, 2, "asked again after it ended");
});
