// A visible "Test Tor speed" button in the Network page's Tor section.
// The node runs the test (tor_speed_start, tor_speed_cancel, GET
// /api/v1/tor_speed); the page shows its progress with a Cancel, says in
// one line why it won't start, and gives the typical and slowest times for
// a vote and a small block over one Tor hop and four, three ways from
// rc.15 (as this validator runs Tor, through Snowflake, through an obfs4
// bridge), why a way didn't measure, the slow messages, and a "Copy
// results" text, line for line the CLI's. Nothing is sent anywhere by the
// page.
//
//   node --test crates/node-ui/tools/torspeed15.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const N = await import("../assets/network.js");
const T = await import("../assets/torspeed.js");
const V = await import("../assets/views.js");

const TODAY = 20770;
const NOW = TODAY * DAY + 15 * 3600;
// as the node measures: 10 messages a size a way, so the 99th is the
// slowest
const pct = (a, b) => ({ p50_ms: a, p95_ms: b, p99_ms: b, samples: 10, lost: 0 });
const set = (k) => ({
  one_hop: { vote: pct(380 * k, 1100 * k), block: pct(620 * k, 1500 * k), large: pct(1100 * k, 2900 * k) },
  four_hops: { vote: pct(900 * k, 2300 * k), block: pct(1400 * k, 3900 * k), large: pct(3000 * k, 7200 * k) },
  self_test_ms: 21000, first_connection_ms: 2400,
});
const way = (code, o = {}) => ({
  way: code,
  reach: code === "NODE" ? "DIRECT" : "BRIDGE",
  bridge: code === "SNOWFLAKE" ? "snowflake" : code === "OBFS4" ? "obfs4" : null,
  proxy: false,
  vanguards: "FULL",
  set: null, why: null, slow: [],
  ...o,
});
const RESULT = { finished_unix: NOW - 600, vote_bytes: 200, block_bytes: 2048, large_bytes: 16384,
  ways: [way("NODE", { set: set(1) }), way("SNOWFLAKE", { set: set(2) }), way("OBFS4", { set: set(1.5) })] };
const ALSO = "Copy results also copies the times for a large block (16 KB), how soon a new Tor address was reachable, and each slow message.";
const INTRO = "It times a vote and a small block through Tor, to one validator and through four in a row. It tries three ways: this validator's own Tor, a Snowflake bridge and an obfs4 bridge. It takes about 8 to 9 minutes, 15 at most.";
const withWays = (...ws) => ({ ...RESULT, ways: ws });

function page(torSpeed, o = {}) {
  const S = state(status({ today: TODAY, now: NOW }));
  S.path = "/network";
  S.torSpeed = torSpeed;
  if (o.why) S.torSpeedWhy = { why: o.why, at: `${torSpeed.state}:${torSpeed.started_unix ?? ""}` };
  return S;
}
const box = (S, a = actions()) => N.network(S, a).main.querySelector(".tspeedbox");
const words = (S, a) => textOf(box(S, a)).replace(/ /g, " ");
const button = (el, name) => all(el, "button").find((b) => textOf(b) === name);

test("a node without the test: nothing; a page that can only look: the result, never a button", () => {
  store.clear();
  assert.equal(box(page(null)), null);
  const S = page({ state: "IDLE" });
  S.session.admin = false;
  assert.equal(box(S), null);
  S.torSpeed = { state: "RUNNING", step: "NODE", done: 3, total: 90 };
  assert.equal(words(S), "Testing Tor speed Now through this validator's Tor. 3 of 90 messages measured.");
  S.torSpeed = { state: "DONE", result: RESULT };
  assert.match(words(S), /Copy results Copy results also copies/);
  assert.equal(button(box(S), "Test again"), undefined);
});

test("before any test: a heading, the three ways and how long it takes, and the button", () => {
  store.clear();
  const S = page({ state: "IDLE", done: 0, total: 0 });
  assert.equal(words(S), `Tor speed ${INTRO} Test Tor speed`);
  const sec = all(N.network(S, actions()).main, "section").find((x) => x.querySelector(".tspeedbox"));
  assert.match(textOf(sec.querySelector("h2")), /^How this computer is connected$/);
});

test("Test Tor speed asks the node; a refusal is one line, word for word", async () => {
  store.clear();
  for (const [why, line] of [
    ["SIGN_FIRST", "Try again after your validator signs today."],
    ["NO_TOR", "This validator doesn't use Tor."],
    ["TOR_NOT_READY", "Tor isn't ready yet."],
    ["RUNNING", "A test is already running."],
    ["UNKNOWN", "The validator didn't start the test."],
  ]) {
    const S = page({ state: "IDLE", done: 0, total: 0 });
    const a = actions();
    a.control = async (c) => { a.calls.push(["control", c]); return { reply: "tor_speed_refused", why }; };
    await button(box(S, a), "Test Tor speed").listeners.click[0]({ currentTarget: null });
    assert.deepEqual(a.calls, [["control", { command: "tor_speed_start" }]]);
    assert.equal(S.torSpeedWhy.why, why);
    assert.ok(words(S).endsWith(`Test Tor speed ${line}`), why);
  }
  const S = page({ state: "IDLE", done: 0, total: 0 }, { why: "NO_TOR" });
  const a = actions();
  a.control = async (c) => { a.calls.push(["control", c]); return { reply: "tor_speed_started" }; };
  await button(box(S, a), "Test Tor speed").listeners.click[0]({});
  assert.equal(S.torSpeedWhy, null);
  // refused after a finished test: under the buttons, never between them
  const S2 = page({ state: "DONE", started_unix: NOW - 900, result: RESULT }, { why: "SIGN_FIRST" });
  const el = box(S2);
  assert.ok(!all(el.querySelector("div.btns"), "p").length);
  assert.match(textOf(el), /Copy results Test again Try again after your validator signs today\. Copy results also copies/);
});

test("without Tor here there's no test to run, so no card; a refusal goes once the test's state moves on", () => {
  store.clear();
  const S = page({ state: "IDLE", done: 0, total: 0 });
  S.status.tor = { ...S.status.tor, enabled: false, state: "OFF" };
  assert.equal(box(S), null);
  const S2 = page({ state: "IDLE", done: 0, total: 0 }, { why: "SIGN_FIRST" });
  assert.match(words(S2), /Try again after your validator signs today\.$/);
  S2.torSpeed = { state: "DONE", started_unix: NOW - 500, result: RESULT };
  assert.doesNotMatch(words(S2), /Try again/);
});

test("the keyboard goes to Cancel when a test starts, never later than a few seconds", async () => {
  store.clear();
  const S = page({ state: "IDLE", done: 0, total: 0 });
  const a = actions();
  let seen = null;
  a.control = async () => { seen = S.torFocus && S.torFocus.id; return { reply: "tor_speed_started" }; };
  await button(box(S, a), "Test Tor speed").listeners.click[0]({});
  assert.equal(seen, "tspeed-cancel", "aimed before the node answers");
  a.control = async () => ({ reply: "tor_speed_refused", why: "TOR_NOT_READY" });
  await button(box(S, a), "Test Tor speed").listeners.click[0]({});
  assert.equal(S.torFocus, null);
  S.torFocus = { id: "tspeed-cancel", until: Date.now() - 1 };
  box(S);
  assert.equal(S.torFocus, null);
});

test("while it runs: the way it measures now, plain progress and a Cancel", () => {
  store.clear();
  const S = page({ state: "RUNNING", started_unix: NOW - 60, step: "NODE", done: 4, total: 90, eta_secs: 450 });
  assert.equal(words(S), "Testing Tor speed Now through this validator's Tor. 4 of 90 messages measured. About 8 minutes left. Cancel");
  const a = actions();
  button(box(S, a), "Cancel").click();
  assert.deepEqual(a.calls, [["control", { command: "tor_speed_cancel" }]]);
  S.torSpeed = { ...S.torSpeed, step: "SNOWFLAKE", done: 40, eta_secs: 230 };
  assert.equal(words(S), "Testing Tor speed Now through Snowflake. 40 of 90 messages measured. About 4 minutes left. Cancel");
  S.torSpeed = { ...S.torSpeed, step: "OBFS4", done: 80, eta_secs: 40 };
  assert.match(words(S), /^Testing Tor speed Now through an obfs4 bridge\. 80 of 90 messages measured\. About a minute left\./);
});

test("the result: a row per way, one hop and four, typical and slowest, the validator's own way named", () => {
  store.clear();
  const el = box(page({ state: "DONE", done: 90, total: 90, result: RESULT }));
  assert.equal(textOf(el).replace(/ /g, " "), [
    "Tor speed Fri 13 Nov, 14:50 UTC",
    "One Tor hop: a message from one validator to another. Four hops: passed on by four validators in a row, as a vote crosses the network. Each cell gives the typical time, then the slowest.",
    "One Tor hop Four hops",
    "A vote (200 bytes) This validator's Tor directly, full vanguards 0.4 · 1.1 s 0.9 · 2.3 s Snowflake 0.8 · 2.2 s 1.8 · 4.6 s An obfs4 bridge 0.6 · 1.7 s 1.4 · 3.5 s",
    "A small block (2 KB) This validator's Tor 0.6 · 1.5 s 1.4 · 3.9 s Snowflake 1.2 · 3.0 s 2.8 · 7.8 s An obfs4 bridge 0.9 · 2.3 s 2.1 · 5.9 s",
    "Copy results Test again",
    ALSO,
  ].join(" "));
  assert.equal(all(el, "table").length, 1);
  // a measurement with no messages through: not measured, never 0.0 s
  const none = withWays(way("NODE", { set: { ...set(1), one_hop: { ...set(1).one_hop, vote: { ...pct(0, 0), samples: 0 } } } }), RESULT.ways[1], RESULT.ways[2]);
  assert.match(words(page({ state: "DONE", result: none })), /A vote \(200 bytes\) This validator's Tor directly, full vanguards – 0\.9 · 2\.3 s/);
  assert.match(T.resultText(none, "x"), /\nVote: one hop not measured; four hops/);
  // a rack's lite vanguards, through a proxy
  const rack = withWays(way("NODE", { set: set(1), vanguards: "LITE", proxy: true }), RESULT.ways[1], RESULT.ways[2]);
  assert.match(words(page({ state: "DONE", result: rack })), /This validator's Tor through a proxy, lite vanguards/);
});

test("a way that didn't measure gets one row saying why, in the agreed words", () => {
  store.clear();
  for (const [why, line] of [
    ["NO_SERVICE", "a test service couldn't be reached within 2 minutes"],
    ["LINK_LOST", "a test connection through Tor dropped"],
    ["NO_BRIDGE", "no built-in bridge answered"],
    ["NO_LINE", "this validator has no such bridge"],
    ["NOT_CONNECTED", "it couldn't connect to Tor through that bridge"],
    ["SIGNING", "a vote was due"],
    ["TOR_LOST", "Tor stopped carrying traffic"],
    ["TIME_UP", "it ran out of time"],
    ["CANCELLED", "you stopped it"],
    ["ERROR", "something went wrong"],
  ]) {
    const r = withWays(RESULT.ways[0], RESULT.ways[1], way("OBFS4", { why }));
    const t = words(page({ state: "DONE", result: r }));
    assert.ok(t.includes(`An obfs4 bridge Not measured: ${line}.`), `${why}: ${t}`);
    assert.equal((t.match(/An obfs4 bridge/g) || []).length, 1, "one row, not one a size");
  }
  const proxy = withWays(RESULT.ways[0], way("SNOWFLAKE", { why: "PROXY" }), RESULT.ways[2]);
  assert.match(words(page({ state: "DONE", result: proxy })), /Snowflake Not measured: Snowflake can't go through your proxy\./);
  // the validator's own Tor goes through Snowflake: measured once
  const same = withWays(way("NODE", { set: set(1), reach: "BRIDGE", bridge: "snowflake" }), way("SNOWFLAKE", { why: "SAME_AS_NODE" }), RESULT.ways[2]);
  const t = words(page({ state: "DONE", result: same }));
  assert.match(t, /This validator's Tor through a bridge \(Snowflake\), full vanguards/);
  assert.match(t, /Snowflake The same as this validator's Tor \(it goes through Snowflake\)\./);
  const same4 = withWays(RESULT.ways[0], RESULT.ways[1], way("OBFS4", { why: "SAME_AS_NODE" }));
  assert.match(words(page({ state: "DONE", result: same4 })), /An obfs4 bridge The same as this validator's Tor \(it goes through an obfs4 bridge\)\./);
});

test("slow and lost messages: one line a way, how many and the slowest that arrived", () => {
  store.clear();
  const lossy = { ...set(2), four_hops: { ...set(2).four_hops, vote: { ...pct(1800, 4600), samples: 8, lost: 2 } } };
  const r = withWays(
    way("NODE", { set: set(1) }),
    way("SNOWFLAKE", { set: lossy, slow: [{ size: "vote", ms: 41200, hop: 3, arrived: true }, { size: "block", ms: 6300, hop: 2, arrived: true }, { size: "vote", ms: 52000, hop: 4, arrived: false }] }),
    // a way that ended LINK_LOST keeps the slow messages that broke it
    way("OBFS4", { why: "LINK_LOST", slow: [{ size: "vote", ms: 34000, hop: 2, arrived: true }, { size: "block", ms: 31000, hop: 1, arrived: false }] }));
  const t = words(page({ state: "DONE", result: r }));
  assert.match(t, /Through Snowflake: 3 of 30 messages took over 5 s, the slowest 6\.3 s; 2 didn't arrive within 30 s, so the times leave them out\./);
  assert.match(t, /Through an obfs4 bridge: 2 messages took over 5 s\./);
  assert.doesNotMatch(t, /Through this validator's Tor:/, "nothing slow, nothing said");
  const text = T.resultText(r, "x");
  assert.match(text, /\nSlow messages through Snowflake: a vote at hop 3 took 41\.2 s \(didn't arrive within 30 s\); a small block at hop 2 took 6\.3 s; a vote at hop 4 never arrived \(at least 52\.0 s\)\./);
  assert.match(text, /\nSlow messages through an obfs4 bridge: a vote at hop 2 took 34\.0 s \(didn't arrive within 30 s\); a small block at hop 1 never arrived \(at least 31\.0 s\)\.$/);
  assert.match(text, /\nVote: one hop 0\.8 s \/ 2\.2 s; four hops 1\.8 s \/ 4\.6 s \(2 of 10 didn't arrive\)\n/);
});

test("how a way reached Tor, in a few words", () => {
  assert.equal(T.reachWords({ reach: "DIRECT", proxy: false }), "directly");
  assert.equal(T.reachWords({ reach: "DIRECT", proxy: true }), "through a proxy");
  assert.equal(T.reachWords({ reach: "BRIDGE", bridge: "snowflake", proxy: true }), "through a bridge (Snowflake) and a proxy");
  assert.equal(T.reachWords({ reach: "BRIDGE", bridge: "configured", proxy: true }), "through your own bridges and a proxy");
  assert.equal(T.reachWords({ reach: "BRIDGE", bridge: "obfs4" }), "through a bridge (obfs4)");
  assert.equal(T.secs(14200), "14 s");
  // Tenths half up, as the CLI's secs (crates/validator/src/torspeed.rs).
  assert.deepEqual([1250, 1249, 1350, 50, 9949].map(T.secs), ["1.3 s", "1.2 s", "1.4 s", "0.1 s", "9.9 s"]);
});

test("Copy results: a short text, nothing about the holder, put on this computer's clipboard only", async () => {
  store.clear();
  const text = T.resultText(RESULT, "0.1.0-rc.15");
  assert.equal(text, [
    "Tor speed, 6529 Validator 0.1.0-rc.15, Fri 13 Nov, 14:50 UTC",
    "Times: typical / slowest, over 10 messages each.",
    "As this validator runs Tor (directly, full vanguards):",
    "Vote: one hop 0.4 s / 1.1 s; four hops 0.9 s / 2.3 s",
    "Small block: one hop 0.6 s / 1.5 s; four hops 1.4 s / 3.9 s",
    "Large block: one hop 1.1 s / 2.9 s; four hops 3.0 s / 7.2 s",
    "A new Tor address was reachable after 21.0 s; a first connection took 2.4 s.",
    "Through Snowflake:",
    "Vote: one hop 0.8 s / 2.2 s; four hops 1.8 s / 4.6 s",
    "Small block: one hop 1.2 s / 3.0 s; four hops 2.8 s / 7.8 s",
    "Large block: one hop 2.2 s / 5.8 s; four hops 6.0 s / 14.4 s",
    "A new Tor address was reachable after 21.0 s; a first connection took 2.4 s.",
    "Through an obfs4 bridge:",
    "Vote: one hop 0.6 s / 1.7 s; four hops 1.4 s / 3.5 s",
    "Small block: one hop 0.9 s / 2.3 s; four hops 2.1 s / 5.9 s",
    "Large block: one hop 1.7 s / 4.4 s; four hops 4.5 s / 10.8 s",
    "A new Tor address was reachable after 21.0 s; a first connection took 2.4 s.",
  ].join("\n"));
  assert.doesNotMatch(text, /0x|onion|\d+\.\d+\.\d+\.\d+|Greece|Europe|Mac mini/);
  const copied = [];
  const nav = globalThis.navigator;
  Object.defineProperty(globalThis, "navigator", { value: { clipboard: { writeText: async (t) => { copied.push(t); } } }, configurable: true });
  try {
    const S = page({ state: "DONE", result: RESULT });
    const b = button(box(S), "Copy results");
    await b.listeners.click[0]({ currentTarget: b });
    assert.equal(copied.length, 1);
    assert.match(copied[0], /^Tor speed, 6529 Validator /);
    assert.equal(textOf(b), "Copied");
  } finally {
    Object.defineProperty(globalThis, "navigator", { value: nav, configurable: true });
  }
});

// The CLI's own fixtures (crates/validator/src/torspeed.rs tests): the
// page's copied text is its lines.
// 40 one-hop times a size and 10 through the four, as a way makes them, and
// a measured large block, as the CLI's fixture has them
const p3 = (a, b, c, n) => ({ p50_ms: a, p95_ms: b, p99_ms: c, samples: n, lost: 0 });
const tt = (x, n) => ({ vote: p3(x, x * 2, x * 3, n), block: p3(x + 100, x * 2 + 100, x * 3 + 100, n), large: p3(x + 200, x * 2 + 200, x * 3 + 200, n) });
const cliSet = () => ({ one_hop: tt(400, 40), four_hops: tt(900, 10), self_test_ms: 8100, first_connection_ms: 5000 });
const cliResult = () => ({ finished_unix: 1_794_141_000, vote_bytes: 200, block_bytes: 2048, large_bytes: 16384,
  ways: [way("NODE", { set: cliSet() }), way("SNOWFLAKE", { set: cliSet() }), way("OBFS4", { why: "NO_BRIDGE" })] });

test("the copied text is the CLI's, line for line (the_text_is_the_pages_copy)", () => {
  const r = cliResult();
  r.ways[1].slow = [{ size: "vote", ms: 41200, hop: 3, arrived: true }, { size: "block", ms: 6300, hop: 2, arrived: true }];
  const lines = T.resultText(r, "0.1.0-rc.15").split("\n");
  assert.match(lines[0], /^Tor speed, 6529 Validator 0\.1\.0-rc\.15, .* UTC$/);
  assert.equal(lines[1], "Times: typical / slowest, over 10 messages each.");
  assert.equal(lines[2], "As this validator runs Tor (directly, full vanguards):");
  assert.equal(lines[3], "Vote: one hop 0.4 s / 1.2 s; four hops 0.9 s / 2.7 s");
  assert.equal(lines[4], "Small block: one hop 0.5 s / 1.3 s; four hops 1.0 s / 2.8 s");
  assert.equal(lines[5], "Large block: one hop 0.6 s / 1.4 s; four hops 1.1 s / 2.9 s");
  assert.equal(lines[6], "A new Tor address was reachable after 8.1 s; a first connection took 5.0 s.");
  assert.equal(lines[7], "Through Snowflake:");
  assert.equal(lines[12], "Through an obfs4 bridge: not measured (no built-in bridge answered).");
  assert.equal(lines[13], "Slow messages through Snowflake: a vote at hop 3 took 41.2 s (didn't arrive within 30 s); a small block at hop 2 took 6.3 s.");
  assert.equal(lines.length, 14);
});

test("the CLI's other fixtures: the same way as the node, a message never arrived, lost messages, the proxy and a stop", () => {
  const r = cliResult();
  r.ways[1] = way("SNOWFLAKE", { why: "SAME_AS_NODE" });
  r.ways[0].slow = [{ size: "large", ms: 52000, hop: 4, arrived: false }];
  const text = T.resultText(r, "0.1.0-rc.15");
  assert.ok(text.includes("Through Snowflake: the same as this validator's Tor (it goes through Snowflake).\n"), text);
  assert.ok(text.includes("Slow messages through this validator's Tor: a large block at hop 4 never arrived (at least 52.0 s)."), text);
  const r2 = cliResult();
  r2.ways[0].set.four_hops.vote = { ...r2.ways[0].set.four_hops.vote, lost: 2, samples: 8 };
  r2.ways[1] = way("SNOWFLAKE", { why: "PROXY" });
  r2.ways[2] = way("OBFS4", { why: "CANCELLED" });
  const t2 = T.resultText(r2, "0.1.0-rc.15");
  assert.ok(t2.includes("; four hops 0.9 s / 2.7 s (2 of 10 didn't arrive)"), t2);
  assert.ok(t2.includes("Through Snowflake: not measured (Snowflake can't go through your proxy)."), t2);
  assert.ok(t2.includes("Through an obfs4 bridge: not measured (you stopped it)."), t2);
  // a vote stopped it: said in full, as the CLI says it
  assert.ok(T.resultText(withWays(RESULT.ways[0], way("SNOWFLAKE", { why: "SIGNING" }), way("OBFS4", { why: "SIGNING" })), "x")
    .includes("Through Snowflake: not measured (a vote was due, so it stopped itself)."));
});

test("a copy the browser refuses says so and shows the text to select", async () => {
  store.clear();
  const nav = globalThis.navigator;
  Object.defineProperty(globalThis, "navigator", { value: {}, configurable: true });
  try {
    const S = page({ state: "DONE", result: RESULT });
    const a = actions();
    let redraws = 0;
    a.rerender = () => { redraws++; };
    const b = button(box(S, a), "Copy results");
    await b.listeners.click[0]({ currentTarget: b });
    assert.equal(redraws, 1);
    const el = box(S);
    assert.ok(button(el, "Not copied"));
    assert.match(textOf(el.querySelector("pre.tspeedtext")), /^Tor speed, 6529 Validator .*\sTimes: typical \/ slowest/);
  } finally {
    Object.defineProperty(globalThis, "navigator", { value: nav, configurable: true });
  }
});

test("cancelled or stopped: said once, the ways measured kept", () => {
  store.clear();
  assert.equal(words(page({ state: "CANCELLED", done: 3, total: 90 })), "Tor speed Test cancelled. Test Tor speed");
  assert.equal(words(page({ state: "FAILED", failed_why: "SIGNING", done: 3, total: 90 })), "Tor speed The test stopped: a vote was due. Test Tor speed");
  assert.equal(words(page({ state: "FAILED", failed_why: "NO_SERVICE" })), "Tor speed The test stopped: a test service couldn't be reached within 2 minutes. Test Tor speed");
  assert.match(words(page({ state: "FAILED", failed_why: "ERROR", result: RESULT })), /^Tor speed .* The test stopped: something went wrong\. The times below are from the test before\./);
  // cancelled after the first way: its times, and why the rest have none
  const part = { ...withWays(RESULT.ways[0], way("SNOWFLAKE", { why: "CANCELLED" }), way("OBFS4", { why: "CANCELLED" })), finished_unix: NOW - 100 };
  const t = words(page({ state: "CANCELLED", started_unix: NOW - 400, result: part }));
  assert.match(t, /^Tor speed \S+ \d+ \w+, [\d:]+ UTC Test cancelled\. One Tor hop:/);
  assert.match(t, /Snowflake Not measured: you stopped it\. An obfs4 bridge Not measured: you stopped it\./);
  // cancelled before any way measured: the test before's
  assert.match(words(page({ state: "CANCELLED", started_unix: NOW - 60, result: RESULT })), /Test cancelled\. The times below are from the test before\./);
  // a result of an earlier release's shape is never drawn
  assert.equal(words(page({ state: "DONE", result: { finished_unix: NOW - 60, plain: set(1), vanguards: null } })), `Tor speed ${INTRO} Test Tor speed`);
});

// ---------------------------------------------------------------- no request
test("the Tor speed card makes no request of its own: drawing it in every state and pressing every button", async () => {
  store.clear();
  const calls = [];
  const saved = { fetch: globalThis.fetch, XMLHttpRequest: globalThis.XMLHttpRequest, WebSocket: globalThis.WebSocket, EventSource: globalThis.EventSource, navigator: globalThis.navigator, Image: globalThis.Image };
  globalThis.fetch = (...a) => { calls.push(["fetch", a]); return Promise.reject(new Error("no")); };
  globalThis.XMLHttpRequest = class { open(...a) { calls.push(["xhr", a]); } send() {} };
  globalThis.WebSocket = class { constructor(u) { calls.push(["ws", u]); } };
  globalThis.EventSource = class { constructor(u) { calls.push(["sse", u]); } };
  globalThis.Image = class { set src(u) { calls.push(["img", u]); } };
  Object.defineProperty(globalThis, "navigator", { value: { sendBeacon: (u) => { calls.push(["beacon", u]); return true; }, clipboard: { writeText: async () => {} } }, configurable: true });
  try {
    for (const v of [{ state: "IDLE", done: 0, total: 0 }, { state: "RUNNING", step: "SNOWFLAKE", done: 2, total: 90, eta_secs: 200 }, { state: "DONE", result: RESULT }, { state: "CANCELLED" }, { state: "FAILED", result: RESULT }]) {
      const S = page(v, { why: "SIGN_FIRST" });
      const a = actions();
      const el = T.torSpeed(S, a, V.machine(S), { version: "0.1.0-rc.15" });
      for (const b of all(el, "button")) for (const f of b.listeners.click || []) await f({ currentTarget: b, preventDefault() {} });
      assert.ok(a.calls.every(([k]) => k === "control"), "only the node, through its control call");
    }
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (k === "navigator") Object.defineProperty(globalThis, "navigator", { value: v, configurable: true });
      else globalThis[k] = v;
    }
  }
  assert.deepEqual(calls, []);
});

test("torspeed.js names no address and asks for nothing", () => {
  const src = readFileSync(new URL("../assets/torspeed.js", import.meta.url), "utf8")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/^\s*\/\/.*$/gm, "");
  assert.doesNotMatch(src, /\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon|new Image|import\s*\(|https?:\/\/|\/api\/|6529\.io/);
});

// ---------------------------------------------------------------- a bridge way's connection
// The CLI's fixture (torspeed.rs a_bridge_way_s_connection_is_said): a
// measured bridge way says how soon its own client got through; one that
// got through but reached no test service says the bridge worked.
test("a bridge way's connection, line for line as the CLI's", () => {
  const r = cliResult();
  r.ways[1].connected_ms = 3800;
  r.ways[2] = way("OBFS4", { why: "NO_SERVICE", connected_ms: 28000 });
  const lines = T.resultText(r, "0.1.0-rc.15").split("\n");
  assert.equal(lines[7], "Through Snowflake (connected in 3.8 s):");
  assert.equal(lines[12], "Through an obfs4 bridge: not measured (it connected in 28 s, but a test service couldn't be reached through it within 2 minutes).");
  // not connected: NO_SERVICE's own words; measured without it: no time
  r.ways[1].connected_ms = null;
  r.ways[2].connected_ms = null;
  const text = T.resultText(r, "0.1.0-rc.15");
  assert.ok(text.includes("\nThrough Snowflake:\n"), text);
  assert.ok(text.includes("Through an obfs4 bridge: not measured (a test service couldn't be reached within 2 minutes)."), text);
  // the times, in whole numbers on both sides
  assert.deepEqual([3800, 9949, 9950, 10000, 12499, 12500, 28000].map(T.secs), ["3.8 s", "9.9 s", "10 s", "10 s", "12 s", "13 s", "28 s"]);
});

test("on the card: how soon a measured bridge way connected, under its name once; a bridge that connected but reached no service says so", () => {
  store.clear();
  const r = withWays(RESULT.ways[0], { ...RESULT.ways[1], connected_ms: 3800 }, way("OBFS4", { why: "NO_SERVICE", connected_ms: 28000 }));
  const t = words(page({ state: "DONE", result: r }));
  assert.match(t, /A vote \(200 bytes\) This validator's Tor directly, full vanguards 0\.4 · 1\.1 s 0\.9 · 2\.3 s Snowflake connected in 3\.8 s 0\.8 · 2\.2 s/);
  assert.equal((t.match(/connected in 3\.8 s/g) || []).length, 1, "once, in the first group");
  assert.match(t, /An obfs4 bridge Not measured: it connected in 28 s, but a test service couldn't be reached through it within 2 minutes\./);
  // the validator's own way never shows a connection time
  const n = withWays({ ...RESULT.ways[0], connected_ms: 1200 }, RESULT.ways[1], RESULT.ways[2]);
  assert.doesNotMatch(words(page({ state: "DONE", result: n })), /This validator's Tor directly, full vanguards connected/);
});
