// Test Tor speed's estimate of one Tor circuit's rate on each way's own path
// (TorSpeedWay.circuit_rate, rc.15's three ways): a row group of the ways
// table, the figure per way, with a line under the table on what a rate is
// and, where a bridge way gave one, whose path it is; "too fast to measure
// here" or "not measured" with no number; nothing for a way from a node
// before it was added. A line on the minimum only where the node holds a
// rate to one (min_bps), which it doesn't yet, and only on the validator's
// own way, its rate and the minimum reading apart. Copy results carries the
// same lines as `validator tor-speed`: each way's rate after its times, and
// what a rate is once, after the ways.
//
//   node --test crates/node-ui/tools/torspeedrate15.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const N = await import("../assets/network.js");
const T = await import("../assets/torspeed.js");

const TODAY = 20800;
const NOW = TODAY * DAY + 15 * 3600;
const pct = (a, b) => ({ p50_ms: a, p95_ms: b, p99_ms: b, samples: 40, lost: 0 });
const set = { one_hop: { vote: pct(410, 1200), block: pct(650, 1600), large: pct(1200, 3100) },
  four_hops: { vote: pct(950, 2400), block: pct(1500, 4100), large: pct(3200, 7500) }, self_test_ms: 23000, first_connection_ms: 2600 };
// the CLI's words (validator torspeed.rs RATE_IS) and the card's on a bridge's path
const IS = "Each rate is for that way's own path through Tor, not this computer's line speed, and often well below it.";
const PATH = "Through Snowflake or an obfs4 bridge, it is the path through that bridge, on a Tor connection the test opens for it, not this validator's own.";
// as the node makes it: the minimum unset (null) for now
const rate = (bps, min = null) => ({ state: bps == null ? "TOO_FAST" : "MEASURED", bps, min_bps: min });
const NOT = { state: "NOT_MEASURED", bps: null, min_bps: null };
const way = (code, o = {}) => ({
  way: code, reach: code === "NODE" ? "DIRECT" : "BRIDGE",
  bridge: code === "SNOWFLAKE" ? "snowflake" : code === "OBFS4" ? "obfs4" : null,
  proxy: false, vanguards: "FULL", set: null, why: null, slow: [], ...o,
});
// rates for NODE, SNOWFLAKE and OBFS4; undefined: the field left out, as
// a node before it was added writes a way
const result = (n, s, o) => ({ finished_unix: NOW - 300, vote_bytes: 200, block_bytes: 2048, large_bytes: 16384,
  ways: [["NODE", n], ["SNOWFLAKE", s], ["OBFS4", o]].map(([code, c]) => way(code, { set, ...(c === undefined ? {} : { circuit_rate: c }) })) });

function card(r) {
  const S = state(status({ today: TODAY, now: NOW }));
  S.path = "/network";
  S.torSpeed = { state: "DONE", result: r };
  return N.network(S, actions()).main.querySelector(".tspeedbox");
}
const words = (r) => textOf(card(r)).replace(/ /g, " ");
const esc = (s) => s.replace(/[.()]/g, "\\$&");
// the small-block group's last row, then the rate group
const AFTER = "An obfs4 bridge 0\\.7 · 1\\.6 s 1\\.5 · 4\\.1 s";

// node_api::torspeed::tests::the_rate_reads_in_mbit: from whole numbers,
// halves up, the decimals following the rounded value
test("the rate reads in Mbit/s as the CLI writes it, ties and the 1 Mbit/s boundary alike", () => {
  for (const [bps, text] of [
    [647360, "0.65"], [250000, "0.25"], [2589440, "2.6"], [125000, "0.13"], [625000, "0.63"], [1250000, "1.3"],
    [994999, "0.99"], [995000, "1.0"], [999999, "1.0"], [1000000, "1.0"], [0, "0.00"], [12340000, "12.3"],
  ]) assert.equal(T.mbit(bps), `${text} Mbit/s`, String(bps));
  assert.equal(T.RATE_IS, IS);
  assert.equal(T.RATE_PATH, PATH);
});

// node_api::torspeed::tests::a_rate_under_the_minimum_never_reads_as_it
test("a rate under the minimum and the minimum read apart, as the CLI writes them", () => {
  const apart = (a, b) => T.mbitApart(a, b).map((s) => s.replace(" Mbit/s", ""));
  assert.deepEqual(apart(249946, 250000), ["0.2499", "0.2500"]);
  assert.deepEqual(apart(249999, 250000), ["0.249999", "0.250000"]);
  assert.deepEqual(apart(240000, 250000), ["0.24", "0.25"]);
  assert.deepEqual(apart(1240000, 1249999), ["1.24", "1.25"]);
  assert.deepEqual(apart(994999, 995000), ["0.99", "1.0"]);
  assert.deepEqual(apart(250000, 250000), ["0.25", "0.25"]);
});

test("each way's rate in a row group of the table, under the times; what a rate is, and whose path a bridge's is, under the table", () => {
  store.clear();
  const t = words(result(rate(647360), rate(258944), rate(null)));
  assert.match(t, new RegExp(`${AFTER} One Tor circuit's rate, estimated This validator's Tor 0\\.65 Mbit/s Snowflake 0\\.26 Mbit/s An obfs4 bridge Too fast to measure here ${esc(IS)} ${esc(PATH)} Copy results`));
  assert.equal(all(card(result(rate(647360), rate(258944), rate(null))), "table").length, 1);
  assert.doesNotMatch(t, /minimum/);
});

test("only the node's way gave a figure: what a rate is, but no line on a bridge's path", () => {
  store.clear();
  const t = words(result(rate(647360), NOT, rate(null)));
  assert.match(t, new RegExp(`This validator's Tor 0\\.65 Mbit/s Snowflake Not measured An obfs4 bridge Too fast to measure here ${esc(IS)} Copy results`));
  assert.doesNotMatch(t, /path through that bridge/);
});

test("no way gave a figure: the rows say why, and nothing says what a rate is", () => {
  store.clear();
  const t = words(result(NOT, rate(null), NOT));
  assert.match(t, /One Tor circuit's rate, estimated This validator's Tor Not measured Snowflake Too fast to measure here An obfs4 bridge Not measured Copy results/);
  assert.doesNotMatch(t, /Mbit\/s|line speed/);
});

test("a way that didn't measure has no rate row; ways from before the rate: no group at all", () => {
  store.clear();
  const r = result(rate(647360), rate(258944), undefined);
  r.ways[2] = way("OBFS4", { why: "NO_BRIDGE" });
  assert.match(words(r), /This validator's Tor 0\.65 Mbit\/s Snowflake 0\.26 Mbit\/s An obfs4 bridge Not measured: no built-in bridge answered\./);
  const older = words(result(undefined, undefined, undefined));
  assert.match(older, new RegExp(`${AFTER} Copy results`));
  assert.doesNotMatch(older, /circuit's rate|line speed/);
});

test("with the minimum unset, as the node has it now, no rate is said to be under it", () => {
  store.clear();
  for (const bps of [1, 100000, 249946]) assert.doesNotMatch(words(result(rate(bps), rate(bps), rate(bps))), /minimum/, String(bps));
  assert.doesNotMatch(T.resultText(result(rate(1), rate(1), rate(1)), "x"), /minimum/);
});

test("a set minimum: the validator's own way under it says so in its cell, reading apart, one line under the table; at it, nothing", () => {
  store.clear();
  const t = words(result(rate(249946, 250000), rate(250000, 250000), rate(null)));
  assert.match(t, /This validator's Tor 0\.2499 Mbit\/s, under the minimum of 0\.2500 Mbit\/s Snowflake 0\.25 Mbit\/s An obfs4 bridge/);
  assert.match(t, new RegExp(`${esc(PATH)} Below the minimum, this validator may vote late\\. Copy results`));
  assert.equal((t.match(/under the minimum/g) || []).length, 1);
  assert.doesNotMatch(words(result(rate(250000, 250000), rate(null), NOT)), /minimum/);
});

test("the node's way above the minimum and a bridge way under it: nothing says the validator may vote late", () => {
  store.clear();
  const t = words(result(rate(647360, 250000), rate(249946, 250000), rate(100000, 250000)));
  assert.match(t, /This validator's Tor 0\.65 Mbit\/s Snowflake 0\.25 Mbit\/s An obfs4 bridge 0\.10 Mbit\/s/);
  assert.doesNotMatch(t, /minimum|vote late/);
  assert.doesNotMatch(T.resultText(result(rate(647360, 250000), rate(249946, 250000), rate(100000, 250000)), "x"), /minimum|vote late/);
});

// The CLI's own fixtures (crates/validator/src/torspeed.rs tests,
// each_way_says_its_rate_and_what_a_rate_is_comes_once and the two after it):
// the copied text is its lines.
const p3 = (a, b, c, n) => ({ p50_ms: a, p95_ms: b, p99_ms: c, samples: n, lost: 0 });
const tt = (x, n) => ({ vote: p3(x, x * 2, x * 3, n), block: p3(x + 100, x * 2 + 100, x * 3 + 100, n), large: p3(x + 200, x * 2 + 200, x * 3 + 200, n) });
const cliSet = () => ({ one_hop: tt(400, 40), four_hops: tt(900, 10), self_test_ms: 8100, first_connection_ms: 5000 });
const cli = (n, s) => ({ finished_unix: 1_794_141_000, vote_bytes: 200, block_bytes: 2048, large_bytes: 16384,
  ways: [way("NODE", { set: cliSet(), ...(n === undefined ? {} : { circuit_rate: n }) }),
    way("SNOWFLAKE", { set: cliSet(), ...(s === undefined ? {} : { circuit_rate: s }) }), way("OBFS4", { why: "NO_BRIDGE" })] });

test("Copy results carries the CLI's lines: each way's rate after its times, what a rate is once", () => {
  const both = cli(rate(647360), rate(258944));
  // Snowflake's large block at 900 ms (validator torspeed.rs, the same)
  both.ways[1].set.one_hop.large.p50_ms = 900;
  let lines = T.resultText(both, "0.1.0-rc.15").split("\n");
  assert.equal(lines[5], "Large block: one hop 0.6 s / 1.4 s; four hops 1.1 s / 2.9 s");
  assert.equal(lines[11], "Large block: one hop 0.9 s / 1.4 s; four hops 1.1 s / 2.9 s");
  assert.equal(lines[2], "As this validator runs Tor (directly, full vanguards):");
  assert.equal(lines[7], "One Tor circuit's rate, estimated: 0.65 Mbit/s.");
  assert.equal(lines[8], "Through Snowflake:");
  assert.equal(lines[13], "One Tor circuit's rate, estimated: 0.26 Mbit/s.");
  assert.equal(lines[14], "Through an obfs4 bridge: not measured (no built-in bridge answered).");
  assert.equal(lines[15], IS);
  assert.equal(lines.length, 16);
  // a_way_with_no_figure_says_why_and_an_older_one_says_nothing
  const none = T.resultText(cli(rate(null), NOT), "0.1.0-rc.15");
  lines = none.split("\n");
  assert.equal(lines[7], "One Tor circuit's rate, estimated: too fast to measure here.");
  assert.equal(lines[13], "One Tor circuit's rate: not measured.");
  assert.doesNotMatch(none, /Mbit\/s|line speed/);
  assert.equal(lines.length, 15);
  const older = T.resultText(cli(rate(null), undefined), "0.1.0-rc.15");
  assert.equal(older.split("\n").length, 14);
  assert.equal((older.match(/circuit's rate/g) || []).length, 1);
  assert.equal(T.resultText(cli(undefined, undefined), "0.1.0-rc.15").split("\n").length, 13);
  // a_set_minimum_is_said_under_the_node_way_s_rate
  const under = cli(rate(249946, 250000), undefined);
  // the node's large block at 918 ms, as the CLI's: 16,184 bytes more in 518 ms more
  under.ways[0].set.one_hop.large.p50_ms = 918;
  lines = T.resultText(under, "0.1.0-rc.15").split("\n");
  assert.equal(lines[7], "One Tor circuit's rate, estimated: 0.2499 Mbit/s.");
  assert.equal(lines[8], "The minimum is 0.2500 Mbit/s. Below it, this validator may vote late.");
  assert.equal(lines[9], "Through Snowflake:");
  const at = T.resultText(cli(rate(250000, 250000), undefined), "0.1.0-rc.15");
  assert.ok(at.includes("One Tor circuit's rate, estimated: 0.25 Mbit/s.\n") && !at.includes("minimum"), at);
  // a_bridge_way_under_the_minimum_never_says_the_validator_may_vote_late
  const slow = cli(rate(647360, 250000), rate(249946, 250000));
  slow.ways[1].set.one_hop.large.p50_ms = 918;
  const bridge = T.resultText(slow, "0.1.0-rc.15");
  lines = bridge.split("\n");
  assert.equal(lines[7], "One Tor circuit's rate, estimated: 0.65 Mbit/s.");
  assert.equal(lines[13], "One Tor circuit's rate, estimated: 0.25 Mbit/s.");
  assert.doesNotMatch(bridge, /minimum|vote late/);
  assert.equal(lines.length, 16);
});
