// A field the node of this page sends, missing from its status, is said
// once in the console (views.js missingField), and only when it is
// missing: a mixed install, or a test whose status lacks it, shows it
// instead of quietly reading "off". For a field another branch adds (the
// join's peer fields, the service's build_kind), it says what the page
// reads instead. Its own file: the warnings are once per page load.
//
//   node --test crates/node-ui/tools/display-warn.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom.mjs";
import { rec, status } from "./fixtures.mjs";

installDom();
const V = await import("../assets/views.js");

const T = V.MAINNET_FIRST_DAY + 12;
const NOTE = "waiting for two peers to serve the history of a STRONG cycle (1 connected)";

function warnings(f) {
  const seen = [];
  const quiet = console.warn;
  console.warn = (m) => seen.push(String(m));
  try { f(); } finally { console.warn = quiet; }
  return seen;
}
const joiner = (fields) => {
  const st = status({ today: T, history: "NONE", peers: 1, note: NOTE, cycles: [rec(T, "OPEN")] });
  st.data.history_stage = "PEERS";
  Object.assign(st.data, fields);
  return st;
};

test("a field that is there: no warning", () => {
  const st = joiner({ history_peers_needed: 2, history_peers_connected: 1 });
  assert.deepEqual(warnings(() => { V.historyNeed(st); V.historyPeersConnected(st); }), []);
  assert.deepEqual(warnings(() => V.mixedInstall({ build: { kind: "RELEASE", development: null } })), []);
});

test("a join field that is missing: once, with what the page reads instead", () => {
  const st = joiner({ history_peers_needed: null });
  const w = warnings(() => { assert.equal(V.historyNeed(st), 2); assert.equal(V.historyNeed(st), 2); });
  assert.deepEqual(w, ["status: data.history_peers_needed is missing; reading the join's note instead"]);
  // and never for a note that says nothing of it
  const quiet = joiner({ history_peers_connected: null, history_note: "asking 3 peers for the history" });
  assert.deepEqual(warnings(() => V.historyPeersConnected(quiet)), []);
});

test("build_kind missing: once, and the note's words decide nothing", () => {
  const w = warnings(() => {
    assert.equal(V.mixedInstall({ build: { development: "release.json lists another binary" } }), false);
    V.mixedInstall({ build: { development: "a development build" } });
  });
  assert.deepEqual(w, ["status: progress.build_kind is missing; the node of this page always sends it"]);
});
