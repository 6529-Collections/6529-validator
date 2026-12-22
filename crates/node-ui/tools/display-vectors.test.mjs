// The page's test fixtures give each status the fields the node derives
// (nodeview.mjs). These hold them to the node's own rules: the shared
// vectors that crates/node-api/src/display/tests.rs checks too.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { torUse, historyHeld, withNodeView } from "./nodeview.mjs";
import { status, state } from "./fixtures.mjs";

const vectors = (name) => JSON.parse(readFileSync(new URL(`../../../vectors/display/${name}.json`, import.meta.url), "utf8"));

test("the fixtures' tor.use follows every vector the node is held to", () => {
  const v = vectors("tor_use");
  assert.ok(v.cases.length >= 20);
  for (const c of v.cases) {
    const t = { enabled: true, state: "OFF", attempts: [], ...c.in.tor };
    assert.equal(torUse(t, c.in.mode), c.out, c.name);
  }
});

test("tor.use's groups are the node's: the page's stuck list, and the fixtures' needs-you set", async () => {
  const g = vectors("tor_groups");
  const V = await import("../assets/views.js");
  assert.deepEqual(V.TOR_STUCK, g.STUCK);
  assert.ok(g.HOLDER_CAN_ACT.every((u) => g.STUCK.includes(u)), "the holder acts only where Tor is stuck");
  assert.deepEqual(g.CARRIES, ["READY"]);
});

test("the derived fields follow the raw ones a test changes after building the status", () => {
  const S = state(status());
  assert.equal(S.status.tor.use, "READY");
  assert.equal(S.status.data.history_held, true);
  S.status.tor.state = "BLOCKED";
  assert.equal(S.status.tor.use, "BLOCKED");
  S.status.tor.without_tor_here = true;
  assert.equal(S.status.tor.use, "OFF_HERE");
  S.status.data.history_progress_permille = 850;
  assert.equal(S.status.data.history_held, false, "imported, still checked: not held");
  S.status.data.history_progress_permille = null;
  S.status.data.history = "NONE";
  assert.equal(S.status.data.history_held, false);
});

test("a tor or data object put on the status later gets the fields too, and a test can set them", () => {
  const st = status();
  st.tor = { ...st.tor, state: "BOOTSTRAPPING" };
  assert.equal(st.tor.use, "CONNECTING", "a spread copy put back on the status reads the new state");
  assert.equal({ ...st.tor }.use, undefined, "a copy off the status has no stale value");
  st.data.history_held = false;
  assert.equal(st.data.history_held, false, "set by the test");
  const rack = status({ mode: "rack" });
  assert.equal(rack.tor.use, "OFF");
  assert.equal(withNodeView(rack), rack);
  assert.equal(historyHeld({ history: "FULL_CHECK", history_progress_permille: 400 }), false);
  assert.equal(historyHeld({ history: "REPLAY" }), true);
});

test("the fixtures' day follows every vector the node is held to", async () => {
  const { dayOf } = await import("./nodeview.mjs");
  const v = vectors("day");
  assert.ok(v.cases.length >= 200);
  const wrong = [];
  v.cases.forEach((c, n) => {
    const S = { status: c.in.status, network: c.in.network || null, keys: c.in.keys || null, cycles: c.in.cycles || [], now: () => c.in.status.now_unix };
    const got = dayOf(S);
    if (got.state !== c.out.state || (c.out.day_one_agreed && !got.day_one_agreed) || (got.stopping ?? null) !== (c.out.stopping ?? null) || !!got.split !== !!c.out.split) wrong.push(`#${n} ${c.from}: want ${JSON.stringify(c.out)}, got ${JSON.stringify(got)}`);
  });
  assert.deepEqual(wrong, []);
});

test("the fixtures' day follows every hand-written case, keys ordered as the page orders them", async () => {
  const { dayOf } = await import("./nodeview.mjs");
  const { orderKeys } = await import("../assets/views.js");
  const v = vectors("day-more");
  const wrong = [];
  for (const c of v.cases) {
    const status = { ...c.in.status, keys: orderKeys(c.in.status.keys || []) };
    const S = { status, network: c.in.network || null, keys: c.in.keys || null, cycles: [], now: () => status.now_unix };
    const got = dayOf(S);
    if (got.state !== c.out.state || got.signed !== c.out.signed || (got.stopping ?? null) !== (c.out.stopping ?? null)) wrong.push(`${c.name}: want ${JSON.stringify(c.out)}, got ${JSON.stringify(got)}`);
  }
  assert.deepEqual(wrong, []);
});
