// The 6529 chain stopped on this computer (node-api chain_off.rs): an
// alert in the node's own words, which say what it costs, that daily TDH
// signing goes on and what happens next. It needs the holder only when they have a step
// (automatic updates off, for one); with them on, the next update fixes it,
// and it is a note.
//
//   node --test crates/node-ui/tools/chainoff.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom.mjs";

installDom();
const P = await import("../assets/pages.js");
const V = await import("../assets/views.js");

const off = "The 6529 chain stopped on this computer, so it earns no $fake6529 until it runs again. Daily TDH signing goes on. In Settings › About, turn on Install updates automatically to get the fix (or run validator update auto on).";
const on = "The 6529 chain stopped on this computer, so it earns no $fake6529 until it runs again. Daily TDH signing goes on. A release fixes this, and it installs by itself.";

test("with automatic updates off it is said in the node's words, and needs the holder", () => {
  const al = { code: "CHAIN_OFF", level: "AL2", message: off, needs_you: true };
  assert.equal(P.alertText(al, null), off);
  assert.equal(V.needsYou([al]), 1);
});

test("with automatic updates on it is a note in the node's words", () => {
  const al = { code: "CHAIN_OFF", level: "AL4", message: on, needs_you: false };
  assert.equal(P.alertText(al, null), on);
  assert.equal(V.needsYou([al]), 0);
});
