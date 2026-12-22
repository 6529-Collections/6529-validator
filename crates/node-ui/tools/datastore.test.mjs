// The store of Ethereum data won't open (node-compute sm/poll.rs): an
// alert in the node's own words, which say what to do; the node's table
// counts it as needing the holder. A check of Ethereum that failed stays
// the calm DATA_SOURCE notice.
//
//   node --test crates/node-ui/tools/datastore.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom.mjs";

installDom();
const P = await import("../assets/pages.js");
const V = await import("../assets/views.js");

const message =
  "The validator can't open its Ethereum data. Another program may be using its folder, or its files may be damaged; the log says which. It tries again every 30 seconds.";

test("a store that won't open is said in the node's words, and needs the holder", () => {
  const al = { code: "DATA_STORE", level: "AL2", message, needs_you: true };
  assert.equal(P.alertText(al, null), message);
  assert.equal(V.needsYou([al]), 1);
});

test("a check that failed stays a notice with nothing to do", () => {
  const al = { code: "DATA_SOURCE", level: "AL2", message: "the data source does not answer: invalid: a bad answer", needs_you: false };
  assert.match(P.alertText(al, null), /You don't need to do anything\.$/);
  assert.equal(V.needsYou([al]), 0);
});
