// rc.9, the network D168: signed TDH starts again on Sunday 8 November 2026
// (cycle 20765) with the zero and dead addresses in the total, and the
// test days before it are dropped. The decision: "for prior TDH calculations
// in the app, we can put a small note in RC9 explaining what happened and
// what the plan is". The note sits behind a How? where past days are shown,
// within its 35 words (docs/ui-words.md).
//
//   node --test crates/node-ui/tools/pastdays9.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf } from "./dom.mjs";
import { DAY, rec, status, state } from "./fixtures.mjs";

installDom();
const V = await import("../assets/views.js");
const FROM = 20765;

function at(today, from) {
  const st = status({ today, now: today * DAY + 12 * 3600, history: "NONE", cycles: [rec(today, "OPEN")] });
  if (from !== undefined) st.network.signed_tdh_from = from;
  return state(st);
}

// docs/ui-words.md: a word is a run of characters with a letter or a digit.
const words = (t) => (t.match(/[\p{L}\p{N}][^\s]*/gu) || []).length;

test("a network with one chain says nothing", () => {
  assert.equal(V.signedFrom(at(FROM - 2)), null);
  assert.equal(V.pastDaysHow(at(FROM - 2)), null);
});

test("before the switch day: what will happen, behind a How?", () => {
  const S = at(FROM - 2, FROM);
  assert.equal(V.signedFrom(S), FROM);
  const t = textOf(V.pastDaysHow(S));
  assert.match(t, /^About these test days/);
  const body = t.replace(/^About these test days\s*/, "");
  assert.equal(
    body,
    "Until Sun 8 Nov the daily totals leave out the two burn addresses. No holder's TDH or signature is affected. From then they count, and these test days are dropped."
  );
  assert.ok(words(body) <= 35, `${words(body)} words`);
});

test("from the switch day: what happened", () => {
  for (const today of [FROM, FROM + 30]) {
    const t = textOf(V.pastDaysHow(at(today, FROM)));
    assert.match(t, /^About the days before Sun 8 Nov/);
    const body = t.replace(/^About the days before Sun 8 Nov\s*/, "");
    assert.equal(
      body,
      "Signed TDH started on Sun 8 Nov. The test days before it left out the two burn addresses, so they were dropped. No holder's own TDH changed."
    );
    assert.ok(words(body) <= 35, `${words(body)} words`);
  }
});
