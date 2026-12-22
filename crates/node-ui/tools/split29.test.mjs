// 0.29.1: a day the network signed more than one result for (the
// certificate's SPLIT flag) is this computer's "other result" only where
// its own result is: its signed root isn't the certificate's, or another
// root weighs as much. Signed on the certificate's own root, Today keeps its
// signed or final state and says the network's note quietly; no "Other
// result" anywhere (day 20787 showed it on every validator). The node's day
// (node_api::display::day) says it as `split`; tools/nodeview.mjs holds the
// page's copy of that rule to the same vectors.
//
//   node --test crates/node-ui/tools/split29.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf } from "./dom.mjs";
import { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 5;
const authorized = { grants: [grant({ from: D1, state: "EFFECTIVE" })] };
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const NOTE = "Some validators signed a different result today.";
// Today, with this computer's key signed in the certificate; `c` changes the certificate, `o` the record
const day = (c = {}, o = {}) => {
  const r = rec(T, o.state || "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: o.inCert !== false, published: T * DAY + 900 })], cert: cert(T, { acc: 6, ...c }) });
  if (o.others) r.other_roots = o.others;
  if (o.root) r.cycle_root = o.root;
  return state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 15 * 3600, cycles: [r] }), authorized);
};

test("a split day whose certificate holds this computer's result: its own state, the network's note, no other result", () => {
  store.clear();
  const S = day({ flags: ["SPLIT"] });
  const d = V.derive(S);
  assert.equal(S.status.day.split, true, "the node's day says split");
  assert.notEqual(d.state, "differs");
  assert.ok(["window", "sent", "final"].includes(d.state), d.state);
  const v = V.today(S, actions());
  const t = words(v);
  assert.ok(t.includes(NOTE), t);
  assert.doesNotMatch(t, /Other result|another result|two results/i);
  assert.notEqual(v.status, "differs", "the pill isn't Other result");
});

test("no note on a day the network agreed on one result", () => {
  store.clear();
  const S = day({});
  assert.ok(!S.status.day.split);
  assert.ok(!words(V.today(S, actions())).includes(NOTE));
});

test("this computer's own result the other one: Other result as before, and no note beside it", () => {
  store.clear();
  // its root isn't the certificate's
  const S = day({ flags: ["SPLIT"], ours: false }, { root: "0x" + "cd".repeat(32), inCert: false });
  assert.equal(V.derive(S).state, "differs");
  assert.ok(!S.status.day.split);
  assert.ok(!words(V.today(S, actions())).includes(NOTE));
});
