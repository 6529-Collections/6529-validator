// rc.11 (a tester's Mac, without peers overnight, signed late,
// at 10:46 UTC. Before it heard anyone else's signature its Certificate
// page said "Other result", "Your key isn't in it. It signed a different
// result" and "1 of 79 validators, 1 of 75 identities, 0.0%". The one
// signature was its own, on the root the network then agreed). In that
// state the page says the truth: only this computer's signature so far,
// waiting to hear the others.
//
//   node --test crates/node-ui/tools/cert11.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

installDom();
const V = await import("../assets/views.js");
const T = 20764;

// The tester's state: signed at 10:46, its vote out, no peer's signature
// yet. The node's certificate for the day holds that one signature, with
// no weight on the roster it holds (79 keys from 75 identities), and doesn't
// mark it as its own (ours false, the key not "in it").
function lone(o = {}) {
  const c = cert(T, { sw: 0, acc: 1, keys: 79, signed: 1, ours: false, ...o.cert });
  c.roster_accounts = 75;
  const r = rec(T, "SIGNED", {
    computed: true,
    keys: [outcome({ outcome: "SIGNED", published: T * DAY + 10 * 3600 + 46 * 60, inCert: o.inCert ?? false })],
    cert: c,
  });
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 10 * 3600 + 50 * 60, cycles: [r] });
  return state(st, { grants: [grant({ from: T - 3, state: "EFFECTIVE" })] });
}

test("its own lone signature: no Other result, no 'isn't in it', the truth instead", () => {
  const S = lone();
  const r = S.status.cycles[0];
  assert.equal(V.loneOwn(r), true);
  assert.equal(V.ownRoot(r, r.certificate), true, "the root it computed is its own result");
  assert.notEqual(V.derive(S).state, "differs");
  assert.equal(V.derive(S).state, "sent");
  const v = V.certificate(S, actions(), T);
  const t = textOf(v.main);
  assert.match(t, /Only this computer's signature so far\. Waiting to hear the others\./);
  assert.doesNotMatch(t, /Your key isn't in it|signed a different result|Other result/);
  assert.match(t, /the only signature so far/);
  // the same when the node does count its key in it
  const S2 = lone({ inCert: true });
  assert.equal(V.loneOwn(S2.status.cycles[0]), true);
  assert.match(textOf(V.certificate(S2, actions(), T).main), /Only this computer's signature so far\. Waiting to hear the others\./);
});

test("not lone: a second signature, another root, or no signature of its own", () => {
  // others heard: the usual page
  const two = lone({ cert: { signed: 2, acc: 2 } });
  assert.equal(V.loneOwn(two.status.cycles[0]), false);
  assert.doesNotMatch(textOf(V.certificate(two, actions(), T).main), /Waiting to hear the others/);
  // a certificate for another root is another result
  const other = lone({ cert: { root: "0x" + "ab".repeat(32) } });
  assert.equal(V.loneOwn(other.status.cycles[0]), false);
  assert.equal(V.derive(other).state, "differs");
  // a day it didn't sign is never "only this computer's signature"
  const S = lone();
  S.status.cycles[0].keys[0].outcome = "PENDING";
  assert.equal(V.loneOwn(S.status.cycles[0]), false);
});
