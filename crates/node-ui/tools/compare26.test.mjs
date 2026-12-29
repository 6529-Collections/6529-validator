// Earlier versions saved an optional comparison. Reopening those days must
// show the same local result, votes and certificate as a fresh installation.
//
//   node --test crates/node-ui/tools/compare26.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf } from "./dom.mjs";
import { ACCOUNT, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

installDom();
const V = await import("../assets/views.js");
const T = 20777;

const view = (s, o = {}) => ({
  status: s,
  identities_compared: o.n ?? 0,
  identities_differing: o.differ ?? 0,
  wallets_compared: o.n ?? 0,
  wallets_differing: 0,
  by_class: [0, 0, 0, 0],
  totals: null,
  compared_unix: T * 86400 + 3600,
  ...(o.reason ? { skip_reason: o.reason } : {}),
});

// A signed day with its certificate and the comparison `cmp`.
function signed(cmp, o = {}) {
  const r = rec(T, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true })], cert: cert(T), compare: cmp });
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * 86400 + 21 * 3600, cycles: [r], noKey: o.noKey });
  return state(st, { grants: [grant({ from: T - 3, state: "EFFECTIVE" })] });
}

const page = (S) => textOf(V.certificate(S, actions(), T).main);

const prior = [
  view("COMPARED", { n: 120 }),
  view("COMPARED", { n: 120, differ: 3 }),
  view("DISAGREED", { n: 80, differ: 5 }),
  view("SKIPPED", { reason: "CATCH_UP" }),
  view("SKIPPED"),
  view("SKIPPED", { reason: "SOMETHING_NEW" }),
  view("LIVE_GAP"),
  view("PENDING_LIVE"),
];

test("a legacy comparison never changes the certificate or its signature counts", () => {
  const expected = page(signed(null));
  assert.match(expected, /Identities that signed/);
  assert.doesNotMatch(expected, /Check against|Not compared|same TDH|once it's out/);
  for (const record of prior) assert.equal(page(signed(record)), expected, record.status);
});

test("the ready card only presents results computed here and by the network", () => {
  const ready = (cmp) => {
    const S = signed(cmp);
    S.status.day = { ...(S.status.day || {}), state: "READY" };
    assert.equal(V.derive(S).state, "ready");
    return textOf(V.today(S, actions()).main);
  };
  const expected = ready(null);
  assert.match(expected, /Second check on this computer/);
  assert.match(expected, /The network's result/);
  assert.doesNotMatch(expected, /Check against|Not compared|same TDH|once it's out/);
  for (const record of prior) assert.equal(ready(record), expected, record.status);
});

test("retained records leave Today's seal and setup steps unchanged", () => {
  const render = (r) => {
    const S = signed(r);
    return [textOf(V.today(S, actions()).main), textOf(V.readyCard(S))];
  };
  const expected = render(null);
  for (const record of prior) assert.deepEqual(render(record), expected, record.status);
});
