// rc.26 (the catch-up fix): a day's comparison with 6529.io in
// words, by its status. A new validator working out several days in a row
// keeps what a comparison needs for the newest days only, and records the
// others SKIPPED (skip_reason CATCH_UP); 6529.io's file missing for 24
// hours is LIVE_GAP. Neither will ever be compared: the certificate page
// said "Not compared yet ... once it's out" for them, and the ready card
// showed "6529.io — same TDH" for any status. The comparator skips for
// other reasons too, said plainly.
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

test("the certificate page says each status in its own words", () => {
  const compared = page(signed(view("COMPARED", { n: 120 })));
  assert.match(compared, /Every identity has the same TDH\./);
  assert.match(page(signed(view("COMPARED", { n: 120, differ: 3 }))), /3 identities differ\./);

  const skipped = page(signed(view("SKIPPED", { reason: "CATCH_UP" })));
  assert.match(skipped, /Not compared\.\s?This computer worked out several days in a row and compared the newest\./);
  assert.doesNotMatch(skipped, /once it's out|same TDH|Not compared yet/);
  const other = page(signed(view("SKIPPED")));
  assert.match(other, /Not compared\.\s?This computer didn't compare this day with 6529\.io\./);
  assert.doesNotMatch(other, /several days in a row|once it's out|same TDH|Not compared yet/);

  const gap = page(signed(view("LIVE_GAP")));
  assert.match(gap, /6529\.io didn't publish the day's file within 24 hours, so there was no comparison that day\./);
  assert.doesNotMatch(gap, /once it's out|same TDH|Not compared yet/);

  // Only a comparison that may still come says "yet".
  assert.match(page(signed(view("PENDING_LIVE"))), /Not compared yet\./);
});

// The comparator also skips when the comparison is off, with no key, on a
// schema pause, or when an upload isn't admitted: only the catch-up's own
// skip (skip_reason CATCH_UP) says it worked out several days in a row.
test("only the catch-up's skip names the catch-up; any other skip is said plainly", () => {
  const O = { this: "this computer", This: "This computer" };
  assert.deepEqual(V.compareWords(O, view("SKIPPED", { reason: "CATCH_UP" })), [
    "Not compared.",
    "This computer worked out several days in a row and compared the newest.",
  ]);
  for (const v of [view("SKIPPED"), view("SKIPPED", { reason: "SOMETHING_NEW" })]) {
    assert.deepEqual(V.compareWords(O, v), ["Not compared.", "This computer didn't compare this day with 6529.io."]);
  }
});

test("the ready card shows 6529.io only for a day compared", () => {
  const ready = (cmp) => {
    const S = signed(cmp);
    S.status.day = { ...(S.status.day || {}), state: "READY" };
    assert.equal(V.derive(S).state, "ready");
    return textOf(V.today(S, actions()).main);
  };
  const compared = ready(view("COMPARED", { n: 120 }));
  assert.match(compared, /6529\.io/);
  assert.match(compared, /same TDH for all 120 identities/);
  for (const s of ["SKIPPED", "LIVE_GAP", "PENDING_LIVE"]) {
    const t = ready(view(s));
    assert.doesNotMatch(t, /6529\.io/, s);
    assert.doesNotMatch(t, /same TDH/, s);
  }
});
