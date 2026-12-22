// A key that signed, under a certificate that doesn't hold its signature
// (testers, Mon 9 Nov, about 00:29 UTC): the certificate said "It signed
// a different result" while the ring said "not signed yet", though the
// key had signed the result on screen and the network saw no other.
// "A different result" only where this node's own root, the one its keys
// sign, differs from the certificate's; the ring, the line and the
// receipt say the same.
//
//   node --test crates/node-ui/tools/ownroot14.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, root, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 8;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const sum = (v) => v.reduce((a, b) => a + b, 0);

// The day's certificate weighed account by account, this node's account
// (50) on its roster and not among the signatures it holds.
function weighed(o = {}) {
  const signed = [500, 200], unsigned = [250];
  const c = cert(T, { final: o.final, acc: 2, signed: 2, root: o.root, ours: o.ours });
  return { ...c, w: sum(signed) + sum(unsigned) + 50, signed_weight: sum(signed), level: "STRONG",
    signer_weights: signed, unsigned_weights: unsigned, own_weight: 50, own_signed: 0 };
}
function page(o = {}) {
  store.clear();
  const c = weighed(o);
  const r = rec(T, o.final ? "CERTIFIED" : "SIGNED", { computed: true, keys: [outcome({ outcome: o.outcome || "SIGNED", inCert: false, published: T * DAY + 1500 })], cert: c });
  if (o.noRoot) r.cycle_root = null;
  // 00:29 UTC on the day, the window open; or after it is final
  const now = o.final ? T * DAY + 20 * 3600 : T * DAY + 29 * 60;
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now, cycles: [r] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const v = V.certificate(S, actions(), T, 1);
  const ring = textOf(all(v.main, "svg.shield")[0]) + " " + (all(v.main, "svg.shield")[0].getAttribute("aria-label") || "");
  return { t: words(v), ring };
}

test("the field's case: the key signed the result on screen, the certificate doesn't hold it yet", () => {
  const { t, ring } = page();
  assert.match(t, /Your key signed this result\. Its signature isn't in this certificate yet\./);
  assert.doesNotMatch(t, /different result|signed another result/);
  assert.match(t, /Your keys .* signed this result, not in it yet/);
  // the ring says what the line says, never "not signed yet"
  // (1 Dec: the identity's arc by that name, its TDH)
  assert.match(t, /Your identity 50 TDH · signed, not in this certificate yet/);
  assert.doesNotMatch(t + ring, /not signed yet/);
});

test("once the day is final the same key's signature isn't in it, without yet", () => {
  const { t } = page({ final: true });
  assert.match(t, /Your key signed this result\. Its signature isn't in this certificate\./);
  assert.match(t, /signed, not in this certificate(?! yet)/);
  assert.doesNotMatch(t, /different result|not signed yet|isn't in this certificate yet/);
});

test("a different result only where this node's own root differs from the certificate's", () => {
  const { t } = page({ root: root(T + 900), ours: false });
  // 1 Dec: said once, in the holder's line under the count
  assert.match(t, /This computer signed a different result\. That isn't a fault\./);
  assert.doesNotMatch(t, /Your key isn't in it\./);
  assert.match(t, /Your identity .* · signed another result/);
  assert.match(t, /Your keys .* signed another result/);
  assert.doesNotMatch(t, /not signed yet|signed this result/);
});

test("a certificate over this node's root (ours) is its result even before the node's own root is listed", () => {
  const { t } = page({ ours: true, noRoot: true });
  assert.match(t, /Your key signed this result\./);
  assert.doesNotMatch(t, /different result/);
});

test("signed, with no root of this node's to compare: no claim about which result", () => {
  const { t } = page({ root: root(T + 900), ours: false, noRoot: true });
  assert.match(t, /Your key isn't in it\. It signed, but its signature isn't in this certificate\./);
  assert.doesNotMatch(t, /different result|signed this result|not signed yet/);
});

test("a key that didn't sign says so, and the ring keeps its own words", () => {
  const { t } = page({ outcome: "NOT_SIGNED", final: true });
  assert.match(t, /Your key isn't in it\. It didn't sign this day\./);
  assert.doesNotMatch(t, /signed this result|different result/);
});

test("a key that hasn't signed yet, while the day is open: not \"didn't sign\"", () => {
  const { t, ring } = page({ outcome: "PENDING" });
  assert.match(t, /Your key isn't in it yet\. It hasn't signed this day yet\./);
  assert.match(t, /Your keys .* not in it yet/);
  assert.doesNotMatch(t, /didn't sign|signed this result|different result/);
  // the ring says the same: not signed yet
  assert.match(t + ring, /not signed yet/i);
});

test("every case reads true: in it, a different result, not in it yet, pending, didn't sign", () => {
  const cases = [
    [{}, /Your key signed this result\. Its signature isn't in this certificate yet\./],
    [{ root: root(T + 900), ours: false }, /This computer signed a different result\. That isn't a fault\./],
    [{ outcome: "PENDING" }, /Your key isn't in it yet\. It hasn't signed this day yet\./],
    [{ outcome: "NOT_SIGNED", final: true }, /Your key isn't in it\. It didn't sign this day\./],
  ];
  for (const [o, re] of cases) assert.match(page(o).t, re, JSON.stringify(o));
});

test("the rule: SIGNED_HERE, SIGNED_OTHER, SIGNED, NONE, and nothing where the key is in it", () => {
  const c = weighed();
  const r = (o) => ({ cycle_root: root(T), keys: [{ key_id: "k", outcome: o.outcome || "SIGNED", in_certificate: !!o.in }], certificate: c, ...o.rec });
  assert.equal(V.keyAgainst(r({}), c), "SIGNED_HERE");
  assert.equal(V.keyAgainst(r({}), { ...c, cycle_root: root(T + 1), ours: false }), "SIGNED_OTHER");
  assert.equal(V.keyAgainst(r({ rec: { cycle_root: null } }), { ...c, cycle_root: root(T + 1), ours: false }), "SIGNED");
  assert.equal(V.keyAgainst(r({ outcome: "NOT_SIGNED" }), c), "NONE");
  assert.equal(V.keyAgainst(r({ outcome: "PENDING" }), c), "PENDING");
  // On a final day, a key still pending didn't sign.
  assert.equal(V.keyAgainst(r({ outcome: "PENDING" }), { ...c, flags: ["FINAL"] }), "NONE");
  assert.equal(V.keyAgainst(r({ in: true }), c), null);
});

test("the ring's card for your identity says it too", async () => {
  const R = await import("../assets/ring.js");
  const m = { w: 1000, ringArgs: { ownSaid: "signed, not in this certificate yet", closed: false, leadRoot: root(T) } };
  const a = { wallet: "0x" + "1".repeat(40), tdh: 50, weight: 50, limit: "NONE", own: true, keys: 1, signed: [], name: null };
  const lines = R.accountLines(m, a).join(" ");
  assert.match(lines, /Signed, not in this certificate yet\./);
  assert.doesNotMatch(lines, /Not signed yet|Didn't sign/);
  // another account with no signature keeps its own words
  assert.match(R.accountLines(m, { ...a, own: false }).join(" "), /Not signed yet\./);
});
