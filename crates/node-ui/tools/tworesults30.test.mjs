// 0.31.0: a day with two results, and the day around it (1 Dec:
// "isn't this totally confusing?"). Today and the certificate head the day
// ("<day> is agreed."), give one count of identities, one time state
// (dayTime: signing until the close, then final, as the 6529 chain's own
// fields say where the chain agrees days), and one line on the holder's
// part that names the identity and this computer apart (yourPart). A second
// result is one small line; the chain panel says only what this computer
// can know (ownNeeded, unseen).
//
//   node --test crates/node-ui/tools/tworesults30.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const D = await import("../assets/dayline.js");
const L = await import("../assets/lib.js");

const T = V.MAINNET_FIRST_DAY + 30;
const OTHER = "0x" + "a7".repeat(32);
const authorized = { grants: [grant({ from: V.MAINNET_FIRST_DAY, state: "EFFECTIVE" })] };
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const O = { This: "This computer", this: "this computer" };

// The day's certificate: 50 of 54 identities, the holder's identity 412
// of it where `id` (from any of its computers); a second result of 2.1%.
function day(o = {}) {
  const c = cert(T, { acc: 50, sw: 84.5, final: !!o.final, flags: o.two === false ? [] : ["SPLIT"], ours: o.ours ?? true });
  c.roster_accounts = o.roster ?? 54;
  c.own_weight = 4;
  c.own_signed = o.id === false ? 0 : 4;
  const key = o.here === "in" ? outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 960 })
    : o.here === "other" ? outcome({ outcome: "SIGNED", inCert: false, published: T * DAY + 960 })
      : outcome({ outcome: "NOT_SIGNED", reason: "WINDOW_CLOSED" });
  const r = rec(T, o.final ? "CERTIFIED" : o.here === "none" ? "CLOSED" : "SIGNED", { computed: o.here !== "none", keys: [key], cert: c });
  if (o.here === "none") r.not_signed = o.final ? "WINDOW_CLOSED" : null;
  if (o.two !== false) r.other_roots = [{ ...c, cycle_root: OTHER, level: "WEAK", signed_weight: 2.1, signing_accounts: 2, ours: false, own_signed: 0 }];
  if (o.here === "other") { r.cycle_root = OTHER; c.ours = false; r.other_roots[0].ours = true; }
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: o.now ?? T * DAY + 20 * 3600, cycles: [r], peers: o.peers }), authorized);
  if (o.chain) S.chainDays = { active: true, days: [{ day: T, date: "x", own: { state: o.chain.own || "waiting", root: null }, attest: { state: o.chain.attest || "none", round: null, block: null, keys: 0 }, tally: o.chain.final ? { round: T, root: "0x1", weight: "3", needed: "2", by_class: [], passed: true } : null, applied: o.chain.final ? { height: 46363, slot: 1, time: T * DAY + 9000 } : null, final: !!o.chain.final, disagreeing: "0", abstaining: "0", withholding: [], withholding_weight: "0" }], catching_up: !!o.chain.catching };
  return S;
}

test("an agreed day with two results: the day first, one count, one time state, the holder's line, the second result in one line", () => {
  store.clear();
  const S = day({ final: true, here: "in" });
  const v = V.today(S, actions());
  const t = words(v);
  assert.match(t, /^Today Final /);
  assert.equal(textOf(all(v.main, "h1")[0]), `${L.dayDate(T)} is agreed.`);
  assert.match(t, /Of the 54 identities your validator sees, 50 signed it\. This computer signed it for your identity\. Nothing to do\./);
  assert.match(t, /Some identities signed a different result, 2\.1% of the TDH your validator sees\. It doesn't change the day's result\./);
  assert.doesNotMatch(t, /two results|Other result|Striped arcs|counted TDH|Signing closes|So far/);
  assert.notEqual(v.top.status, "differs");
});

test("the identity signed from another computer, and this one didn't: said apart, never 'didn't sign' as the headline", () => {
  store.clear();
  const S = day({ final: true, here: "none" });
  assert.equal(V.derive(S).state, "missed");
  const v = V.today(S, actions());
  const t = words(v);
  assert.match(textOf(all(v.main, "h1")[0]), / is agreed\.$/);
  assert.match(t, /Your identity signed it from another computer\. This computer didn't sign it\./);
  assert.ok(all(v.main, "section.glance").length > 0, "the glance cards, as on a final day");
  // the identity didn't sign either: the missed day as before
  const none = V.today(day({ final: true, here: "none", id: false }), actions());
  assert.match(textOf(all(none.main, "h1")[0]), /^This computer didn't sign /);
});

test("this computer signed the other result: the day agreed, its line, no Other result pill", () => {
  store.clear();
  const S = day({ final: true, here: "other" });
  assert.equal(V.derive(S).state, "differs");
  const v = V.today(S, actions());
  assert.match(textOf(all(v.main, "h1")[0]), / is agreed\.$/);
  assert.match(words(v), /This computer signed a different result\. That isn't a fault\./);
  assert.equal(v.top.status, "ok");
});

test("one time state: signing until the close, then the final time, then due, then final; the chain's final first", () => {
  store.clear();
  const c = (S) => V.mainCert(V.recordOf(S, T));
  const at = (now, o = {}) => { const S = day({ here: "in", now, ...o }); return V.dayTime(S, T, V.recordOf(S, T), c(S)).word; };
  assert.equal(at(T * DAY + 3600), "Signing until 19:00 UTC");
  assert.equal(at(T * DAY + 19 * 3600 + 600), "Final at 19:30 UTC");
  assert.equal(at(T * DAY + 21 * 3600), "Final count due");
  assert.equal(at(T * DAY + 21 * 3600, { final: true }), "Final");
  // the chain holds the day final at about 02:15: final, though the daily
  // network still takes signatures until 19:00
  assert.equal(at(T * DAY + 3 * 3600, { chain: { final: true } }), "Final");
  // the certificate says the same as Today
  const S = day({ here: "in", now: T * DAY + 3 * 3600, chain: { final: true } });
  const cp = words(V.certificate(S, actions(), T));
  assert.match(cp, /The record Final /);
  assert.doesNotMatch(cp, /Signing until|So far|Signing closes/);
});

test("the holder's line says the chain only while the chain still needs this computer", () => {
  store.clear();
  const line = (o) => { const S = day({ here: "in", now: T * DAY + 3600, ...o }); const r = V.recordOf(S, T); const p = V.yourPart(S, T, r, V.mainCert(r), O); return p && p.line; };
  assert.equal(line({ chain: { attest: "none" } }), "This computer signed it for your identity. It hasn't signed on the 6529 chain yet.");
  assert.equal(line({ chain: { attest: "included", own: "computed" } }), "This computer signed it for your identity.");
  assert.equal(line({ chain: { final: true } }), "This computer signed it for your identity.");
  assert.equal(line({ chain: { catching: true } }), "This computer signed it for your identity.");
  assert.equal(line({ here: "none", final: false, now: T * DAY + 3600 }), "Your identity signed it from another computer. This computer hasn't signed it yet.");
});

test("the chain panel: 'Not needed' once the chain has the result without this computer; one line while it can't see the chain", () => {
  store.clear();
  const final = day({ final: true, here: "in", chain: { final: true } });
  const line = all(V.today(final, actions()).main, ".dayline")[0];
  assert.equal(all(line, ".dsg.mine li.ds").length, 0);
  assert.match(textOf(line), /This computer Not needed\. The chain already has the result\./);
  assert.equal(D.ownNeeded(D.chainDayOf(final, T)), false);
  // still needed before the day is final, and where this computer took a step
  assert.equal(D.ownNeeded({ ...D.chainDayOf(final, T), final: false }), true);
  assert.equal(D.ownNeeded({ ...D.chainDayOf(final, T), attest: { state: "included" } }), true);
  // not connected: one line, no steps, no claim about the chain's day
  const off = day({ here: "none", final: false, now: T * DAY + 3600, peers: 0, chain: {} });
  const l2 = all(V.today(off, actions()).main, ".dayline")[0];
  assert.equal(all(l2, "li.ds").length, 0);
  assert.match(textOf(l2), /This computer can't see the 6529 chain until it connects\./);
  assert.doesNotMatch(textOf(l2), /Nothing is on the chain/);
});

test("one count, guarded: a list smaller than the signers is no list", () => {
  store.clear();
  const S = day({ final: true, here: "in", roster: 4 });
  const c = V.mainCert(V.recordOf(S, T));
  assert.equal(V.signedCount(S, c), "50 identities signed it.");
  const ok = day({ final: true, here: "in" });
  assert.equal(V.signedCount(ok, V.mainCert(V.recordOf(ok, T))), "Of the 54 identities your validator sees, 50 signed it.");
  assert.equal(V.signedCount(ok, V.mainCert(V.recordOf(ok, T)), { sofar: true }), "Of the 54 identities your validator sees, 50 have signed it.");
});

test("the certificate offers its card only once the network's certificate is final, whatever the chain says", () => {
  store.clear();
  // the chain holds the day final at about 02:15; the daily certificate is final at 19:30
  const early = day({ here: "in", now: T * DAY + 18 * 3600, chain: { final: true } });
  const v = V.certificate(early, actions(), T);
  assert.match(words(v), /The record Final /);
  assert.doesNotMatch(words(v), /Save the card/);
  assert.match(words(V.certificate(day({ final: true, here: "in" }), actions(), T)), /Save the card/);
});

test("each identity's card on the ring: its share of the TDH, never 'the counted TDH'", () => {
  store.clear();
  const S = day({ final: true, here: "in" });
  const m = V.dayMeterModel(S, O, T, { tdh: true });
  if (m.ringArgs) assert.equal(m.ringArgs.shareOf, "of the TDH");
  const t = words(V.today(S, actions())) + words(V.certificate(S, actions(), T));
  assert.doesNotMatch(t, /counted TDH/);
});

test("the identity signed elsewhere: the day's card gives the count, never a promise to compute it", () => {
  store.clear();
  const t = words(V.today(day({ final: true, here: "none" }), actions()));
  assert.match(t, /Today's result Not computed here Of the 54 identities your validator sees, 50 signed it\./);
  assert.doesNotMatch(t, /computes it from Ethereum|Not computed yet/);
});
