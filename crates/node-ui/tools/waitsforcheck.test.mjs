// Rule version 19: a waiting change of a wallet's or an identity's rules
// that a contract wallet signed through the wallet it named to sign for it
// waits, whatever its date, until the network has checked that wallet. The
// node says so with `waitsForItem` on the change it reads (chain-api
// policy.rs and wallets.rs). Each page test of whether a change still
// waits (wallet-rules.js waitsAt) then holds it waiting past its date, and
// its words then name no date (pastItsDate). A change without the flag
// waits until its date, as before. Every wallet, identity and time is made
// up.
//
//   node --test crates/node-ui/tools/waitsforcheck.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom.mjs";

installDom();
const R = await import("../assets/wallet-rules.js");
const MA = await import("../assets/memberapprove.js");
const IC = await import("../assets/idcontrol.js");
const PA = await import("../assets/proposalactions.js");
const RU = await import("../assets/rules.js");
const W = await import("../assets/wallet-words.js");

const NOW = 1_797_638_400_000;
const PAST = NOW - 3_600_000;
const LATER = NOW + 86_400_000;
const SHARED = "0x" + "5e".repeat(32);
const A0 = "0x" + "a1".repeat(20);
const B0 = "0x" + "b2".repeat(20);
const C0 = "0x" + "c3".repeat(20);
const CHECKED = "once the network has checked the wallets that signed";
const change = (kind, appliesAtMs, waitsForItem) => ({ kind, appliesAtMs: String(appliesAtMs), waitsForItem });

test("a flagged change waits past its date; one without the flag waits until it", () => {
  for (const kind of ["weakening", "recovery"]) {
    assert.equal(R.waitsAt(change(kind, PAST, true), NOW), true, `${kind}: flagged, past its date`);
    assert.equal(R.waitsAt(change(kind, LATER, true), NOW), true, `${kind}: flagged, before its date`);
    assert.equal(R.waitsAt(change(kind, PAST, false), NOW), false, `${kind}: past its date`);
    assert.equal(R.waitsAt(change(kind, LATER, false), NOW), true, `${kind}: before its date`);
    assert.equal(R.pastItsDate(change(kind, PAST, true), NOW), true, `${kind}: no date in its words`);
    assert.equal(R.pastItsDate(change(kind, LATER, true), NOW), false, `${kind}: its date still ahead`);
    assert.equal(R.pastItsDate(change(kind, PAST, false), NOW), false, `${kind}: not flagged`);
  }
  assert.equal(R.waitsAt(null, NOW), false);
  assert.equal(R.pastItsDate(null, NOW), false);
});

test("a lock stays held by someone else's flagged recovery past its date", () => {
  const lock = { locker: A0, confirmed: 0, sinceMs: 0, lapseAtMs: PAST };
  const theirs = (waitsForItem) => ({ ...change("recovery", PAST, waitsForItem), starters: [B0] });
  assert.equal(R.lockState(lock, theirs(true), NOW).held, true);
  assert.equal(R.lockState(lock, theirs(true), NOW).locked, true);
  assert.deepEqual(R.lockState(lock, theirs(false), NOW), { locked: false, lapsed: true });
});

test("a stop by proposal still has something to stop past a flagged change's date", () => {
  const S = (w) => ({ rv: { shared: { [SHARED]: { pending: w } } }, now: () => NOW / 1000 });
  const stop = (kind) => ({ account: SHARED, action: { kind } });
  assert.equal(MA.stopWaits(S(change("weakening", PAST, true)), stop(1)), true);
  assert.equal(MA.stopWaits(S(change("recovery", PAST, true)), stop(2)), true);
  assert.equal(MA.stopWaits(S(change("weakening", PAST, false)), stop(1)), false);
  assert.equal(MA.stopWaits(S(change("recovery", PAST, true)), stop(1)), false, "a stop of the other kind");
});

test("an identity's wallet shows a flagged recovery past its date as under way, with no date", () => {
  const v = (waitsForItem) => ({ policy: R.twoSignerPolicy([A0], B0), pending: change("recovery", PAST, waitsForItem) });
  const flagged = IC.walletSafety(v(true), NOW);
  assert.equal(flagged.recovery, PAST);
  assert.equal(flagged.recoveryDue, true);
  const plain = IC.walletSafety(v(false), NOW);
  assert.equal(plain.recovery, null);
  assert.equal(plain.recoveryDue, false);
  const ahead = IC.walletSafety({ ...v(true), pending: change("recovery", LATER, true) }, NOW);
  assert.equal(ahead.recovery, LATER);
  assert.equal(ahead.recoveryDue, false);
  assert.equal(IC.RECOVERY_DUE, "A recovery is under way. It applies once the network has checked the wallets that signed it.");
});

test("the identity's own waiting change in words: no date past it while the network checks", () => {
  assert.equal(IC.pendingWords(change("recovery", PAST, true), NOW),
    "A recovery of your identity waits. It applies once the network has checked the wallets that signed it, unless a member cancels it first.");
  assert.equal(IC.pendingWords(change("weakening", PAST, true), NOW),
    "Looser rules wait. They apply once the network has checked the wallets that signed them, unless a member cancels them first.");
  for (const w of [change("recovery", LATER, true), change("weakening", LATER, false)]) {
    assert.ok(!IC.pendingWords(w, NOW).includes(CHECKED), `${w.kind}: with its date`);
  }
});

test("a shared wallet's stop screen opens with no date past a flagged change's", () => {
  assert.equal(PA.stopDueWords(true),
    "A recovery of this shared wallet waits. Its members and rules replace the current ones once the network has checked the wallets that signed it, unless the members stop it first.");
  assert.equal(PA.stopDueWords(false),
    "Looser rules wait on this shared wallet. They apply once the network has checked the wallets that signed them, unless the members stop them first.");
});

test("the signing rules' waiting card, cancel form and record lines name no date past a flagged change's", () => {
  assert.equal(RU.waitingCardWords(change("recovery", PAST, true), NOW),
    "A recovery waits. Its members and rules replace these once the network has checked the wallets that signed it, unless a member cancels it first.");
  assert.equal(RU.waitingCardWords(change("weakening", PAST, true), NOW),
    "Looser rules wait. They apply once the network has checked the wallets that signed them, unless a member cancels them first.");
  assert.ok(!RU.waitingCardWords(change("weakening", LATER, false), NOW).includes(CHECKED));
  assert.equal(RU.cancelWhenWords(change("recovery", PAST, true), NOW),
    "The recovery applies once the network has checked the wallets that signed it, unless someone cancels it.");
  assert.equal(RU.cancelWhenWords(change("weakening", PAST, true), NOW),
    "The change applies once the network has checked the wallets that signed it, unless someone cancels it.");
  assert.match(RU.cancelWhenWords(change("weakening", LATER, false), NOW), /^The change applies on .+ unless someone cancels it\.$/);
  const body = RU.policyBody([A0, B0, C0], { money: 2, policy: 3, recovery: null });
  const t = { id: "0x" + "77".repeat(32), body, signers: [{ address: A0, role: 0 }] };
  const last = (pending) => RU.ruleRecordLines("0x0105", t, { account: { policy: null, pending: { ...pending, policy: { body } } }, now: NOW }).at(-1);
  assert.equal(last(change("weakening", PAST, true)),
    "These looser rules wait until the network has checked the wallets that signed them, unless the current rules' signers cancel them.");
  assert.match(last(change("weakening", LATER, false)), /^These looser rules wait until .+, unless the current rules' signers cancel them\.$/);
  assert.ok(!last(change("weakening", LATER, false)).includes(CHECKED));
});

test("the phone's stop alone of a flagged recovery past its date goes now and can still be sent", () => {
  const r = (waitsForItem) => ({ policy: R.twoSignerPolicy([A0], B0), pending: { kind: "recovery", appliesAtMs: PAST, waitsForItem } });
  const mem = { signers: [{ keyType: 6, keyAddress: A0 }] };
  const solo = W.soloStopOf(r(true), mem, NOW);
  assert.equal(solo.stopAt, NOW, "it goes now");
  assert.ok(solo.until > solo.stopAt, "it ends after it may start");
  assert.ok(solo.until > NOW, "it ends after now");
  assert.equal(solo.can, true);
  const ahead = W.soloStopOf({ ...r(true), pending: { kind: "recovery", appliesAtMs: LATER, waitsForItem: true } }, mem, NOW);
  assert.equal(ahead.until, LATER - 30 * 60000, "before its date: half an hour before it, as before");
  const plain = W.soloStopOf({ ...r(false), pending: { kind: "recovery", appliesAtMs: LATER } }, mem, NOW);
  assert.equal(plain.until, LATER - 30 * 60000, "not flagged: as before");
});

test("a wallet's own waiting change and recovery in words: no date past it while the network checks", () => {
  assert.equal(W.waitingWords(change("recovery", PAST, true), null, { now: NOW }),
    "A recovery puts new signers in place once the network has checked the wallets that signed it, unless it's stopped.");
  assert.equal(W.waitingWords({ ...change("weakening", PAST, true), words: "Ben becomes a signer" }, null, { now: NOW }),
    "Ben becomes a signer once the network has checked the wallets that signed the change, unless it's stopped.");
  assert.equal(W.waitingWords(change("weakening", PAST, true), null, { now: NOW }),
    "A change to your wallet happens once the network has checked the wallets that signed the change, unless it's stopped.");
  assert.ok(!W.waitingWords(change("recovery", LATER, true), null, { now: NOW, utc: true }).includes(CHECKED));
  assert.ok(!W.waitingWords(change("recovery", PAST, true), null, { utc: true }).includes(CHECKED), "no time given: its date, as before");
  const d = { dev: "this computer" };
  assert.equal(W.ownRecoveryWords(change("recovery", PAST, true), d, { now: NOW }),
    "Your recovery: this computer takes over once the network has checked the wallets that signed it. Until then nothing can be paid from this wallet; you can still receive money.");
  assert.match(W.ownRecoveryWords(change("recovery", LATER, false), d, { now: NOW, utc: true }), /^Your recovery: this computer takes over on .+\. Until then/);
});
