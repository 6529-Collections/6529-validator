// rc.10: "Your authorization doesn't count today" says why and
// when it will count, as the node says it (KeyView.authorization_note,
// node-api NOTE_*): the wallet joined its account after the cutoff today's
// list uses (it counts from the next day); it holds no TDH (in no account,
// or its consolidation unfinished); its account already has the most
// wallets; or a newer authorization leaves the key out.
//
//   node --test crates/node-ui/tools/note10.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");

const T = V.MAINNET_FIRST_DAY + 13;
const WALLET = "0x2b900000000000000000000000000000000041d7";
const words = (view) => textOf([view.banner, view.main].filter(Boolean)).replace(/ /g, " ");

function notCounted(note) {
  const st = status({ today: T, now: T * DAY + 3 * 3600, cycles: [rec(T, "OPEN")] });
  st.keys[0].standing = "NOT_COUNTED";
  st.keys[0].counts_from_day = T - 1;
  if (note) st.keys[0].authorization_note = note;
  return state(st, { grants: [grant({ from: T - 1, state: "EFFECTIVE" })] });
}

test("no TDH: the wallet named, the step, from when, and the unfinished consolidation as a cause", () => {
  store.clear();
  L.setLocalTime(false);
  // a consolidation day: only when the node says so (by_identity false)
  for (const note of [{ why: "NOT_IN_ACCOUNT", wallet: WALLET, by_identity: false, max_wallets: 4 }, { why: "NOT_IN_ACCOUNT", wallet: WALLET, by_identity: false }]) {
    const S = notCounted(note);
    assert.equal(V.derive(S).state, "notcounted");
    const t = words(V.today(S, actions()));
    assert.match(t, /Your authorization doesn't count today\. The wallet that signed, 0x2b90…41d7, holds no TDH\. Sign again with one that does\. Sign again Signed again today, it counts from \w{3} \d{1,2} Nov\. If it's consolidated with yours/);
    assert.match(t, new RegExp(`it counts from ${L.dayDate(T + 1)}\\.`));
    // rc.26: a wallet that joined lately is said first, never only an
    // unfinished consolidation, which the page can't know.
    assert.match(t, /If it joined your consolidation lately, it counts once today's TDH is in, with nothing to sign\. If not, its consolidation on 6529\.io isn't finished: each wallet confirms it with every other, both ways\./);
    assert.doesNotMatch(t, /add it on Identity|If it's in your identity|\baccount\b/, JSON.stringify(note));
    // Keys says why in a few words
    assert.match(words(P.keys(S, actions())), /Not counted today · the wallet that signed holds no TDH/);
  }
});

// An identity day, and a node that doesn't say: one before the
// standing-limit fix groups wallets by the chain's identities from 1
// December too (account.rs membership_day), so: join the identity.
test("no TDH on a day that groups wallets by identity, or from a node that doesn't say: join the identity, from the next day's TDH", () => {
  store.clear();
  L.setLocalTime(false);
  for (const note of [{ why: "NOT_IN_ACCOUNT", wallet: WALLET, by_identity: true, max_wallets: 16 }, { why: "NOT_IN_ACCOUNT", wallet: WALLET }]) {
    const S = notCounted(note);
    assert.equal(V.derive(S).state, "notcounted");
    const t = words(V.today(S, actions()));
    assert.match(t, /Your authorization doesn't count today\. The wallet that signed, 0x2b90…41d7, holds no TDH\. Sign again with one that does\. Sign again Signed again today, it counts from \w{3} \d{1,2} Nov\. If it's in your identity/, JSON.stringify(note));
    assert.match(t, /If it joined your identity lately, it counts once today's TDH is in, with nothing to sign\. If not, add it on Identity\. It counts from the next day's TDH\./);
    assert.equal(t.split("with nothing to sign").length - 1, 1, "with nothing to sign, once");
    assert.doesNotMatch(t, /consolidat|6529\.io|\b16\b/, JSON.stringify(note));
    assert.match(words(P.keys(S, actions())), /Not counted today · the wallet that signed holds no TDH/);
  }
  // only false says a consolidation day: anything else is an identity day's words
  assert.deepEqual(V.noteWords({ why: "NOT_IN_ACCOUNT", wallet: WALLET, by_identity: false }).slice(1), V.NOT_CONSOLIDATED_HOW);
  for (const by_identity of [true, undefined, null, "false", 0]) {
    assert.deepEqual(V.noteWords({ why: "NOT_IN_ACCOUNT", wallet: WALLET, by_identity }).slice(1), V.NOT_IN_IDENTITY_HOW, String(by_identity));
  }
});

test("the identity full, on either kind of day and from an older node: no number, whatever max_wallets says", () => {
  store.clear();
  for (const extra of [{ by_identity: true, max_wallets: 16 }, { by_identity: false, max_wallets: 4 }, { account_wallets: 4 }, {}]) {
    const S = notCounted({ why: "ACCOUNT_FULL", wallet: WALLET, ...extra });
    const t = words(V.today(S, actions()));
    assert.match(t, /0x2b90…41d7 isn't in your identity\. Sign again with one of its wallets\./, JSON.stringify(extra));
    assert.doesNotMatch(t, /\b(4|16) wallets\b|most wallets allowed|already holds/, JSON.stringify(extra));
    assert.deepEqual(V.noteWords({ why: "ACCOUNT_FULL", wallet: WALLET, ...extra }), ["0x2b90…41d7 isn't in your identity. Sign again with one of its wallets.", null, null]);
  }
});

test("the account full, a newer authorization: why, the step and from when; within 40 words", () => {
  store.clear();
  const full = notCounted({ why: "ACCOUNT_FULL", wallet: WALLET, account_wallets: 4 });
  assert.match(words(V.today(full, actions())), /0x2b90…41d7 isn't in your identity\. Sign again with one of its wallets\. Sign again Signed again today, it counts from/);
  assert.doesNotMatch(words(V.today(full, actions())), /\b4 wallets\b/);
  assert.doesNotMatch(words(V.today(full, actions())), /most wallets allowed/);
  const rep = notCounted({ why: "REPLACED", wallet: WALLET });
  assert.match(words(V.today(rep, actions())), /A newer authorization leaves this key out, or another identity lists it\. Sign again from your identity\./);
  // each lede within its 20 words (the answer's 40 are the renders':
  // home-note-* in shots.mjs, 37 to 39)
  for (const why of ["NOT_IN_ACCOUNT", "ACCOUNT_FULL", "REPLACED"]) {
    const lede = V.noteWords({ why, wallet: WALLET, account_wallets: 4 })[0];
    const n = (lede.match(/[^\s ]+/g) || []).filter((w) => /[\p{L}\p{N}]/u.test(w)).length;
    assert.ok(n <= 20, `${why}: ${n} words`);
  }
  assert.match(words(P.keys(full, actions())), /Not counted today · its wallet isn't in your identity/);
  assert.match(words(P.keys(rep, actions())), /Not counted today · a newer authorization leaves it out/);
});

test("an older node, with no note: the words before", () => {
  store.clear();
  const t = words(V.today(notCounted(null), actions()));
  assert.match(t, /Most often the wallet that signed holds no TDH\./);
  assert.match(t, /Another cause/);
  assert.doesNotMatch(t, /Signed again today/);
});

test("joined after the cutoff: Today's Why that day gives the node's reason, the wallet and both days", () => {
  const S = { status: { today: T, keys: [{ authorization_note: { why: "JOINED_AFTER_CUTOFF", wallet: WALLET, cutoff_day: T - 1, counts_from_day: T + 1 } }] } };
  assert.equal(V.noteWhy(S, V.authNote(S.status.keys[0])), `The wallet that signed, 0x2b90…41d7, joined your identity after ${L.dayDate(T - 1)}'s cutoff, which today's list of signers uses, so it counts from ${L.dayDate(T + 1)}.`);
  assert.equal(V.noteWhy(S, { why: "NOT_IN_ACCOUNT", wallet: WALLET }), null, "only for the joined");
  assert.equal(V.noteWords({ why: "JOINED_AFTER_CUTOFF", wallet: WALLET }), null, "never a not-counted lede: it counts later");
});
