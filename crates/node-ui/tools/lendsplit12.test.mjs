// Proxy TDH to many in several sends (assets/ptdh.js): from rule version
// 12 each send takes as many names as this proxy's signers leave room for
// under maxTxWork's floor, 5,870,000 (`LEND_ROOM`, from the PTDH_GRANT sizing at stateRuPerByte
// 51), in the person's own order; before 12, today's limits.
//
//   node --test crates/node-ui/tools/lendsplit12.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom.mjs";

installDom();
const T = await import("../assets/ptdh.js");
const { OVER_MS } = await import("../assets/pending.js");

const ids = (n) => Array(n).fill("i");
const wallets = (n) => Array(n).fill("w");
const sizes = (kinds, set) => T.sendsOf(kinds, set).map((s) => s.length);

test("which signers: plain for one signature, the co-signer count otherwise, nothing before 12, undefined while read", () => {
  assert.equal(T.lendSetOf({ ruleVersion: 11, cosigners: 3, ownRules: true }), null);
  assert.equal(T.lendSetOf({ ruleVersion: 12, cosigners: 0, ownRules: false }), "plain");
  assert.equal(T.lendSetOf({ ruleVersion: 12, cosigners: 0, ownRules: true }), 0, "a wallet's own rules");
  assert.equal(T.lendSetOf({ ruleVersion: 12, cosigners: 1, ownRules: false }), 1);
  assert.equal(T.lendSetOf({ ruleVersion: 12, cosigners: 15, ownRules: true }), 15);
  assert.equal(T.lendSetOf({ ruleVersion: 13, cosigners: 22, ownRules: false }), 15, "never past 16 entries");
  assert.equal(T.lendSetOf({ ruleVersion: 12, cosigners: undefined, ownRules: false }), undefined);
  assert.equal(T.lendSetOf({ ruleVersion: 12, cosigners: 1, ownRules: undefined }), undefined);
});

test("the edges at maxTxWork's floor, 5,870,000: one signature 20/21, one co-signer 19/20, 16 passkey entries 10/11; wallets 18/19 and 9/10", () => {
  // one signature with the identity's policy
  assert.deepEqual(sizes(ids(20), "plain"), [20]);
  assert.deepEqual(sizes(ids(21), "plain"), [20, 1]);
  // one co-signer (or the wallet's own rules, or a sponsor: the cautious row 0)
  assert.deepEqual(sizes(ids(19), 1), [19]);
  assert.deepEqual(sizes(ids(20), 1), [19, 1]);
  assert.deepEqual(sizes(ids(19), 0), [19]);
  assert.deepEqual(sizes(ids(20), 0), [19, 1]);
  // 16 passkey entries: entry 0 and 15 co-signers
  assert.deepEqual(sizes(ids(10), 15), [10]);
  assert.deepEqual(sizes(ids(11), 15), [10, 1]);
  // wallet recipients
  assert.deepEqual(sizes(wallets(18), "plain"), [18]);
  assert.deepEqual(sizes(wallets(19), "plain"), [18, 1]);
  assert.deepEqual(sizes(wallets(17), 0), [17]);
  assert.deepEqual(sizes(wallets(18), 0), [17, 1]);
  assert.deepEqual(sizes(wallets(9), 15), [9]);
  assert.deepEqual(sizes(wallets(10), 15), [9, 1]);
  // proxy TDH to many: as many sends as it takes
  assert.deepEqual(sizes(ids(45), 15), [10, 10, 10, 10, 5]);
  // one name always fits, whatever the signers
  for (const set of ["plain", ...Array.from({ length: 16 }, (_, k) => k)]) {
    assert.ok(T.lendFits(1, 0, set) && T.lendFits(0, 1, set), String(set));
    assert.ok(!T.lendFits(21, 0, set), `maxGranteesPerTx, ${set}`);
  }
});

test("before rule version 12: 20 a send, or 18 once a wallet is among them", () => {
  assert.deepEqual(sizes(ids(20), null), [20]);
  assert.deepEqual(sizes(ids(21), null), [20, 1]);
  assert.deepEqual(sizes([...ids(17), "w"], null), [18]);
  assert.deepEqual(sizes([...ids(18), "w"], null), [18, 1]);
  assert.deepEqual(sizes(wallets(19), null), [18, 1]);
});

test("a mixed list goes out in the order named: each send takes the next names while they fit", () => {
  // one co-signer: 10 identities leave room for 8 wallets (`LEND_ROOM[1][10]`)
  const kinds = [...ids(10), ...wallets(10)];
  const sends = T.sendsOf(kinds, 1);
  assert.deepEqual(sends, [Array.from({ length: 18 }, (_, i) => i), [18, 19]]);
  // a wallet first: the identities after it still fit as the row allows
  const mixed = ["w", "i", "w", ...ids(17), "w"];
  const m = T.sendsOf(mixed, "plain");
  assert.deepEqual(m.flat(), mixed.map((_, i) => i), "every name once, in order");
  assert.ok(m.every((s) => { const a = s.filter((i) => mixed[i] === "i").length, b = s.length - a; return T.lendFits(a, b, "plain"); }));
  assert.equal(m.length, 2);
  // the room table: every row's first identity count fits, one more doesn't
  for (const [set, row] of Object.entries(T.LEND_ROOM)) {
    row.forEach((b, a) => {
      if (b < 0) return assert.ok(!T.lendFits(a, 0, set === "plain" ? set : Number(set)), `${set}: ${a} identities`);
      assert.ok(T.lendFits(a, b, set === "plain" ? set : Number(set)), `${set}: ${a} + ${b}`);
      if (a + b < 20) assert.ok(!T.lendFits(a, b + 1, set === "plain" ? set : Number(set)), `${set}: ${a} + ${b + 1}`);
    });
  }
});

test("why proxy TDH goes out in sends, in plain words", () => {
  assert.equal(T.splitReason({ cosigners: 1 }, 1, ids(20)), "your identity's rules need a second signature");
  assert.equal(T.splitReason({ cosigners: 2 }, 2, ids(20)), "your identity's rules need 3 signatures");
  assert.equal(T.splitReason({ cosigners: 0, ownRules: true }, 0, ids(20)), "this wallet has its own signing rules");
  assert.equal(T.splitReason({ cosigners: 0 }, "plain", ids(21)), "one send takes at most 20 names");
  assert.equal(T.splitReason({ cosigners: 0 }, "plain", wallets(20)), "each wallet named takes a little more room");
  assert.equal(T.splitReason({ ruleVersion: 11 }, null, [...ids(18), "w"]), "one send takes at most 18 names once a wallet is among them");
  assert.equal(T.splitReason({ ruleVersion: 11 }, null, ids(21)), "one send takes at most 20 names");
});

test("the reason is what makes the sends more: 45 names with a co-signer go out in 3 either way, so the names", () => {
  assert.deepEqual(sizes(ids(45), 1), [19, 19, 7]);
  assert.deepEqual(sizes(ids(45), "plain"), [20, 20, 5]);
  assert.equal(T.splitReason({ cosigners: 1 }, 1, ids(45)), "one send takes at most 20 names");
  // 39: 3 sends with the co-signer, 2 without
  assert.equal(T.splitReason({ cosigners: 1 }, 1, ids(39)), "your identity's rules need a second signature");
  assert.equal(T.splitReason({ cosigners: 0, ownRules: true }, 0, ids(40)), "this wallet has its own signing rules");
  assert.equal(T.splitReason({ cosigners: 0, ownRules: true }, 0, ids(57)), "one send takes at most 20 names");
});

test("the rule version not yet read: the form waits; a wallet's own rules are read at every version, for its stop", () => {
  assert.equal(T.lendSetOf({ ruleVersion: undefined }), undefined);
  assert.equal(T.lendSetOf({}), undefined);
  assert.equal(T.lendSetOf({ ruleVersion: 11, cosigners: 0, ownRules: undefined }), undefined);
  assert.equal(T.lendSetOf({ ruleVersion: 11, cosigners: 0, ownRules: false }), null);
  assert.equal(T.lendSetOf({ ruleVersion: 10, cosigners: 0, ownRules: true }), null);
  // the form's own fallback, with no reader of signers, never waits
  assert.equal(T.lendSetOf({ ruleVersion: 0, ownRules: false }), null);
});

test("the one-signature row holds without a sponsor only: 20 identities or 18 wallets, a sponsor's cautious row 19 or 17", () => {
  assert.equal(T.LEND_ROOM.plain[0], 18);
  assert.equal(T.LEND_ROOM.plain[20], 0);
  assert.equal(T.LEND_ROOM[0][0], 17);
  assert.equal(T.LEND_ROOM[0][19], 0);
  assert.equal(T.LEND_ROOM[0][20], -1);
});

const P1 = "0x" + "ab".repeat(32);
const TX = "0x" + "7e".repeat(32);
const next = (who = ["sample_q21"]) => ({ p: P1, L: { who }, sent: [], batch: { names: ["sample_q1"], raw: ["sample_q1"] } });

test("a send on its way: in a block it is sent; failed or out of time, its names come back first; gone from the node it still holds its names until its time is over; a signing request is never gone at a 404", () => {
  const at = 1_000_000;
  const S = (tx, txAt) => ({ idv: { tx: tx === undefined ? {} : { [TX]: tx }, txAt: txAt === undefined ? {} : { [TX]: txAt } } });
  const put = (kind = "sent", who) => T.lendSent(next(who), { txId: TX.toUpperCase().replace("0X", "0x"), until: at + 3_600_000, at, kind });
  put();
  assert.equal(T.heldLend(P1).pending.txId, TX, "kept in lower case");
  // nothing known yet, or a 404 inside two minutes: still on its way
  assert.ok(T.lendNow(S(), P1, at).pending);
  assert.ok(T.lendNow(S(null, at + 119_999), P1, at).pending);
  // in a block: sent, the rest stay
  let h = T.lendNow(S({ status: "in_block", height: 5 }), P1, at);
  assert.deepEqual([h.pending, h.sent, h.L.who], [undefined, [{ names: ["sample_q1"] }], ["sample_q21"]]);
  // the last send in a block ends the hold
  put("sent", []);
  assert.equal(T.lendNow(S({ status: "final", height: 5 }), P1, at), null);
  assert.equal(T.heldLend(P1), null);
  const over = at + 3_600_000 + OVER_MS;
  for (const [s, now, why] of [[S({ status: "failed", height: 5 }), at, "failed"], [S({ status: "pending" }, over), over, "over"]]) {
    put();
    h = T.lendNow(s, P1, now);
    assert.deepEqual([h.pending, h.L.who, h.back.why, h.back.names], [undefined, ["sample_q1", "sample_q21"], why, ["sample_q1"]]);
  }
  // gone: the node let it go two minutes after it was sent, but a peer's
  // pool may still hold it, so it can arrive until its time is over: its
  // names stay held
  put();
  h = T.lendNow(S(null, at + 120_000), P1, at + 120_000);
  assert.deepEqual([h.gone, h.pending.txId, h.back, h.L.who], [true, TX, undefined, ["sample_q21"]]);
  assert.equal(T.heldLend(P1).gone, undefined, "only how it reads now, never kept");
  // gone, then it arrives after all: sent, the rest stay
  h = T.lendNow(S({ status: "in_block", height: 7 }, at + 600_000), P1, at + 600_000);
  assert.deepEqual([h.pending, h.gone, h.sent, h.L.who], [undefined, undefined, [{ names: ["sample_q1"] }], ["sample_q21"]]);
  // gone, then over (an answer OVER_MS past its time, still none): its names come back first
  put();
  assert.ok(T.lendNow(S(null, at + 3_600_000 + 10_000), P1, at + 3_600_000 + 10_000).gone, "within the margin, still gone and held");
  h = T.lendNow(S(null, over), P1, over);
  assert.deepEqual([h.pending, h.L.who, h.back.why], [undefined, ["sample_q1", "sample_q21"], "over"]);
  // a signing request: the node has it only once its last signer sends it
  put("request");
  assert.ok(T.lendNow(S(null, at + 600_000), P1, at).pending);
  assert.equal(T.lendNow(S(null, over), P1, over).back.why, "over");
  // out of time only by an answer taken after it: the page's clock past
  // the end with the last answer from before it changes nothing, and a
  // later answer that shows a block counts it sent
  put();
  assert.ok(T.lendNow(S({ status: "pending" }, at + 3_599_000), P1, at + 3_605_000).pending, "the last answer came before the end");
  assert.ok(T.lendNow(S({ status: "pending" }, at + 3_610_000), P1, at + 3_610_000).pending, "within the margin");
  h = T.lendNow(S({ status: "in_block", height: 9 }, at + 3_640_000), P1, at + 3_640_000);
  assert.deepEqual([h.pending, h.back, h.sent], [undefined, undefined, [{ names: ["sample_q1"] }]], "it landed in its last seconds: sent, its names not back");
  // proxy TDH of one send keeps no hold
  put();
  T.lendSent({ p: P1, done: true }, { txId: TX });
  assert.equal(T.heldLend(P1), null);
});

test("Drop the rest keeps a send on its way followed; with storage off the hold lives in this visit's memory", () => {
  T.lendSent(next(), { txId: TX, until: 5, at: 1, kind: "sent" });
  T.dropRest(P1);
  assert.deepEqual([T.heldLend(P1).L.who, T.heldLend(P1).pending.txId], [[], TX]);
  T.dropLend(P1);
  assert.equal(T.heldLend(P1), null);
  const was = window.localStorage;
  const off = () => { throw new Error("storage off"); };
  window.localStorage = { getItem: off, setItem: off, removeItem: off };
  try {
    T.lendSent(next(), { txId: TX, until: 5, at: 1, kind: "sent" });
    assert.deepEqual(T.heldLend(P1).L.who, ["sample_q21"]);
    assert.equal(T.heldLend(P1.toUpperCase().replace("0X", "0x")).pending.txId, TX);
    T.dropRest(P1);
    assert.deepEqual(T.heldLend(P1).L.who, []);
    T.dropLend(P1);
    assert.equal(T.heldLend(P1), null);
  } finally { window.localStorage = was; }
});
