// Release 0.31.2: protecting a MetaMask wallet on 6529 (wallet.js protect,
// the Wallet tab's Protect page) sends its first rules, and the page counts
// them as done only once a block has them, as the passkey sign-up's are:
// "Sent. Confirming…" while they wait, plain words when the chain refused
// them in their block or the network no longer has them, and nothing once a
// block has them. Before, its record had no state, so a lost or refused
// protect left the home page saying the rules show "in a minute" for ever.
//
// Nothing offers to protect the wallet again while the last try can still
// go through (gone from this node alone, its window still open, with the
// ten minutes this computer's clock may run ahead of the node's), or once
// the chain has rules for it at its head, or when that read fails: a second
// POLICY_SET would contest the first, or be refused in its block and still
// pay its fee. Every wallet and figure is made up.
//
//   node --test crates/node-ui/tools/protect312.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { API, Wd, WL, NOW, MM, RULES, node, protectIt, press, words, buttons, record, look, at, atAsync, settle, protectPage, approve, K } from "./protectflow.mjs";

const IN_A_MINUTE = /They show here in a minute/;
// a protect's next step: the home page's button opens the Protect page
// (protectbutton312)
const NEXT = "Set a daily limit again.";
// when a gone try is over: its window, the answer's half minute, and the
// ten minutes this computer's clock may run ahead of the node's
const endOf = (rec) => rec.until + 30_000 + API.CLOCK_ROOM_MS;
const written = Wd.SIGNUP.written;

test("must fail on 0.31.1's claim line: a protect's rules are recorded as sent, with their window, and followed", async () => {
  const { S, sent, rec } = await protectIt();
  assert.equal(sent.filter(([p]) => p === API.SUBMIT).length, 1, "sent");
  assert.equal(rec.kind, "protect");
  assert.equal(rec.state, "sent");
  assert.equal(rec.sentAt, NOW);
  assert.match(rec.txId, /^0x[0-9a-f]{64}$/i);
  assert.equal(rec.until, NOW + 3_600_000, "its signed header's expiresAt");
  assert.match(rec.nonce, /^\d+$/);
  const t = words(S);
  assert.ok(t.includes("Sent. Confirming this wallet's daily limit with the 6529 network…"), t);
  // the activity list still reads it as the wallet protected
  assert.match(Wd.recordWords(rec), /^Daily limit set to 100 \$fake6529 a day\./);
});

test("must fail on 0.31.1's claim line: refused in its block, the home page says so; the Protect page opens for it", async () => {
  const { S } = await protectIt();
  look(S, { tx: () => ({ status: "failed", result: { code: "0x0305", name: "FEE_UNCOVERED" } }) });
  assert.equal(record(S).state, "failed");
  const t = words(S);
  assert.ok(t.includes(`This wallet's daily limit didn't go through: the 6529 network refused it in its block. ${NEXT}`), t);
  assert.ok(t.includes("Your wallet's rules aren't in place."), t);
  assert.doesNotMatch(t, IN_A_MINUTE);
  // the Protect page, the chain holding no rules for it: on to a new code
  protectPage(S);
  press(S, "Set a daily limit");
  await settle();
  assert.ok(buttons(S).includes(written), words(S));
});

test("must fail on 0.31.1's claim line and on the first fix: gone from this node at two minutes, it can still go through; past its window, it didn't reach a block", async () => {
  const { S } = await protectIt();
  at(NOW + WL.SENT_GONE_MS + 1000, () => look(S, { tx: () => null }));
  const rec = record(S);
  assert.equal(rec.state, "gone");
  const end = endOf(rec);
  // said where the page stands, as news, not as a refusal
  assert.deepEqual(S.wl.msg.slice(0, 2), [false, `Your daily limit from the last try can still go through. Check back after ${Wd.when(end)}.`]);
  const t = at(NOW + WL.SENT_GONE_MS + 1000, () => words(S));
  assert.ok(t.includes(`Your daily limit from the last try can still go through. Check back after ${Wd.when(end)}.`), t);
  assert.doesNotMatch(t, /didn't reach a block|Set a daily limit again|They show here in a minute/);
  const late = at(end + 1, () => words(S));
  assert.ok(late.includes(`This wallet's daily limit didn't reach a block: the 6529 network no longer has it. ${NEXT}`), late);
  assert.doesNotMatch(late, IN_A_MINUTE);
});

test("must fail on 0.31.1's claim line: once a block has it, the line goes", async () => {
  const { S } = await protectIt();
  assert.ok(words(S).includes("Sent. Confirming this wallet's daily limit"));
  look(S, { tx: () => ({ status: "in_block", height: 40 }) });
  assert.equal(record(S).state, "in");
  assert.doesNotMatch(words(S), /Confirming this wallet.s daily limit|daily limit didn.t/i);
});

test("must fail on the first fix: rules at the head finish the protect, refused or not, and no bad line stays", async () => {
  for (const tx of [() => ({ status: "failed", result: { name: "FEE_UNCOVERED" } }), () => null]) {
    const { S } = await protectIt();
    at(NOW + WL.SENT_GONE_MS + 1000, () => look(S, { tx }));
    assert.notEqual(record(S).state, "sent");
    look(S, { wallet: [200, { data: { policy: RULES, lock: null, pending: null } }] });
    assert.equal(record(S).state, "in");
    assert.doesNotMatch(words(S), /this wallet's daily limit|aren't in place|Set a daily limit again/i);
  }
});

test("must fail on the first fix: the Protect page offers nothing to sign once the chain has the wallet's rules", async () => {
  const { S } = await protectIt();
  look(S, { tx: () => ({ status: "failed", result: { name: "FEE_UNCOVERED" } }) });
  protectPage(S);
  const n = node({ wallet: [200, { data: { policy: RULES, lock: null, pending: null } }] });
  press(S, "Set a daily limit");
  await settle();
  assert.ok(words(S).includes(WL.PROTECTED_ALREADY), words(S));
  assert.ok(!buttons(S).includes(written), "no new code");
  assert.equal(record(S).state, "in", "and its last try is done");
  // a page already at the last step (the rules landed meanwhile): Approve
  // drafts nothing and asks MetaMask nothing
  const raw = K.newRecoveryRaw();
  S.wl.flow.protect = { step: 3, account: MM, raw, others: [] };
  S.wl.msg = null;
  approve(S, raw);
  await settle();
  assert.ok(words(S).includes(WL.PROTECTED_ALREADY), words(S));
  assert.ok(!buttons(S).includes("Approve in Your wallet app"), "nothing left to approve");
  assert.equal(n.sent.filter(([p]) => p === API.DRAFT || p === API.SUBMIT).length, 0, "nothing drafted or sent");
  assert.equal(n.asks.sign, 0, "nothing to sign");
});

test("must fail on the first fix: the Protect page offers nothing while the last try can still go through", async () => {
  const { S } = await protectIt();
  at(NOW + WL.SENT_GONE_MS + 1000, () => look(S, { tx: () => null }));
  const end = endOf(record(S));
  protectPage(S);
  await atAsync(NOW + WL.SENT_GONE_MS + 1000, async () => { press(S, "Set a daily limit"); await settle(); });
  assert.ok(words(S).includes(`Your daily limit from the last try can still go through. Check back after ${Wd.when(end)}.`), words(S));
  assert.ok(!buttons(S).includes(written), "no new code");
  // waiting, sent, the same
  const s2 = (await protectIt()).S;
  protectPage(s2);
  press(s2, "Set a daily limit");
  await settle();
  assert.ok(words(s2).includes("Your daily limit from the last try can still go through."), words(s2));
  assert.ok(!buttons(s2).includes(written));
  // past its window, and the chain holding no rules: on to a new code
  protectPage(S);
  await atAsync(end + 1, async () => { press(S, "Set a daily limit"); await settle(); });
  assert.ok(buttons(S).includes(written), words(S));
});

test("must fail on the first fix: a read of the wallet that fails offers nothing on the Protect page", async () => {
  const { S } = await protectIt();
  look(S, { tx: () => ({ status: "failed", result: { name: "FEE_UNCOVERED" } }) });
  protectPage(S);
  const n = node({ wallet: [503, {}] });
  press(S, "Set a daily limit");
  await settle();
  assert.ok(words(S).includes("This app couldn't check whether this wallet has a daily limit. Nothing was signed. Try again in a few seconds."), words(S));
  assert.ok(!buttons(S).includes(written), "no new code");
  assert.equal(n.asks.sign, 0);
});

test("must fail on the first fix: the wallet's read answering again clears its earlier failure", async () => {
  const { S } = await protectIt();
  look(S, { tx: () => ({ status: "failed", result: { name: "FEE_UNCOVERED" } }), wallet: [503, {}] });
  assert.ok(words(S).includes("This app didn't get an answer about your wallet."), words(S));
  look(S, { wallet: [200, { data: { policy: null, lock: null, pending: null } }] });
  const t = words(S);
  assert.doesNotMatch(t, /didn't get an answer/);
  assert.ok(t.includes("Your wallet's rules aren't in place."), t);
});

test("must fail on the message-only head before the clock room: this computer's clock nine minutes ahead, a gone try is still out until its window on the node's clock is surely over", async () => {
  const AHEAD = 9 * 60_000;
  const { S } = await atAsync(NOW + AHEAD, () => protectIt());
  const rec = record(S);
  assert.equal(rec.until, NOW + 3_600_000, "the node's window");
  at(NOW + AHEAD + WL.SENT_GONE_MS + 1000, () => look(S, { tx: () => null }));
  assert.equal(record(S).state, "gone");
  const connect = async (t) => { protectPage(S); await atAsync(t, async () => { press(S, "Set a daily limit"); await settle(); }); };
  // a minute past its window by this computer's clock: the node's is eight
  // minutes short of it, so the try can still go through
  await connect(rec.until + 60_000);
  assert.ok(words(S).includes(`Your daily limit from the last try can still go through. Check back after ${Wd.when(rec.until + 30_000 + 600_000)}.`), words(S));
  assert.ok(!buttons(S).includes(written), "no new code");
  await connect(rec.until + 30_000 + 600_000 - 1);
  assert.ok(!buttons(S).includes(written), "not a moment early");
  await connect(rec.until + 30_000 + 600_000 + 1);
  assert.ok(buttons(S).includes(written), words(S));
});
