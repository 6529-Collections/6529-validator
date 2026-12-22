// Release 0.31.2: the home page's "Protect this wallet again" (wallet.js
// homePage) for a MetaMask wallet whose protect didn't go through. It shows
// only once that try is over (refused in its block, or past its window) and
// the wallet's read at the head answered with no rules: never on a failed
// read, never with rules there, never while the try can still go through
// (its window, half a minute, and the ten minutes this computer's clock may
// run ahead of the node's). Its line names it: "Set a daily limit again."
// It opens the Protect page, which checks the chain again (protect312).
// Every wallet and figure is made up.
//
//   node --test crates/node-ui/tools/protectbutton312.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { A, API, WL, NOW, RULES, protectIt, words, record, look, at, all, textOf } from "./protectflow.mjs";

const again = (S) => all(WL.walletPage(S, A).main, "a").find((x) => textOf(x).trim() === "Set a daily limit again");
const refused = () => ({ status: "failed", result: { code: "0x0305", name: "FEE_UNCOVERED" } });

test("must fail on the message-only head: refused in its block, and no rules at the head (none, or a 404): the Protect page again", async () => {
  for (const wallet of [[200, { data: { policy: null, lock: null, pending: null } }], [404, {}]]) {
    const { S } = await protectIt();
    look(S, { tx: refused, wallet });
    assert.equal(record(S).state, "failed");
    const b = again(S);
    assert.ok(b, words(S));
    assert.equal(b.getAttribute("href"), "/wallet/protect");
    assert.ok(words(S).includes("This wallet's daily limit didn't go through: the 6529 network refused it in its block. Set a daily limit again."), words(S));
  }
});

test("must fail on the first fix: a read of the wallet that fails shows no button", async () => {
  const { S } = await protectIt();
  look(S, { tx: refused, wallet: [503, {}] });
  assert.ok(words(S).includes("This app didn't get an answer about your wallet."), words(S));
  assert.ok(!again(S));
});

test("must fail on the first fix: gone from this node at two minutes, no button; past its window, the button", async () => {
  const { S } = await protectIt();
  at(NOW + WL.SENT_GONE_MS + 1000, () => look(S, { tx: () => null }));
  assert.equal(record(S).state, "gone");
  assert.ok(!at(NOW + WL.SENT_GONE_MS + 1000, () => again(S)), "it can still go through");
  const end = record(S).until + 30_000 + API.CLOCK_ROOM_MS;
  assert.ok(!at(record(S).until + 60_000, () => again(S)), "this computer's clock may be ahead of the node's");
  assert.ok(!at(end - 1, () => again(S)), "its window, the answer's half minute and the clock's ten minutes");
  assert.equal(at(end + 1, () => again(S)).getAttribute("href"), "/wallet/protect");
  assert.ok(at(end + 1, () => words(S)).includes("This wallet's daily limit didn't reach a block: the 6529 network no longer has it. Set a daily limit again."));
});

test("its reads failing past its window: not \"in a minute\" for ever; with no rules at the head, the Protect page again", async () => {
  const { S } = await protectIt();
  const a = S.wl.mem.wallets[0].address.toLowerCase();
  // every read of the protect's transaction fails (no answer about it); the
  // wallet's read at the head answers that it has no rules
  const failing = () => WL.walletReads(S, (key, path, ttl, ok, bad) => {
    if (/\/tx\/0x[0-9a-f]{64}$/.test(path)) bad({ status: 503 });
    else if (path === `${API.WALLETS}/${a}?at=head`) bad({ status: 404, code: "no_rules" });
  });
  const end = record(S).until + 30_000 + API.CLOCK_ROOM_MS;
  // inside its window: it can still go through, no button
  at(NOW + 20 * 60_000, failing);
  assert.ok(!at(NOW + 20 * 60_000, () => again(S)));
  // past the answer's seventy minutes but inside its window: still no button
  at(NOW + WL.SENT_UNANSWERED_MS + 1000, failing);
  if (NOW + WL.SENT_UNANSWERED_MS + 1000 < end) assert.ok(!at(NOW + WL.SENT_UNANSWERED_MS + 1000, () => again(S)));
  // past its window: no block can take it; the page says the rules aren't in
  // place (never "in a minute") and offers the Protect page again
  at(end + 1, failing);
  assert.equal(record(S).state, "sent", "nothing was answered about it");
  const t = at(end + 1, () => words(S));
  assert.ok(!t.includes("They show here in a minute"), t);
  assert.ok(t.includes("Your wallet's rules aren't in place."), t);
  assert.equal(at(end + 1, () => again(S)).getAttribute("href"), "/wallet/protect");
  // its line says its time is over, as for one gone past its window: not
  // "Checking" beside the button
  assert.ok(t.includes("This wallet's daily limit isn't in place, and its time to go through is over. Set a daily limit again."), t);
  assert.ok(!t.includes("Checking with the 6529 network"), t);
});

test("past its window with every read failing, the wallet's too: still being checked, never \"isn't in place\" without the button beside it", async () => {
  const { S } = await protectIt();
  const a = S.wl.mem.wallets[0].address.toLowerCase();
  const end = record(S).until + 30_000 + API.CLOCK_ROOM_MS;
  // before any read of this session (a page opened again), on the activity
  // list: being checked
  delete S.wl.reads[a];
  S.wl.heard = new Set();
  S.path = "/wallet/activity";
  let t = at(end + 1, () => words(S));
  S.path = "/wallet";
  assert.ok(!t.includes("isn't in place"), t);
  assert.ok(t.includes("Checking with the 6529 network…"), t);
  // every read fails: its transaction's and the wallet's own
  at(end + 1, () => WL.walletReads(S, (key, path, ttl, ok, bad) => {
    if (/\/tx\/0x[0-9a-f]{64}$/.test(path) || path === `${API.WALLETS}/${a}?at=head`) bad({ status: 503 });
  }));
  t = at(end + 1, () => words(S));
  assert.ok(t.includes("This app didn't get an answer about your wallet."), t);
  assert.ok(t.includes("Checking with the 6529 network…"), t);
  assert.ok(!t.includes("isn't in place, and its time to go through is over"), t);
  assert.ok(!at(end + 1, () => again(S)), "no button");
  S.path = "/wallet/activity";
  t = at(end + 1, () => words(S));
  S.path = "/wallet";
  assert.ok(!t.includes("isn't in place"), t);
  // the wallet's read answers no rules: the line and the button together
  at(end + 1, () => WL.walletReads(S, (key, path, ttl, ok, bad) => { if (path === `${API.WALLETS}/${a}?at=head`) bad({ status: 404, code: "no_rules" }); }));
  t = at(end + 1, () => words(S));
  assert.ok(t.includes("This wallet's daily limit isn't in place, and its time to go through is over. Set a daily limit again."), t);
  assert.ok(at(end + 1, () => again(S)));
});

test("rules at the head: no button, and the protect is done", async () => {
  const { S } = await protectIt();
  look(S, { tx: refused });
  look(S, { wallet: [200, { data: { policy: RULES, lock: null, pending: null } }] });
  assert.equal(record(S).state, "in");
  assert.ok(!again(S));
});

test("while it waits (sent), no button", async () => {
  const { S } = await protectIt();
  assert.equal(record(S).state, "sent");
  assert.ok(!again(S));
  assert.ok(!at(NOW + 20 * 60_000, () => again(S)));
});

test("no button before the wallet's read at the head has answered", async () => {
  const { S } = await protectIt();
  look(S, { tx: refused });
  S.wl.reads[S.wl.mem.wallets[0].address.toLowerCase()] = { balance: "0" };
  assert.ok(!again(S), words(S));
});
