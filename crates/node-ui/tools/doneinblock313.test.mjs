// A transaction is done as soon as a block on the chain holds it, with a
// note until it is final; a block that held it and wasn't kept is said
// plainly (txstate.js): waiting for a later block, or past its expiry, to
// look for it before sending it again. "Didn't go through" isn't shown yet:
// a 404 can come from a gap in the node's index. Three reads in order find
// a block that was kept after all. These are the words and the rule, then the
// screens that read GET /chain/tx and an account's transfers: Chain's
// transaction page, Send's transfer page and Account's list.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { actions } from "./fixtures.mjs";

installDom();
const T = await import("../assets/txstate.js");
const E = await import("../assets/explorer.js");
const SEND = await import("../assets/send.js");
const AW = await import("../assets/awards.js");
const L = await import("../assets/lib.js");

const FAKE = JSON.parse(readFileSync(new URL("./fakechain.json", import.meta.url), "utf8"));
const STORY = FAKE.stories.awards, X = STORY.explorer, CHAIN = STORY.chain;
const clone = (x) => JSON.parse(JSON.stringify(x));
const settle = async () => { for (let i = 0; i < 12; i++) await new Promise((r) => setImmediate(r)); };
const OWN = X.tx.own, ID = OWN.id, ROOT = OWN.block.root, H = OWN.block.height;
const OTHER_ROOT = "0x" + "5c".repeat(32);
const NOW = CHAIN.head.time;
const UNTIL = NOW + 40 * 60000;
const utc = (ms) => `${new Date(ms).toISOString().slice(11, 16)} UTC`;

// The node's answers by path; anything else a 404 with the node's body.
let reply = {}, asked = [];
globalThis.fetch = async (path) => {
  asked.push(path);
  const r = reply[path];
  const [status, out] = r ? r() : [404, { error: { code: "not_found", message: "neither a block on this node's chain nor its pool holds that transaction" } }];
  return { ok: status < 400, status, json: async () => out };
};
const fresh = () => { reply = {}; asked = []; };
const CHECK_PATHS = (until = true) => [...(until ? ["/api/v1/chain"] : []), `/api/v1/chain/id/tx/${ID}`, `/api/v1/chain/block/${H}`];
// the three reads of the check, each as given
function checkReads({ fin = UNTIL, tx = [404, { error: { code: "not_found" } }], block = [200, { height: H, root: OTHER_ROOT, state: "final" }] } = {}) {
  reply["/api/v1/chain"] = () => [200, { ...clone(CHAIN), finalized: { height: H + 40, time: fin } }];
  reply[`/api/v1/chain/id/tx/${ID}`] = () => tx;
  reply[`/api/v1/chain/block/${H}`] = () => block;
}
const UNAVAILABLE = [503, { error: { code: "unavailable", message: "this node hasn't read its chain yet; ask again shortly" } }];

// ---------------------------------------------------------------- the words
test("the words: done, the note until final, and a block that wasn't kept before and after its expiry", () => {
  assert.equal(T.DONE, "Done");
  assert.equal(T.WAITING, "Waiting for a block");
  assert.equal(T.GONE, "Didn't go through");
  assert.equal(T.finalNote(null), "Final in a few minutes");
  assert.equal(T.finalNote("14:32"), "Final at about 14:32");
  assert.equal(T.waitNote(UNTIL, NOW, utc), `The block it was in wasn't kept. It can still go into a later block until ${utc(UNTIL)}.`);
  assert.equal(T.waitNote(null, NOW, utc), "The block it was in wasn't kept. It can still go into a later block.");
  // at its expiry no new block can take it: no "can still", look for it first
  assert.equal(T.waitNote(UNTIL, UNTIL, utc), "The block it was in wasn't kept. Check whether it appears here before you send it again.");
  assert.equal(T.NOT_KEPT_GONE, "The block it was in wasn't kept, so nothing changed and no fee was taken. You can send it again.");
  assert.equal(T.pastExpiry(UNTIL, UNTIL - 1), false);
  assert.equal(T.pastExpiry(UNTIL, UNTIL), true);
  assert.equal(T.pastExpiry(null, UNTIL), false, "no known expiry: never past it");
});

// ---------------------------------------------------------------- GET /v1/tx
test("a /v1/tx answer: seen in a block, then pending or a 404, waits again; a 503 never moves it", () => {
  fresh();
  const m = T.memo({});
  assert.equal(T.afterBlock(m, ID, { status: "pending" }), null, "never seen in a block: the screen's own words");
  assert.equal(T.afterBlock(m, ID, null, { finalTime: UNTIL, until: UNTIL }), null);
  assert.equal(T.afterBlock(m, ID, { status: "in_block", height: H, block: ROOT }, { until: UNTIL }), null, "in a block: done");
  assert.deepEqual(T.seenBlock(m, ID), { height: H, root: ROOT, until: UNTIL, final: false, sure: null, askedAt: 0 });
  assert.equal(T.afterBlock(m, ID, undefined), null, "a 503: no change");
  assert.equal(T.afterBlock(m, ID, { status: "pending" }), "waiting");
  assert.equal(T.afterBlock(m, ID, null, { finalTime: UNTIL - 1 }), "waiting", "a 404 before the final blocks pass its expiry");
  assert.deepEqual(T.afterWords(m, "waiting", ID, { now: NOW, at: utc }), { label: "Waiting for a block", note: `The block it was in wasn't kept. It can still go into a later block until ${utc(UNTIL)}.` });
  assert.deepEqual(T.afterWords(m, "waiting", ID, { now: UNTIL, at: utc }), { label: null, note: "The block it was in wasn't kept. Check whether it appears here before you send it again." });
  assert.deepEqual(asked, [], "nothing asked before its expiry");
  // seen final: a later 404 isn't a block that wasn't kept
  const f = T.memo({});
  T.afterBlock(f, ID, { status: "final", height: H, block: ROOT });
  assert.equal(T.afterBlock(f, ID, null, { finalTime: UNTIL, until: UNTIL }), null);
});

test("all three reads agreeing that its block wasn't kept still says only to look for it, never didn't go through: a 404 can come from a gap in the node's index", async () => {
  fresh();
  checkReads();
  const m = T.memo({});
  let drawn = 0;
  const o = { finalTime: UNTIL, until: UNTIL, redraw: () => drawn++ };
  T.afterBlock(m, ID, { status: "in_block", height: H, block: ROOT }, o);
  assert.equal(T.afterBlock(m, ID, null, o), "waiting");
  await settle();
  assert.deepEqual(asked, CHECK_PATHS(), "each read after the one before");
  assert.equal(drawn, 1, "the page drawn again once it knows");
  assert.equal(T.afterBlock(m, ID, null, o), "waiting");
  assert.deepEqual(T.afterWords(m, "waiting", ID, { now: UNTIL }), { label: null, note: "The block it was in wasn't kept. Check whether it appears here before you send it again." });
  await settle();
  assert.equal(T.afterBlock(m, ID, null, o), "waiting");
  assert.equal(asked.length, 3, "another root found: not asked again");
  // an expired row the same way
  const r = T.memo({});
  T.rowAfterBlock(r, { id: ID, state: "in_block", block: { height: H, root: ROOT } }, { own: true });
  T.rowAfterBlock(r, { id: ID, state: "expired", block: null }, { own: true });
  await settle();
  assert.equal(T.rowAfterBlock(r, { id: ID, state: "expired", block: null }, { own: true }), "unsure");
});

test("the same root at the seen height: its block was kept, so nothing more is said", async () => {
  fresh();
  checkReads({ block: [200, { height: H, root: ROOT, state: "final" }] });
  const m = T.memo({});
  const o = { finalTime: UNTIL, until: UNTIL };
  T.afterBlock(m, ID, { status: "in_block", height: H, block: ROOT }, o);
  T.afterBlock(m, ID, null, o);
  await settle();
  assert.equal(T.afterBlock(m, ID, null, o), null);
  assert.equal(T.afterBlock(m, ID, { status: "pending" }, o), null);
});

test("a 503 anywhere in the check, a block not final yet, or final blocks short of its expiry: the next read isn't asked, and its block is never taken as kept", async () => {
  const [CH, TX, BL] = CHECK_PATHS();
  for (const [why, reads, then] of [
    ["the transaction's read a 503", { tx: UNAVAILABLE }, [CH, TX]],
    ["the chain's read a 503", { fin: null }, [CH]],
    ["the block's read a 503", { block: UNAVAILABLE }, [CH, TX, BL]],
    ["the block at that height not final yet", { block: [200, { height: H, root: ROOT, state: "not_final" }] }, [CH, TX, BL]],
    ["the final blocks short of its expiry", { fin: UNTIL - 1 }, [CH]],
    ["the transaction in the pool again", { tx: [200, { data: { txId: ID, status: "pending" } }] }, [CH, TX]],
  ]) {
    fresh();
    checkReads(reads);
    if (reads.fin === null) reply["/api/v1/chain"] = () => UNAVAILABLE;
    const m = T.memo({});
    const o = { finalTime: UNTIL, until: UNTIL };
    T.afterBlock(m, ID, { status: "in_block", height: H, block: ROOT }, o);
    T.afterBlock(m, ID, null, o);
    await settle();
    assert.deepEqual(asked, then, why);
    assert.equal(T.afterBlock(m, ID, null, o), "waiting", why);
    assert.deepEqual(T.afterWords(m, "waiting", ID, { now: UNTIL }), { label: null, note: T.NOT_KEPT_CHECK }, why);
  }
});

test("where the page can't run the check (a row with no block root): past its expiry, look for it first, never didn't go through", async () => {
  fresh();
  checkReads();
  const m = T.memo({});
  // an account's transfer row names its block's height, not its root
  T.rowAfterBlock(m, { id: ID, state: "in_block", block: { height: H } }, { own: true, until: UNTIL });
  assert.equal(T.rowAfterBlock(m, { id: ID, state: "waiting_for_block", block: null }, { own: true }), "waiting");
  assert.equal(T.rowAfterBlock(m, { id: ID, state: "expired", block: null }, { own: true }), "unsure");
  await settle();
  assert.equal(T.rowAfterBlock(m, { id: ID, state: "expired", block: null }, { own: true }), "unsure");
  assert.deepEqual(asked, [], "nothing asked: the check can't be made");
  assert.deepEqual(T.afterWords(m, "unsure", ID), { label: null, note: "The block it was in wasn't kept. Check whether it appears here before you send it again." });
});

// ---------------------------------------------------------------- Chain's transaction page
const exState = (tx, o = {}) => ({ path: `/chain/tx/${ID}`, session: { admin: true, mode: "node" }, chain: clone(CHAIN), now: () => NOW / 1000,
  ex: { block: {}, tx: { [ID]: tx }, account: {}, transfers: {}, seen: {}, find: {}, names: {}, pool: {}, ...o } });
const exView = (S) => E.explorerPage(S, actions());
const tags = (v) => all(all(all(v.main, "section.exhero")[0], "div.eyebrow1")[0], "span.tag,a.tag").map(textOf);
const answerOf = (v) => textOf(all(v.main, "[data-answer]")[0]);
const row = (o) => ({ ...clone(OWN), ...o, block: o.block === null ? null : { ...clone(OWN.block), ...(o.block || {}) } });

test("Chain's transaction page: Done in a block with the note until final; final, Done alone; failed as before", () => {
  const eta = OWN.block.time + 10 * 60000;
  const inb = exView(exState(row({ state: "in_block", final_time: null, final_eta: eta, block: { final: false, safe: false } })));
  assert.deepEqual(tags(inb), ["Done"]);
  assert.match(answerOf(inb), new RegExp(`UTC\\. Final at about ${utc(eta)}\\.$`));
  assert.match(textOf(inb.main), /Final Not yet About \d\d:\d\d UTC/, "the block's facts stay");
  const noEta = exView(exState(row({ state: "in_block", final_time: null, final_eta: null, block: { final: false, safe: false } })));
  assert.match(answerOf(noEta), /UTC\. Final in a few minutes\.$/);
  const fin = exView(exState(row({})));
  assert.deepEqual(tags(fin), ["Done"]);
  assert.doesNotMatch(answerOf(fin), /Final (in|at about)/);
  const failed = exView(exState(row({ state: "failed", result: { ok: false, code: "0x1007", words: "The wallet no longer held enough." } })));
  assert.deepEqual(tags(failed), ["Failed"]);
  assert.match(answerOf(failed), /It failed: the amount didn't move and its fee was charged\.$/);
});

test("Chain's transaction page: seen in a block, then waiting again; then the send book's expired: look for it first, even once the check finds another root", async () => {
  fresh();
  const S = exState(row({ state: "in_block", final_time: null, final_eta: null, block: { final: false, safe: false } }));
  exView(S);
  // the head moved: the node's send book has it again, no block
  S.ex.tx[ID] = row({ state: "waiting_for_block", block: null, fee: null, result: null, computation: null, final_time: null });
  const wait = exView(S);
  assert.deepEqual(tags(wait), ["Waiting for a block"]);
  assert.match(answerOf(wait), /The block it was in wasn't kept\. It can still go into a later block\.$/);
  assert.match(textOf(all(wait.main, "figure")[0]), new RegExp(`In a block off the chain ${H.toLocaleString("en-US")}`));
  // the send book ends it: until the check agrees, its own words and the note
  checkReads();
  S.ex.tx[ID] = row({ state: "expired", block: null, fee: null, result: null, computation: null, final_time: null });
  let drawn = 0;
  const A = { ...actions(), rerender: () => drawn++ };
  const before = E.explorerPage(S, A);
  assert.deepEqual(tags(before), ["Expired, not sent"]);
  assert.match(answerOf(before), /The block it was in wasn't kept\. Check whether it appears here before you send it again\.$/);
  await settle();
  assert.deepEqual(asked, CHECK_PATHS(false), "the send book decided its expiry: the transaction, then the block");
  assert.equal(drawn, 1);
  const after = E.explorerPage(S, A);
  assert.deepEqual(tags(after), ["Expired, not sent"]);
  assert.match(answerOf(after), /The block it was in wasn't kept\. Check whether it appears here before you send it again\.$/);
  assert.doesNotMatch(textOf(after.main), /Didn't go through|no fee was taken|never in a block|Never/);
});

test("Chain's transaction page: your own that only a block off the chain holds waits for a later block; anyone else's as before", () => {
  const t = X.off_chain.transactions[0];
  const own = exView(exState({ ...clone(t), id: ID, own: "out" }));
  assert.deepEqual(tags(own), ["Waiting for a block"]);
  assert.match(answerOf(own), /The block it was in wasn't kept\. It can still go into a later block\.$/);
  // whether anyone else's waits in a pool isn't known here
  const theirs = exView(exState({ ...clone(t), id: ID, own: null }));
  assert.deepEqual(tags(theirs), ["Not on the chain"]);
  assert.match(answerOf(theirs), / Only a block off the chain holds it\.$/);
  assert.doesNotMatch(textOf(theirs.main), /can still go into a later block|wasn't kept/);
});

// ---------------------------------------------------------------- Send's transfer page
const TO = "0x91c2000000000000000000000000000000004b2e";
const sendState = () => ({ session: { admin: true, mode: "node", network: "devnet" }, chain: clone(CHAIN), now: () => NOW / 1000, awards: { account: OWN.from, kind: "address", role: "signer", spendable: "21620810000000000000000" },
  send: { wallet: null, account: OWN.from, phase: "idle", to: "", amt: "", addr: {}, msg: null, req: 0, mostSeen: null, checked: null } });
const tRow = (o) => ({ id: ID, dir: "out", counterparty: TO, amount: "10000000000000000000000", fee: "284000000000000000", max_fee: "568000000000000000", state: "in_block", height: H, time: NOW - 60000, final_time: null, final_eta: null, error: null, result_recorded: true, ...o });
const sendView = (S) => textOf(SEND.sendPage(S, actions(), ID).main);

test("Send's transfer page: Done in a block with the note; final, Done alone", () => {
  const S = sendState();
  S.sendTx = { [ID]: tRow({ final_eta: NOW + 8 * 60000 }) };
  assert.match(sendView(S), /^Send Done 10,000\.00 \$fake6529 sent\. 0x91c2…4b2e has it\. Final at about \d\d:\d\d UTC\. Signed/);
  S.sendTx = { [ID]: tRow({}) };
  assert.match(sendView(S), /has it\. Final in a few minutes\. Signed/);
  S.sendTx = { [ID]: tRow({ state: "final", final_time: NOW }) };
  const fin = sendView(S);
  assert.match(fin, /^Send Done 10,000\.00 \$fake6529 sent\. 0x91c2…4b2e has it\. Signed/);
  assert.doesNotMatch(fin, /Final (in|at about)/);
  assert.match(fin, /Send more$/);
});

test("Send's transfer page: seen in a block, then waiting again until its expiry, then look for it first; never didn't go through without a block root", async () => {
  fresh();
  const S = sendState();
  S.sendCheck = { [ID]: { at: NOW - 120000, until: UNTIL } };
  S.sendTx = { [ID]: tRow({}) };
  sendView(S);
  S.sendTx = { [ID]: tRow({ state: "waiting_for_block", height: null, fee: null }) };
  assert.match(sendView(S), new RegExp(`^Send Waiting for a block 10,000\\.00 \\$fake6529 is on its way\\. The block it was in wasn't kept\\. It can still go into a later block until ${"[^.]+"}\\.`));
  S.now = () => UNTIL / 1000;
  assert.match(sendView(S), /is on its way\. The block it was in wasn't kept\. Check whether it appears here before you send it again\./);
  S.sendTx = { [ID]: tRow({ state: "expired", height: null, fee: null }) };
  sendView(S);
  await settle();
  const main = SEND.sendPage(S, actions(), ID).main, ended = textOf(main);
  assert.match(ended, /^Send Your transfer hasn't shown up yet\. The block it was in wasn't kept\. Check whether it appears here before you send it again\./);
  assert.doesNotMatch(ended, /Didn't go through|No fee was paid|Nothing was sent/);
  // it may have gone through after all: Send again second
  assert.deepEqual(all(all(main, "div.txbtns")[0], "a,button").map(textOf), ["Back to Balance", "Send again"]);
  assert.deepEqual(asked, [], "a transfer row names no block root: no check");
});

// ---------------------------------------------------------------- Account's transfers
test("Account's transfers: Done with the note in a block, Done alone once final, and a block that wasn't kept", () => {
  const S = sendState();
  const eta = NOW + 8 * 60000;
  S.transfers = { transfers: [tRow({ final_eta: eta }), tRow({ id: "0x" + "ab".repeat(32), state: "final", final_time: NOW })], more: false };
  const items = all(AW.transfersCard(S, "$fake6529"), "li").map(textOf);
  assert.match(items[0], /· Final at about [^·]+ −10,000\.00 ?Done$/);
  assert.match(items[1], /fee 0\.28 −10,000\.00 ?Done$/);
  assert.doesNotMatch(items[1], /Final (in|at about)/);
  S.transfers = { transfers: [tRow({ state: "waiting_for_block", height: null, fee: null })], more: false };
  const again = all(AW.transfersCard(S, "$fake6529"), "li").map(textOf)[0];
  assert.match(again, /· The block it was in wasn't kept\. It can still go into a later block\. −10,000\.00 ?Waiting for a block$/);
});

// ---------------------------------------------------------------- replaced
test("a transfer another one replaced, after a block that wasn't kept: its own words and button order, and no check", async () => {
  fresh();
  checkReads();
  const m = T.memo({});
  T.rowAfterBlock(m, { id: ID, state: "in_block", block: { height: H, root: ROOT } }, { own: true, until: UNTIL });
  assert.equal(T.rowAfterBlock(m, { id: ID, state: "replaced", block: null }, { own: true }), null, "the screen's own replaced words");
  await settle();
  assert.equal(T.rowAfterBlock(m, { id: ID, state: "replaced", block: null }, { own: true }), null);
  assert.deepEqual(asked, [], "no check for a replaced one");
  // Chain's transaction page: Replaced, and why, as before
  const S = exState(row({ state: "in_block", final_time: null, final_eta: null, block: { final: false, safe: false } }));
  exView(S);
  S.ex.tx[ID] = row({ state: "replaced", block: null, fee: null, result: null, computation: null, final_time: null });
  exView(S);
  await settle();
  const v = exView(S);
  assert.deepEqual(tags(v), ["Replaced, not sent"]);
  assert.doesNotMatch(textOf(v.main), /Didn't go through|wasn't kept|send it again/);
  assert.match(textOf(v.main), /Another transaction from the same sender took its place\./);
  assert.deepEqual(asked, []);
  // Send's transfer page: the calm card, Back first, Send again second
  const P = sendState();
  P.sendTx = { [ID]: tRow({}) };
  sendView(P);
  P.sendTx = { [ID]: tRow({ state: "replaced", height: null, fee: null }) };
  sendView(P);
  await settle();
  const main = SEND.sendPage(P, actions(), ID).main;
  assert.match(textOf(main), /^Send Nothing was sent\. Another transfer from your wallet went through in its place, so this one never will\./);
  assert.doesNotMatch(textOf(main), /Didn't go through|wasn't kept/);
  const btns = all(main, "div.txbtns")[0];
  assert.deepEqual(all(btns, "a,button").map(textOf), ["Back to Balance", "Send again"]);
  assert.deepEqual(asked, []);
});

// ---------------------------------------------------------------- Done needs its result
test("Done only with the result present and went through: one in a block whose result wasn't recorded says where it is", () => {
  // Chain's transaction page and its records
  const bare = exView(exState(row({ state: "in_block", result: null, fee: null, final_time: null, final_eta: null, block: { final: false, safe: false } })));
  assert.deepEqual(tags(bare), ["In a block"]);
  assert.doesNotMatch(answerOf(bare), /Final (in|at about)/);
  // a search match carries no result: the block's words
  const match = (state) => textOf(L.h("span", E.matchOf({ chain: CHAIN }, { kind: "tx", id: ID, height: H, state }).sub));
  assert.equal(match("in_block"), `Block ${H.toLocaleString("en-US")} · In a block`);
  assert.equal(match("final"), `Block ${H.toLocaleString("en-US")} · Final`);
  // Account's list: a row whose result wasn't recorded
  const S = sendState();
  S.transfers = { transfers: [tRow({ result_recorded: false, fee: null })], more: false };
  assert.match(all(AW.transfersCard(S, "$fake6529"), "li").map(textOf)[0], /In a block$/);
});

test("the remembered block: a new height with no root forgets the old root, and then the check isn't made", async () => {
  fresh();
  checkReads();
  const m = T.memo({});
  T.see(m, ID, { state: "in_block", id: ID, block: { height: H, root: ROOT } }, UNTIL);
  assert.equal(T.seenBlock(m, ID).root, ROOT);
  T.see(m, ID, { state: "in_block", id: ID, block: { height: H + 3 } });
  assert.deepEqual([T.seenBlock(m, ID).height, T.seenBlock(m, ID).root], [H + 3, null], "the root named another block");
  T.see(m, ID, { state: "in_block", id: ID, block: { height: H + 3 } });
  assert.equal(T.seenBlock(m, ID).root, null);
  assert.equal(T.afterBlock(m, ID, null, { finalTime: UNTIL, until: UNTIL }), "waiting");
  await settle();
  assert.deepEqual(asked, [], "no root: no check");
  // the same height with no root keeps the root it saw
  const k = T.memo({});
  T.see(k, ID, { status: "in_block", height: H, block: ROOT });
  T.see(k, ID, { state: "in_block", id: ID, block: { height: H } });
  assert.equal(T.seenBlock(k, ID).root, ROOT);
});

test("one seen in a final block, a failed one too, is never read as a block that wasn't kept", () => {
  const m = T.memo({});
  T.rowAfterBlock(m, { id: ID, state: "failed", block: { height: H, root: ROOT, final: true } }, { own: true });
  assert.equal(T.seenBlock(m, ID).final, true);
  assert.equal(T.rowAfterBlock(m, { id: ID, state: "waiting_for_block", block: null }, { own: true }), null);
  assert.equal(T.rowAfterBlock(m, { id: ID, state: "expired", block: null }, { own: true }), null);
  assert.equal(T.afterBlock(m, ID, null, { finalTime: UNTIL, until: UNTIL }), null);
});

test("anyone else's transaction: nothing remembered, nothing more said than the node's row", () => {
  const m = T.memo({});
  assert.equal(T.rowAfterBlock(m, { id: ID, state: "in_block", block: { height: H, root: ROOT } }, { own: false }), null);
  assert.equal(T.seenBlock(m, ID), null, "not remembered");
  assert.equal(T.rowAfterBlock(m, { id: ID, state: "waiting_for_block", block: { height: H, root: ROOT } }, { own: false }), null);
  assert.equal(T.rowAfterBlock(m, { id: ID, state: "waiting_for_block", block: { height: H, root: ROOT } }), null, "own unless said");
});

test("Send's transfer page: one this tab saw final and the node then can't find is no block that wasn't kept", () => {
  const S = sendState();
  S.sendCheck = { [ID]: { at: NOW - 120000, until: UNTIL } };
  S.sendTx = { [ID]: tRow({ state: "final", final_time: NOW }) };
  sendView(S);
  S.sendTx = { [ID]: null };
  const t = sendView(S);
  assert.match(t, /^Send Your transfer hasn't shown up yet\. It can still go out until /);
  assert.doesNotMatch(t, /wasn't kept|Waiting for a block/);
});
