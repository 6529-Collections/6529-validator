// Cancel waiting transactions (/transactions/cancel, 4 Dec): the
// transactions this validator sent that no block has taken yet, stopped by
// one NONCE_SKIP where the chain takes it: an identity's, from another line
// of the wallet that sent them, never in the namespace it skips and never a
// wallet's own. Cancelling one cancels the ones before it, and the review
// lists each in full. It is said done only once the cancel is in a block,
// counting only those no block took before it.
//
//   node --test crates/node-ui/tools/txcancel312.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { honestDraft, CHAIN, NOW, Z } from "./walletdraft.mjs";

installDom();
const C = await import("../assets/chain.js");
const P = await import("../assets/pending.js");
const X = await import("../assets/txcancel.js");
const T = await import("../assets/transactions.js");
const API = await import("../assets/wallet-api.js");

// Made-up wallets and identities: W sent the waiting ones; P1 is its
// identity; W6 a 6529 wallet of this computer.
const W = "0x" + "a7".repeat(20), W2 = "0x" + "b8".repeat(20), W6 = "0x" + "c9".repeat(20);
const P1 = "0x" + "1d".repeat(32);
const word = (a) => "0x" + "0".repeat(24) + a.slice(2).toLowerCase();
const space = (o) => P.nonceSpace(o);
const OPS = (names) => ({ ops: names.map((name) => ({ name })) });
Date.now = () => NOW;
const settle = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r)); };
// A page state on a fresh store: this chain, the node's time NOW.

function fresh(o = {}) {
  window.localStorage.clear();
  window.sessionStorage.clear();
  return { path: X.CANCEL_PATH, now: () => NOW / 1000, chain: { ...CHAIN, state: "live" }, session: { network: "fakenet" }, idv: { ops: OPS(["NONCE_SKIP"]), tx: {} }, ...o };
}
const A = { rerender() {}, go() {} };
// A change this browser sent, on its way: its namespace and number.
const sent = (S, id, o) => P.noteSent(S, id, { op: "HANDLE_CLAIM", at: NOW - 60_000, until: NOW + 3_600_000, ...o, space: space({ principal: o.principal === undefined ? P1 : o.principal, signer: o.signer || W, lane: o.lane || 0, shared: !!o.shared }), nonce: o.nonce === undefined ? undefined : String(o.nonce) });
const ID = (n) => "0x" + n.toString(16).padStart(2, "0").repeat(32);

test("what waits: an identity's, from the wallet that sent them, in their order; a wallet's own, a shared wallet's, a 6529 wallet's and one with no number can't be cancelled here, and say why", () => {
  const S = fresh();
  sent(S, ID(2), { nonce: 5 });
  sent(S, ID(1), { nonce: 4, op: "DELEGATION_SET" });
  sent(S, ID(3), { nonce: 9, principal: null });
  sent(S, ID(4), { nonce: 2, shared: true, signer: W2 });
  sent(S, ID(5), { nonce: 3, signer: W6 });
  sent(S, ID(6), { signer: W2, lane: 4 });
  window.localStorage.setItem("6529.wallets.v1", JSON.stringify({ wallets: [{ address: W6, signers: [] }] }));
  const gs = X.waitingGroups(S);
  const by = (pred) => gs.find(pred);
  const mine = by((g) => g.principal === P1 && g.address === W && g.lane === 0);
  assert.ok(mine.can);
  assert.deepEqual(mine.items.map((x) => [x.txId, x.nonce]), [[ID(1), 4n], [ID(2), 5n]], "in their order");
  assert.deepEqual(mine.items.map((x) => X.changeWords(x.op)), ["Add a delegation", "Claim a handle"]);
  assert.equal(by((g) => g.principal === null).why, X.OWN_WALLET_WORDS);
  assert.equal(by((g) => g.keyId === Z).why, X.SHARED_WORDS);
  assert.equal(by((g) => g.address === W6).why, X.WALLET_6529_WORDS);
  assert.equal(by((g) => g.lane === 4).why, X.UNNUMBERED_WORDS);
  assert.equal(gs.filter((g) => g.can).length, 1);
  assert.equal(gs[0], mine, "the one it can cancel first");
  // a cancel on its way isn't one to cancel
  sent(S, ID(7), { nonce: 1, lane: 1, op: "NONCE_SKIP" });
  assert.ok(!X.waitingGroups(S).some((g) => g.items.some((x) => x.txId === ID(7))));
});

test("the cancel: NONCE_SKIP of the namespace it skips, to the number after the last, signed by that wallet for the same identity, from another of its lines, never its own", () => {
  const S = fresh();
  sent(S, ID(1), { nonce: 4 });
  sent(S, ID(2), { nonce: 5 });
  const g = X.waitingGroups(S)[0];
  const lane = X.cancelLine(S, g);
  assert.notEqual(lane, g.lane, "never the line it skips");
  assert.ok(API.EVERYDAY_LANES.includes(lane));
  const one = X.skipRequest(g, 0, lane), two = X.skipRequest(g, 1, lane);
  assert.deepEqual(two, { opType: "NONCE_SKIP", opVersion: 1, keyType: 1, signer: W, principal: P1, nonceLane: lane, body: { keyId: word(W), lane: 0, newNext: "6" } });
  assert.equal(one.body.newNext, "5", "up to the first: only it");
  assert.equal(X.skipsItself(two), false);
  // the two the chain never takes
  assert.equal(X.skipsItself({ ...two, nonceLane: 0 }), true, "in the namespace it skips");
  assert.equal(X.skipsItself({ ...two, principal: null }), true, "a wallet's own");
  // a line this browser holds a number on isn't taken; with none free, none
  sent(S, ID(3), { nonce: 1, lane });
  const next = X.cancelLine(S, X.waitingGroups(S).find((x) => x.lane === 0));
  assert.ok(next !== lane && next !== 0 && next !== null);
  for (const l of API.EVERYDAY_LANES) if (l !== 0) sent(S, ID(10 + l), { nonce: 1, lane: l });
  assert.equal(X.cancelLine(S, X.waitingGroups(S).find((x) => x.lane === 0)), null);
});

// ---------------------------------------------------------------- the screen, end to end
// The node: DRAFT answers its honest draft (or `change` it, or put `fee`
// as its unsigned fee figure), SUBMIT takes it, GET tx answers `tx`; every
// request kept.
function node(o = {}) {
  const seen = [];
  globalThis.fetch = async (path, opt = {}) => {
    const body = opt.body ? JSON.parse(opt.body) : null;
    seen.push([path, body]);
    const reply = (status, data) => ({ ok: status < 400, status, json: async () => data });
    if (path === API.DRAFT) {
      const d = honestDraft(body, { change: o.change && o.change(seen.filter(([p]) => p === API.DRAFT).length) }, C.eip712Digest);
      if (o.fee !== undefined) d.fee.maxFee = o.fee;
      return reply(200, { data: d });
    }
    if (path === API.SUBMIT) return reply(200, { data: { txId: "0x" + "00".repeat(32) } });
    const m = /\/api\/v1\/chain\/id\/tx\/(0x[0-9a-f]+)$/.exec(path);
    if (m) { const t = (o.tx || {})[m[1]]; return t ? reply(200, { data: t }) : reply(404, {}); }
    return reply(200, {});
  };
  return seen;
}
// A browser wallet that signs what it is given, every prompt kept.
function wallet(account = W) {
  const asked = [];
  return { asked, info: { name: "Test wallet" }, provider: { request: async (x) => { asked.push(x); return x.method === "eth_requestAccounts" ? [account] : "0x" + "51".repeat(64) + "1b"; } } };
}
const page = (S) => X.cancelPage(S, A);

test("pick one, review each it cancels in full with its fee, sign once in the wallet over the page's own copy, and it is kept on its way", async () => {
  const S = fresh();
  sent(S, ID(1), { nonce: 4, op: "DELEGATION_SET" });
  sent(S, ID(2), { nonce: 5 });
  const seen = node();
  const g = X.waitingGroups(S)[0];
  X.pick(S, A, g, 1);
  await settle();
  let v = page(S);
  const review = all(v.main, ".txc-review")[0];
  const t = textOf(review);
  assert.match(t, /These 2 transactions won't go through:/);
  assert.match(t, /Add a delegation 0x0101…0101/);
  assert.match(t, /Claim a handle 0x0202…0202/);
  assert.match(t, /Fee At most [\d.,]+ \$fake6529/);
  assert.match(t, /Who signs 0xa7a7…a7a7, in your browser wallet\./);
  assert.match(t, /What your wallet shows NonceSkip, with newNext 6 and lane 0\./);
  const probe = seen.filter(([p]) => p === API.DRAFT)[0][1];
  assert.deepEqual(probe.body, { keyId: word(W), lane: 0, newNext: "6" });
  assert.notEqual(probe.nonceLane, 0);
  // signed by the wallet that sent them
  const w = wallet();
  Object.assign(S.txc, { wallet: w, account: W });
  await X.signCancel(S, A);
  const drafts = seen.filter(([p]) => p === API.DRAFT).map(([, b]) => b);
  assert.deepEqual(drafts[1], probe, "the cancel as reviewed");
  const signs = w.asked.filter((x) => x.method === "eth_signTypedData_v4");
  assert.equal(signs.length, 1, "one prompt");
  const typed = JSON.parse(signs[0].params[1]);
  assert.equal(typed.primaryType, "NonceSkip");
  assert.deepEqual(typed.message.body, { keyId: word(W), lane: 0, newNext: "6" });
  assert.equal(typed.message.header.principal, P1);
  const submit = seen.filter(([p]) => p === API.SUBMIT);
  assert.equal(submit.length, 1);
  assert.equal(submit[0][1].signatures[0].sig, "0x" + "51".repeat(64) + "1b");
  // kept on its way, and the screen says so: nothing more picked meanwhile
  assert.equal(S.txc.sent.newNext, "6");
  assert.deepEqual(S.txc.sent.items, [ID(1), ID(2)]);
  assert.ok(P.pendingSent(S).some(([id]) => id === S.txc.sent.txId), "the cancel holds its own number");
  v = page(S);
  assert.match(textOf(all(v.main, ".txc-sent")[0]), /^Sent\. Confirming…/);
  assert.equal(all(v.main, "button.txc-pick").length, 0);
});

test("a fee that rose since it was shown: nothing is signed, the new one is shown", async () => {
  const S = fresh();
  sent(S, ID(1), { nonce: 4 });
  node({ change: (n) => (n >= 2 ? (td) => { td.message.header.maxFee = (BigInt(td.message.header.maxFee) * 3n).toString(); } : undefined) });
  X.pick(S, A, X.waitingGroups(S)[0], 0);
  await settle();
  const shown = S.txc.probe.maxFee;
  const w = wallet();
  Object.assign(S.txc, { wallet: w, account: W });
  await X.signCancel(S, A);
  assert.match(S.txc.msg, /^Fees went up\./);
  assert.equal(w.asked.length, 0, "nothing signed");
  assert.equal(BigInt(S.txc.probe.maxFee), BigInt(shown) * 3n, "the new fee is the one shown now");
});

test("the fee shown is the one the wallet signs, never the node's figure beside it", async () => {
  const S = fresh();
  sent(S, ID(1), { nonce: 4 });
  node({ fee: "1" });
  X.pick(S, A, X.waitingGroups(S)[0], 0);
  await settle();
  const shown = S.txc.probe.maxFee;
  assert.ok(BigInt(shown) > 1n, "the signed limit, not the node's figure");
  const w = wallet();
  Object.assign(S.txc, { wallet: w, account: W });
  await X.signCancel(S, A);
  const signs = w.asked.filter((x) => x.method === "eth_signTypedData_v4");
  assert.equal(signs.length, 1);
  assert.equal(JSON.parse(signs[0].params[1]).message.header.maxFee, shown, "what was shown is what is signed");
});

test("a pick names the transaction picked: one that leaves the list before Sign drops the pick and says so, never moving it to the next; one before it leaving changes nothing", async () => {
  // nonces 4 and 5 wait; the first is picked, then a block takes it
  let S = fresh();
  sent(S, ID(1), { nonce: 4 });
  sent(S, ID(2), { nonce: 5 });
  let seen = node();
  X.pick(S, A, X.waitingGroups(S)[0], 0);
  await settle();
  S.idv.tx[ID(1)] = { status: "in_block", height: 119 };
  assert.deepEqual(X.waitingGroups(S)[0].items.map((x) => x.txId), [ID(2)]);
  let w = wallet();
  Object.assign(S.txc, { wallet: w, account: W });
  await X.signCancel(S, A);
  assert.equal(w.asked.filter((x) => x.method === "eth_signTypedData_v4").length, 0, "nothing signed");
  assert.equal(seen.filter(([p]) => p === API.SUBMIT).length, 0, "nothing sent");
  assert.equal(S.txc.pick, null);
  let v = page(S);
  assert.match(textOf(v.main), new RegExp(X.PICK_GONE.split(",")[0]));
  assert.equal(all(v.main, ".txc-review").length, 0, "no review of the one left");
  assert.ok(!all(v.main, "button.txc-pick").some((b) => b.getAttribute("aria-pressed") === "true"), "nothing shown as picked");
  // the page alone drops it too, before any press
  S = fresh();
  sent(S, ID(1), { nonce: 4 });
  sent(S, ID(2), { nonce: 5 });
  node();
  X.pick(S, A, X.waitingGroups(S)[0], 0);
  S.idv.tx[ID(1)] = { status: "in_block", height: 119 };
  v = page(S);
  assert.equal(S.txc.pick, null);
  assert.equal(all(v.main, ".txc-review").length, 0);
  // the second is picked, then a block takes the first: still the second,
  // and the cancel is the same one, to the number after it
  S = fresh();
  sent(S, ID(1), { nonce: 4 });
  sent(S, ID(2), { nonce: 5 });
  seen = node();
  X.pick(S, A, X.waitingGroups(S)[0], 1);
  await settle();
  S.idv.tx[ID(1)] = { status: "in_block", height: 119 };
  const review = textOf(all(page(S).main, ".txc-review")[0]);
  assert.match(review, /This transaction won't go through:/);
  assert.match(review, /0x0202…0202/);
  w = wallet();
  Object.assign(S.txc, { wallet: w, account: W });
  await X.signCancel(S, A);
  const signs = w.asked.filter((x) => x.method === "eth_signTypedData_v4");
  assert.equal(signs.length, 1);
  assert.equal(JSON.parse(signs[0].params[1]).message.body.newNext, "6");
  assert.deepEqual(S.txc.sent.items, [ID(2)]);
});

test("the wrong account connected, or no wallet: nothing is signed", async () => {
  const S = fresh();
  sent(S, ID(1), { nonce: 4 });
  node();
  X.pick(S, A, X.waitingGroups(S)[0], 0);
  await settle();
  const w = wallet(W2);
  Object.assign(S.txc, { wallet: w, account: W2 });
  assert.match(textOf(page(S).main), /Your browser wallet is connected as 0xb8b8…b8b8\. Switch it to 0xa7a7…a7a7, which sent these\./);
  await X.signCancel(S, A);
  assert.equal(w.asked.length, 0);
});

test("it is said done only once the cancel is in a block, and then counts only those no block took before it", async () => {
  const S = fresh();
  sent(S, ID(1), { nonce: 4 });
  sent(S, ID(2), { nonce: 5 });
  const skip = "0x" + "5c".repeat(32);
  S.txc = { req: 0, phase: "idle", sent: { txId: skip, space: X.waitingGroups(S)[0].space, newNext: "6", items: [ID(1), ID(2)], until: NOW + 3_600_000, seenAt: null } };
  const sentCard = () => textOf(all(page(S).main, ".txc-sent")[0]);
  // in the pool: sent, still confirming
  S.idv.tx[skip] = { status: "pending" };
  assert.deepEqual(X.cancelState(S), { kind: "sent" });
  assert.match(textOf(page(S).main), /Sent\. Confirming…/);
  assert.doesNotMatch(textOf(page(S).main), /You cancelled/);
  // in a block: each cancelled one asked again, and counted from answers
  // taken after it
  const sp = S.txc.sent.space;
  S.idv.tx[skip] = { status: "in_block", height: 120 };
  node({ tx: { [ID(1)]: { status: "in_block", height: 119 } } });
  page(S);
  assert.deepEqual(X.cancelState(S), { kind: "sent" }, "not yet: each must answer after it");
  await settle();
  const st = X.cancelState(S);
  assert.deepEqual(st, { kind: "done", cancelled: 1, through: 1 });
  const t = textOf(page(S).main);
  assert.match(sentCard(), /^Done You cancelled 1 waiting transaction\./);
  assert.match(t, /One of them was already in a block, so it wasn't cancelled\./);
  assert.match(t, new RegExp(X.FINAL_SOON.replace(".", "\\.")));
  // the one it stopped is told in the card, not listed as waiting; the
  // store keeps it until the cancel's block is final
  assert.ok(!X.waitingGroups(S).some((g) => g.items.some((x) => x.txId === ID(2))));
  assert.match(t, /Its record Nothing this validator sent is waiting\.$/);
  assert.equal(all(page(S).main, ".txc-review").length, 0);
  assert.ok(P.pendingSent(S).some(([id]) => id === ID(2)));
  assert.equal(P.usedFloor(S, sp), 4n, "only the one read in a block");
  // its block wasn't kept: the node holds it in its pool again, or doesn't
  // know it. It can still go into a later block, so it waits for one; the
  // one it would stop is listed as waiting again, and nothing more is
  // picked; never "didn't go through"
  for (const again of [{ status: "pending" }, null]) {
    S.idv.tx[skip] = again;
    assert.equal(X.cancelState(S).kind, "unkept");
    assert.match(sentCard(), /^Waiting for a block The block it was in wasn't kept\. It can still go into a later block until .+\./);
    const u = textOf(page(S).main);
    assert.doesNotMatch(u, /You cancelled|didn't go through|Done/i);
    assert.ok(X.waitingGroups(S).some((g) => g.items.some((x) => x.txId === ID(2))));
    assert.equal(all(page(S).main, "button.txc-pick").length, 0);
    assert.ok(P.pendingSent(S).some(([id]) => id === ID(2)), "nothing ended in the store");
  }
  // past its known end time: check before sending it again, never "try
  // again", no wait named, and still never "didn't go through" (a block
  // made before then may become final)
  for (const late of [NOW + 3_600_000, NOW + 3_700_000]) {
    S.now = () => late / 1000;
    const c = sentCard();
    assert.match(c, /^Waiting for a block The block it was in wasn't kept\. Check whether it appears here before you send it again\. Its record$/);
    assert.doesNotMatch(c, /try again|can still go|didn't go through|minute|hour/i);
  }
  S.now = () => NOW / 1000;
  // no end time known: it can't be told when it has run out, so the first
  // sentence alone
  const was = S.txc.sent.until;
  for (const none of [undefined, null, 0, "x"]) {
    S.txc.sent.until = none;
    assert.match(sentCard(), /^Waiting for a block The block it was in wasn't kept\. Its record$/);
  }
  S.txc.sent.until = was;
  assert.equal(X.unkeptWords(null), "The block it was in wasn't kept.");
  assert.equal(X.unkeptWords(null, true), "The block it was in wasn't kept.");
  assert.equal(X.unkeptWords("4 Dec 2026, 19:00", true), "The block it was in wasn't kept. Check whether it appears here before you send it again.");
  // in a block again, then final: no "final in a few minutes", and now the
  // store ends it as used, no gap said
  S.idv.tx[skip] = { status: "in_block", height: 124 };
  assert.equal(X.cancelState(S).kind, "done");
  S.idv.tx[skip] = { status: "final", height: 124 };
  assert.equal(X.cancelState(S).kind, "final");
  assert.match(sentCard(), /^Done You cancelled 1/);
  assert.doesNotMatch(textOf(page(S).main), new RegExp(X.FINAL_SOON.replace(".", "\\.")));
  assert.ok(!P.pendingSent(S).some(([id]) => id === ID(1) || id === ID(2)));
  assert.equal(P.usedFloor(S, sp), 5n);
  // refused in its block: what the chain said, in words
  S.idv.tx[skip] = { status: "failed", result: { code: "0x2201" } };
  assert.equal(X.cancelState(S).words, X.NOTHING_CANCELLED);
  assert.match(sentCard(), /^Failed The transactions had already gone through or been cancelled, so there was nothing left to cancel\. Its fee was paid\./);
  S.idv.tx[skip] = { status: "failed", result: { code: "0x0212" } };
  assert.equal(X.cancelState(S).words, X.NOT_TAKEN);
});

test("a cancel in a new block after its first wasn't kept counts the cancelled ones again, from answers taken after that block", async () => {
  let t = NOW;
  const S = fresh({ now: () => t / 1000 });
  sent(S, ID(1), { nonce: 4 });
  const skip = "0x" + "5c".repeat(32);
  S.txc = { req: 0, phase: "idle", sent: { txId: skip, space: X.waitingGroups(S)[0].space, newNext: "5", items: [ID(1)], until: NOW + 3_600_000, seenAt: null } };
  node();
  S.idv.tx[skip] = { status: "in_block", height: 120, block: "0x" + "b1".repeat(32) };
  page(S);
  await settle();
  assert.deepEqual(X.cancelState(S), { kind: "done", cancelled: 1, through: 0 });
  // its block isn't kept; a while later it is in another one
  t += 20_000;
  S.idv.tx[skip] = { status: "pending" };
  page(S);
  assert.equal(X.cancelState(S).kind, "unkept");
  t += 20_000;
  S.idv.tx[skip] = { status: "in_block", height: 121, block: "0x" + "b2".repeat(32) };
  page(S);
  assert.deepEqual(X.cancelState(S), { kind: "sent" }, "not from answers taken before this block");
  await settle();
  assert.deepEqual(X.cancelState(S), { kind: "done", cancelled: 1, through: 0 });
  // the same block read again counts on
  page(S);
  assert.equal(X.cancelState(S).kind, "done");
});

test("a cancel whose transactions all went in before it says so once", async () => {
  const S = fresh();
  sent(S, ID(1), { nonce: 4 });
  const skip = "0x" + "5c".repeat(32);
  S.txc = { req: 0, phase: "idle", sent: { txId: skip, space: X.waitingGroups(S)[0].space, newNext: "5", items: [ID(1)], until: NOW + 3_600_000, seenAt: null } };
  S.idv.tx[skip] = { status: "in_block", height: 120 };
  node({ tx: { [ID(1)]: { status: "in_block", height: 119 } } });
  page(S);
  await settle();
  assert.deepEqual(X.cancelState(S), { kind: "done", cancelled: 0, through: 1 });
  assert.equal(textOf(all(page(S).main, ".txc-sent")[0]), "Done The transactions had already gone through or been cancelled, so there was nothing left to cancel. Final in a few minutes. Its record");
});

test("the cancel's line is checked again at Sign: one where a number is now held is passed over", async () => {
  const S = fresh();
  sent(S, ID(1), { nonce: 4 });
  node();
  X.pick(S, A, X.waitingGroups(S)[0], 0);
  await settle();
  const L = S.txc.probe.lane;
  // another change from this wallet is sent on that line meanwhile
  sent(S, ID(9), { nonce: 1, lane: L });
  const w = wallet();
  Object.assign(S.txc, { wallet: w, account: W });
  await X.signCancel(S, A);
  const signs = w.asked.filter((x) => x.method === "eth_signTypedData_v4");
  assert.equal(signs.length, 1);
  const lane = Number(JSON.parse(signs[0].params[1]).message.header.nonceLane);
  assert.ok(lane !== L && lane !== 0 && API.EVERYDAY_LANES.includes(lane), `line ${lane}`);
});

test("noteSkipped: the namespace's numbers below the cancel's are used, never freed, and nothing above waits behind a gap", () => {
  const S = fresh();
  sent(S, ID(1), { nonce: 4 });
  sent(S, ID(2), { nonce: 5 });
  sent(S, ID(3), { nonce: 6 });
  const sp = space({ principal: P1, signer: W, lane: 0 });
  P.noteSkipped(S, sp, "6");
  assert.deepEqual(P.pendingSent(S).map(([id]) => id), [ID(3)], "above the cancel: still on its way");
  assert.equal(P.usedFloor(S, sp), 5n);
  assert.equal(P.gapWords(S, ID(3)), null, "no gap below it");
  // nothing to skip, or no number: nothing changes
  P.noteSkipped(S, sp, "0");
  P.noteSkipped(S, null, "9");
  assert.deepEqual(P.pendingSent(S).map(([id]) => id), [ID(3)]);
});

test("a cancel kept as sent ends what it skips once any page in any tab reads its block final; in a block it is asked about until then; one refused there ends nothing", () => {
  const sp = space({ principal: P1, signer: W, lane: 0 });
  const skip = "0x" + "5c".repeat(32);
  // this tab sent three and the cancel of the first two
  const setUp = () => {
    const S = fresh();
    sent(S, ID(1), { nonce: 4 });
    sent(S, ID(2), { nonce: 5 });
    sent(S, ID(3), { nonce: 6 });
    P.noteSent(S, skip, { op: "NONCE_SKIP", at: NOW - 30_000, until: NOW + 3_600_000, space: space({ principal: P1, signer: W, lane: 1 }), nonce: "0", skips: { space: sp, newNext: "6" } });
    return S;
  };
  // another tab of this browser on another page: the store alone, and the
  // cancel as the node answered it there
  const other = (answer) => ({ path: "/", now: () => NOW / 1000, chain: { ...CHAIN, state: "live" }, session: { network: "fakenet" }, idv: { ops: OPS(["NONCE_SKIP"]), tx: { [skip]: answer } } });
  const ids = (S) => P.pendingSent(S).map(([id]) => id).sort();
  // refused in its block: nothing it would have skipped ends
  setUp();
  const refused = other({ status: "failed", height: 120, result: { code: "0x2201" } });
  assert.deepEqual(ids(refused), [ID(1), ID(2), ID(3)]);
  assert.equal(P.usedFloor(refused, sp), null);
  // in a block, not final: its block may not be kept, so nothing ends yet,
  // and every page keeps asking about it
  const S = setUp();
  const T2 = other({ status: "in_block", height: 120 });
  assert.deepEqual(ids(T2), [ID(1), ID(2), ID(3)]);
  assert.equal(P.usedFloor(T2, sp), null);
  const asked = [];
  P.nonceReads(T2, (key) => asked.push(key));
  assert.ok(asked.includes(`nonce:${skip}`), "the cancel is asked about until final");
  // final: the two below it end as used, never freed, and nothing above
  // waits behind a gap
  T2.idv.tx[skip] = { status: "final", height: 120 };
  assert.deepEqual(ids(T2), [ID(3)]);
  assert.equal(P.usedFloor(T2, sp), 5n);
  assert.equal(P.gapWords(T2, ID(3)), null);
  // the tab that sent them reads them ended too, before it reads the cancel
  assert.ok(!ids(S).some((id) => id === ID(1) || id === ID(2)));
  assert.ok(ids(S).includes(ID(3)));
  // read again: nothing is written again
  const set = window.localStorage.setItem;
  let writes = 0;
  window.localStorage.setItem = (k, v) => { writes += 1; return set(k, v); };
  try { P.pendingSent(T2); P.pendingSent(S); } finally { window.localStorage.setItem = set; }
  assert.equal(writes, 0);
});

test("a cancel from any tab that isn't final yet: the ones it covers say so, and nothing more on that wallet's line is picked or signed until it is; one refused frees them", async () => {
  const S = fresh();
  sent(S, ID(1), { nonce: 4 });
  sent(S, ID(2), { nonce: 5 });
  sent(S, ID(3), { nonce: 6 });
  const sp = space({ principal: P1, signer: W, lane: 0 });
  // another tab of this browser sent a cancel of the first two
  const T = { now: S.now, chain: S.chain, session: S.session, idv: { tx: {} } };
  const skip = "0x" + "5c".repeat(32), skip2 = "0x" + "5d".repeat(32);
  const keep = (id, newNext, lane) => P.noteSent(T, id, { op: "NONCE_SKIP", at: NOW - 30_000, until: NOW + 3_600_000, space: space({ principal: P1, signer: W, lane }), nonce: "0", skips: { space: sp, newNext } });
  keep(skip, "6", 1);
  const group = () => X.waitingGroups(S).find((g) => g.space === sp);
  let g = group();
  assert.equal(g.can, false);
  assert.equal(g.why, X.GOING_SOME_WORDS);
  assert.deepEqual(g.items.map((x) => x.going), [true, true, false]);
  const v = page(S);
  assert.equal(all(v.main, "button.txc-pick").length, 0);
  assert.equal((textOf(v.main).match(/Being cancelled\./g) || []).length, 2);
  // a pick made before it can't be signed: nothing is drafted or sent
  const seen = node();
  const w = wallet();
  S.txc = { req: 0, phase: "idle", pick: { space: sp, txId: ID(3) }, probe: null, wallet: w, account: W, msg: null, why: null, sent: null };
  await X.signCancel(S, A);
  assert.equal(seen.filter(([p]) => p === API.DRAFT || p === API.SUBMIT).length, 0);
  assert.equal(w.asked.length, 0);
  // one that covers them all
  keep(skip2, "7", 4);
  assert.equal(group().why, X.GOING_WORDS);
  // refused in its block: it frees nothing it would have stopped
  S.idv.tx[skip2] = { status: "failed", height: 121, result: { code: "0x2201" } };
  assert.equal(group().why, X.GOING_SOME_WORDS);
  // in a block, not final: still not picked
  S.idv.tx[skip] = { status: "in_block", height: 120 };
  assert.equal(group().can, false);
  // final: the two it stopped end, the one after can be cancelled
  S.idv.tx[skip] = { status: "final", height: 120 };
  g = group();
  assert.deepEqual(g.items.map((x) => [x.txId, x.going]), [[ID(3), false]]);
  assert.equal(g.can, true);
  assert.doesNotMatch(textOf(page(S).main), /Being cancelled/);
});

test("a cancel at its wallet's prompt in one tab: another tab can't pick or sign that line until it is sent or dropped", async () => {
  const TA = fresh();
  sent(TA, ID(1), { nonce: 4 });
  sent(TA, ID(2), { nonce: 5 });
  // another tab of this browser: the same store, its own tab
  const TB = { path: X.CANCEL_PATH, now: TA.now, chain: TA.chain, session: TA.session, idv: { ops: OPS(["NONCE_SKIP"]), tx: {} } };
  const sp = X.waitingGroups(TA)[0].space;
  const seen = node();
  // tab A picks both and signs; its wallet keeps the prompt open
  X.pick(TA, A, X.waitingGroups(TA)[0], 1);
  await settle();
  let open;
  const prompt = new Promise((r) => { open = r; });
  const asked = [];
  const wA = { asked, info: { name: "Test wallet" }, provider: { request: async (x) => { asked.push(x); if (x.method !== "eth_signTypedData_v4") return [W]; await prompt; return "0x" + "51".repeat(64) + "1b"; } } };
  Object.assign(TA.txc, { wallet: wA, account: W });
  const pressA = X.signCancel(TA, A);
  await settle();
  assert.equal(asked.filter((x) => x.method === "eth_signTypedData_v4").length, 1, "tab A is at the prompt");
  // tab A itself still shows its review, nothing more picked there
  assert.equal(X.waitingGroups(TA)[0].can, true, "a tab's own press doesn't stop it");
  // tab B: that line is being cancelled
  let g = X.waitingGroups(TB).find((x) => x.space === sp);
  assert.equal(g.can, false);
  // the words name when tab A's hold lapses, as it does if that tab was closed at the prompt
  assert.equal(g.why, X.goingPressWords(NOW + P.PRESS_MS));
  assert.match(g.why, /^A cancel of these is waiting for its signature in another tab\. Sign or cancel it there, or wait until .+\.$/);
  assert.deepEqual(g.items.map((x) => x.going), [true, true]);
  assert.equal(all(X.cancelPage(TB, A).main, "button.txc-pick").length, 0);
  // a pick tab B made before it can't be signed: nothing drafted or sent there
  TB.txc = { req: 0, phase: "idle", pick: { space: sp, txId: ID(2) }, probe: null, wallet: wallet(), account: W, msg: null, why: null, sent: null };
  const drafts = seen.filter(([p]) => p === API.DRAFT).length;
  await X.signCancel(TB, A);
  assert.equal(TB.txc.wallet.asked.length, 0);
  assert.equal(seen.filter(([p]) => p === API.DRAFT).length, drafts);
  // tab A signs and sends: it is a sent cancel now, still covering the line
  open();
  await pressA;
  await settle();
  assert.equal(seen.filter(([p]) => p === API.SUBMIT).length, 1);
  g = X.waitingGroups(TB).find((x) => x.space === sp);
  assert.equal(g.why, X.GOING_WORDS);
  // a press dropped at the prompt frees the line in the other tab
  const TC = fresh();
  sent(TC, ID(1), { nonce: 4 });
  const TD = { path: X.CANCEL_PATH, now: TC.now, chain: TC.chain, session: TC.session, idv: { ops: OPS(["NONCE_SKIP"]), tx: {} } };
  node();
  X.pick(TC, A, X.waitingGroups(TC)[0], 0);
  await settle();
  let refuse;
  const no = new Promise((r) => { refuse = r; });
  const wC = { asked: [], info: { name: "Test wallet" }, provider: { request: async (x) => { if (x.method !== "eth_signTypedData_v4") return [W]; await no; throw Object.assign(new Error("rejected"), { code: 4001 }); } } };
  Object.assign(TC.txc, { wallet: wC, account: W });
  const pressC = X.signCancel(TC, A);
  await settle();
  assert.equal(X.waitingGroups(TD)[0].can, false);
  refuse();
  await pressC;
  assert.equal(X.waitingGroups(TD)[0].can, true);
  // a tab closed at the prompt: its hold holds the line until the time the
  // words name, and not after
  const TE = fresh();
  sent(TE, ID(1), { nonce: 4 });
  const TF = { path: X.CANCEL_PATH, now: TE.now, chain: TE.chain, session: TE.session, idv: { ops: OPS(["NONCE_SKIP"]), tx: {} } };
  const spE = X.waitingGroups(TE)[0].space;
  P.holdNumber(TE, P.nonceSpace({ principal: P1, signer: W, lane: 1 }), "0", { token: {}, F: {}, req: 0, skips: { space: spE, newNext: "5" } });
  assert.equal(X.waitingGroups(TF)[0].can, false);
  TF.now = () => (NOW + P.PRESS_MS - 1000) / 1000;
  assert.equal(X.waitingGroups(TF)[0].can, false);
  TF.now = () => (NOW + P.PRESS_MS + 1000) / 1000;
  assert.equal(X.waitingGroups(TF)[0].can, true);
});

test("two tabs pressing Sign on the same line at once, each before the other's hold was there: the one that holds second stops before its prompt", async () => {
  const TA = fresh();
  sent(TA, ID(1), { nonce: 4 });
  // another change from this wallet on line 1, landed as tab A reads it, not yet as tab B does
  sent(TA, ID(9), { nonce: 1, lane: 1 });
  const TB = { path: X.CANCEL_PATH, now: TA.now, chain: TA.chain, session: TA.session, idv: { ops: OPS(["NONCE_SKIP"]), tx: {} } };
  TA.idv.tx[ID(9)] = { status: "in_block", height: 118 };
  const seen = node();
  // tab B picks first, on line 4 (1 is held for it); tab A then picks, on line 1
  X.pick(TB, A, X.waitingGroups(TB).find((g) => g.lane === 0), 0);
  X.pick(TA, A, X.waitingGroups(TA).find((g) => g.lane === 0), 0);
  await settle();
  assert.notEqual(TA.txc.probe.lane, TB.txc.probe.lane, "each its own line");
  // both press Sign before either holds a number: each prompt stays open
  const gated = () => {
    const asked = [];
    return { asked, info: { name: "Test wallet" }, provider: { request: async (x) => { asked.push(x); if (x.method !== "eth_signTypedData_v4") return [W]; await new Promise(() => {}); } } };
  };
  const wA = gated(), wB = gated();
  Object.assign(TA.txc, { wallet: wA, account: W });
  Object.assign(TB.txc, { wallet: wB, account: W });
  X.signCancel(TA, A);
  X.signCancel(TB, A);
  await settle();
  const prompts = [wA, wB].map((w) => w.asked.filter((x) => x.method === "eth_signTypedData_v4").length);
  assert.equal(prompts[0] + prompts[1], 1, "one prompt, not two");
  // whichever held first signs; the other stopped, in words, its hold freed
  const stopped = prompts[0] === 1 ? TB : TA;
  assert.match(stopped.txc.msg, /^A cancel of these is waiting for its signature in another tab\. Sign or cancel it there, or wait until .+\.$/);
  assert.equal(stopped.txc.phase, "idle");
  assert.equal(seen.filter(([p]) => p === API.SUBMIT).length, 0);
  const flows = Object.values(JSON.parse(window.localStorage.getItem(`${P.NONCES_KEY}.${CHAIN.network_id}`) || "{}").entries || {}).filter((e) => e && e.kind === "flow");
  assert.equal(flows.length, 1, "only the signing tab's number is held");
  assert.notEqual(flows[0].tab, stopped.tabId);
});

test("Transactions lists Cancel waiting transactions under Money while the chain runs NONCE_SKIP", () => {
  const S = fresh({ path: "/transactions", chainMe: { wallet: W } });
  const money = (S) => all(T.transactionsPage(S, null, () => true).main, "section.txp-group").find((s) => textOf(all(s, "h2")[0]) === "Money");
  const rows = all(money(S), "a.txp-row").map((a) => [textOf(all(a, "b")[0]), a.getAttribute("href")]);
  assert.deepEqual(rows.at(-1), ["Cancel waiting transactions", X.CANCEL_PATH]);
  S.idv.ops = OPS(["BALANCE_TRANSFER"]);
  assert.ok(!all(money(S), "a.txp-row").some((a) => a.getAttribute("href") === X.CANCEL_PATH));
  assert.match(readFileSync(new URL("../assets/app.js", import.meta.url), "utf8"), /if \(p === CANCEL_PATH\) return cancelPage\(S, A\);/);
});

test("the screen's words: plain, nothing about numbers or principals but what the wallet shows, and one line when nothing waits", () => {
  const S = fresh();
  assert.match(textOf(page(S).main), new RegExp(X.NOTHING_WAITING.replace(".", "\\.")));
  sent(S, ID(1), { nonce: 4 });
  sent(S, ID(3), { nonce: 9, principal: null });
  node();
  X.pick(S, A, X.waitingGroups(S)[0], 0);
  const v = page(S);
  const shows = all(v.main, "dd").at(-1);
  shows.remove();
  const t = textOf(v.main);
  assert.doesNotMatch(t, /\b(nonce|principal|keyId|namespace|lane)\b/i);
  assert.doesNotMatch(t, /!|coming soon|simply|just /i);
  assert.match(t, new RegExp(X.OWN_WALLET_WORDS.split(".")[0]));
  // a wallet's own: listed for its own address; no free line: in the screen's words
  assert.match(t, /From 0xa7a7…a7a7, for its own address/);
  assert.equal(X.NO_LINE_WORDS, "This wallet has other transactions waiting, so it can't cancel these now. Try again once one is in a block.");
  assert.doesNotMatch(X.NO_LINE_WORDS + X.NOTHING_CANCELLED, /\b(change|line)\b/);
  // one a block took first, done or refused there, is only said not cancelled
  assert.equal(X.wentThroughWords(1), "One of them was already in a block, so it wasn't cancelled.");
  assert.equal(X.wentThroughWords(2), "2 of them were already in a block, so they weren't cancelled.");
  assert.equal(X.cancelledWords(1), "You cancelled 1 waiting transaction.");
  assert.equal(X.cancelledWords(2), "You cancelled 2 waiting transactions.");
});
