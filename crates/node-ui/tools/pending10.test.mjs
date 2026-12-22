// One change at a time in a nonce's namespace (assets/pending.js): the
// node drafts the next nonce of (principal, entry 0's keyId, lane), or
// (account, 0, lane) for a shared account, as the head holds it, so a
// second draft there before the first lands shares its nonce. The gate
// keys on that exact namespace, and frees it once the change in flight has
// landed (in a block, final or failed), is cancelled, or its time is out.

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, clearNonces } from "./dom.mjs";

installDom();
const G = await import("../assets/pending.js");
const C = await import("../assets/chain.js");

const P = "0x" + "a1c4".repeat(16);
const P2 = "0x" + "b7e2".repeat(16);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const Z = "0x" + "0".repeat(64);
const NOW = 1797000000000;
const HOUR = 3600000;
const TX = "0x" + "7e".repeat(32);
const header = (principal, signer, lane = 0) => ({ principal: principal || Z, keyId: C.addressWord(signer), nonceLane: lane });
const typed = (h) => ({ message: { header: h, body: {} } });
const fresh = () => { window.sessionStorage.clear(); clearNonces(); return { now: () => NOW / 1000, idf: { form: {}, ask: {} }, idv: { tx: {} } }; };
const ask = (S, principal, signer, lane = 0, o = {}) => G.pendingRefusal(S, { principal, signer, lane, ...o });

test("a namespace is the exact principal, the signer's keyId and the lane; a shared account's has no signer", () => {
  assert.equal(G.nonceSpace({ principal: P, signer: ME }), `${P}|${C.addressWord(ME)}|0`);
  assert.equal(G.nonceSpace({ principal: null, signer: ME }), `${Z}|${C.addressWord(ME)}|0`, "no principal: principal zero");
  assert.equal(G.nonceSpace({ principal: P.toUpperCase().replace("0X", "0x"), signer: ME.toUpperCase().replace("0X", "0x"), lane: 0 }), G.nonceSpace({ principal: P, signer: ME }), "case doesn't matter");
  assert.equal(G.spaceOfHeader(header(P, ME)), G.nonceSpace({ principal: P, signer: ME }), "a header's is the same");
  assert.notEqual(G.nonceSpace({ principal: P, signer: ME, lane: 1 }), G.nonceSpace({ principal: P, signer: ME }));
  assert.equal(G.nonceSpace({ principal: P, signer: ME, shared: true }), G.nonceSpace({ principal: P, signer: W2, shared: true }), "a shared account: one namespace whoever signs");
  assert.equal(G.nonceSpace({ principal: P, signer: "not a wallet" }), null);
});

test("a held merge refuses only its own namespace, and frees it once cancelled or out of time", () => {
  const S = fresh();
  S.idf.mergeHold = { txId: TX, principal: P, typedData: typed(header(P, ME)), rows: [], sigs: {}, until: NOW + HOUR };
  const words = ask(S, P, ME);
  assert.match(words, /^Finish or cancel your waiting merge first; a second change now wouldn't go through\. If you do neither, it lapses after .+\.$/);
  // the same wallet in another identity, in another lane, at principal zero; another wallet of this identity
  assert.equal(ask(S, P2, ME), null);
  assert.equal(ask(S, P, ME, 1), null);
  assert.equal(ask(S, null, ME), null);
  assert.equal(ask(S, P, W2), null);
  // out of time: it can't go any more
  assert.equal(G.pendingRefusal(S, { principal: P, signer: ME, now: NOW + HOUR }), null);
  // cancelled (Start over): gone from the tab
  S.idf.mergeHold = null;
  assert.equal(ask(S, P, ME), null);
  // held in another visit of this tab: read from sessionStorage
  window.sessionStorage.setItem(G.MERGE_KEY, TX);
  window.sessionStorage.setItem(`${G.MERGE_KEY}.${TX}`, JSON.stringify({ txId: TX, typedData: typed(header(P, ME)), until: NOW + HOUR }));
  assert.match(ask(S, P, ME), /waiting merge/);
});

test("a held wallet join refuses its namespace in the join's words", () => {
  const S = fresh();
  window.sessionStorage.setItem(G.HOLD_KEY, JSON.stringify({ txId: TX, principal: P, signer: ME, sig: "0x01", typedData: typed(header(P, ME)), until: NOW + HOUR }));
  assert.match(ask(S, P, ME), /^Finish or cancel your waiting wallet join first; a second change now wouldn't go through\. If you do neither, it lapses after /);
  assert.equal(ask(S, P, W2), null);
  window.sessionStorage.removeItem(G.HOLD_KEY);
  assert.equal(ask(S, P, ME), null, "cancelled");
});

test("a sent change refuses its namespace until it is in a block, failed there, or out of time", () => {
  const S = fresh();
  S.idSent = { [TX]: { op: "IDENTITY_MERGE_STEP", until: NOW + HOUR, space: G.spaceOfHeader(header(null, ME)) } };
  const words = ask(S, null, ME);
  assert.match(words, /^Your last change from this wallet is still waiting for a block\. Sign this one once it's in, or after .+ if it doesn't land\.$/);
  assert.deepEqual(G.pendingSent(S, NOW).map(([id]) => id), [TX]);
  // the same wallet for an identity, or in another lane: its own namespace
  assert.equal(ask(S, P, ME), null);
  assert.equal(ask(S, null, ME, 2), null);
  // not yet known to this node (404): still on its way
  S.idv.tx[TX] = null;
  assert.ok(ask(S, null, ME));
  // in a block
  S.idv.tx[TX] = { txId: TX, status: "in_block", height: 57900 };
  assert.equal(ask(S, null, ME), null);
  // failed in its block: its nonce is used
  S.idv.tx[TX] = { txId: TX, status: "failed", height: 57900, result: { name: "MERGE_RUNNING" } };
  assert.equal(ask(S, null, ME), null);
  // out of time, never seen in a block: only once an answer taken 30 s or
  // more after its time still shows none (a block made in its last seconds
  // reaches the node a little later)
  S.idv.tx = {};
  assert.ok(G.pendingRefusal(S, { principal: null, signer: ME, now: NOW + HOUR }), "no answer since its time");
  G.noteTx(S, TX, { txId: TX, status: "pending" }, NOW + HOUR + G.OVER_MS - 1);
  assert.ok(G.pendingRefusal(S, { principal: null, signer: ME, now: NOW + HOUR + G.OVER_MS }), "an answer just short of 30 s after it");
  G.noteTx(S, TX, { txId: TX, status: "pending" }, NOW + HOUR + G.OVER_MS);
  assert.equal(G.pendingRefusal(S, { principal: null, signer: ME, now: NOW + HOUR + G.OVER_MS }), null);
  // a record with no namespace (another page's) never counts
  S.idSent = { [TX]: { until: NOW + HOUR } };
  assert.equal(ask(S, null, ME), null);
  // kept by another visit of this tab
  const T = fresh();
  window.sessionStorage.setItem(G.SENT_KEY, JSON.stringify({ [TX]: { until: NOW + HOUR, space: G.nonceSpace({ principal: P, signer: ME }) } }));
  assert.match(ask(T, P, ME), /still waiting for a block/);
  // a shared account: any member's next change waits
  const U = fresh();
  U.idSent = { [TX]: { until: NOW + HOUR, space: G.nonceSpace({ principal: P, signer: ME, shared: true }) } };
  assert.ok(ask(U, P, W2, 0, { shared: true }));
  assert.equal(ask(U, P, W2), null, "not as the shared account");
});

test("a sent change the node no longer has keeps its namespace until its time is over: a peer may still hold it", () => {
  const S = fresh();
  S.idSent = { [TX]: { at: NOW, until: NOW + HOUR, space: G.nonceSpace({ principal: P, signer: ME }) } };
  // within two minutes a 404 may only mean it hasn't reached this node's pool
  G.noteTx(S, TX, null, NOW + 60000);
  assert.match(ask(S, P, ME), /still waiting for a block/);
  // two minutes on, still a 404: this node let it go, but a peer may hold it
  G.noteTx(S, TX, null, NOW + G.SENT_GONE_MS);
  assert.match(ask(S, P, ME), /still waiting for a block/);
  // the node has it again (in its pool): it holds, as it did
  G.noteTx(S, TX, { txId: TX, status: "pooled" }, NOW + G.SENT_GONE_MS + 5000);
  assert.ok(ask(S, P, ME));
  // past its time, on an answer taken 30 s or more after it with no block: free
  G.noteTx(S, TX, null, NOW + HOUR + G.OVER_MS);
  assert.equal(G.pendingRefusal(S, { principal: P, signer: ME, now: NOW + HOUR + G.OVER_MS }), null);
});

test("asked about a sent record, the gate asks the node, at most every 15 s, and a landed answer frees the namespace on any screen", async () => {
  const S = fresh();
  const had = globalThis.fetch;
  const calls = [];
  let answer = { txId: TX, status: "pooled" };
  globalThis.fetch = async (path) => { calls.push(path); return { ok: true, status: 200, json: async () => ({ data: answer }) }; };
  try {
    S.idSent = { [TX]: { at: NOW, until: NOW + HOUR, space: G.nonceSpace({ principal: P, signer: ME }) } };
    let redrawn = 0;
    const changed = () => { redrawn++; };
    assert.ok(G.pendingRefusal(S, { principal: P, signer: ME, changed }));
    assert.ok(G.pendingRefusal(S, { principal: P, signer: ME, changed }), "asked again at once");
    const settle = async () => { for (let i = 0; i < 6; i++) await new Promise((r) => setImmediate(r)); };
    await settle();
    assert.deepEqual(calls, [`/api/v1/chain/id/tx/${TX}`], "one question within 15 s");
    assert.equal(redrawn, 1, "the screen drawn again with the answer");
    assert.ok(G.pendingRefusal(S, { principal: P, signer: ME, now: NOW + 5000 }), "still in the pool");
    // 15 s on, asked again; this time it is in a block
    answer = { txId: TX, status: "in_block", height: 57900 };
    G.pendingRefusal(S, { principal: P, signer: ME, now: NOW + G.SENT_ASK_MS, changed });
    await settle();
    assert.equal(calls.length, 2);
    assert.equal(G.pendingRefusal(S, { principal: P, signer: ME, now: NOW + G.SENT_ASK_MS + 1 }), null);
    // a namespace with nothing in the way asks nothing
    G.pendingRefusal(S, { principal: P, signer: W2 });
    await settle();
    assert.equal(calls.length, 2);
  } finally {
    globalThis.fetch = had;
  }
});
