// The decision export and the delivery jobs (rule version 18, P61 1.28 and
// 1.31). Each of the five operations has its record, said of its signer
// and of you, and the node's name for it. Each has its row in chain.js's
// table, since a holder's wallet signs each (chain-spec.md lines
// 12120-12124). The fields chain-api's rows write read
// under plain names, and a delivery reward's amounts read as money, not as
// times.
//
//   node --test crates/node-ui/tools/export1213.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom } from "./dom.mjs";

installDom();
const R = await import("../assets/records.js");
// the families' records join records.js's, as the app has them once
// txfamilies.js loads; the five are records.js's own
await import("../assets/txfamilies.js");
const D = await import("../assets/txdetails.js");
const C = await import("../assets/chain.js");
const L = await import("../assets/lib.js");

const FAKE = JSON.parse(readFileSync(new URL("./fakechain.json", import.meta.url), "utf8"));
const X = FAKE.stories.awards.explorer;
const clone = (x) => JSON.parse(JSON.stringify(x));
// Made-up accounts: a wallet, 0x and 40 hex; an identity, 0x and 64.
const WALLET = "0x6daa00000000000000000000000000000000dad1";
const ID = "0x" + "ab".repeat(30) + "cd01";
// A TxView of kind `kind` signed by `from`, final in a block.
function txv(kind, from, o = {}) {
  const t = clone(X.tx.done);
  return { ...t, id: "0x" + kind.slice(2).padStart(64, "9"), kind, from, to: null, amount: null, asset: null, own: null,
    result: { ok: true, code: "0x0000", detail: 0, words: "It went through." }, ...o };
}
const ctx = { unit: "$fake6529", mine: (a, own) => own === true, name: (a) => (a === ID ? { handle: null, kind: "identity" } : null) };
const said = (t) => R.sentence(R.txRecord(t, ctx), ctx);

// Each operation: its code, the node's name for it (tx_ops.rs), chain.js's
// name, who signs it here (an identity's wallet for the export's settings,
// which the wave's controller sets; a wallet for the others) and what its
// record says, done and asked.
const OPS = [
  ["0x060b", "decision_export_set", "DECISION_EXPORT_SET", ID,
    "chose where a decision's results go on Ethereum", "choose where a decision's results go on Ethereum"],
  ["0x0d09", "decision_export", "DECISION_EXPORT", WALLET,
    "queued a decision's result for delivery to Ethereum", "queue a decision's result for delivery to Ethereum"],
  ["0x0d0a", "delivery_job_fund", "DELIVERY_JOB_FUND", WALLET,
    "offered a reward for a delivery to Ethereum", "offer a reward for a delivery to Ethereum"],
  ["0x0d0b", "delivery_fee_claim", "DELIVERY_FEE_CLAIM", WALLET,
    "claimed a reward for a delivery to Ethereum", "claim a reward for a delivery to Ethereum"],
  ["0x0d0c", "delivery_job_settle", "DELIVERY_JOB_SETTLE", WALLET,
    "closed an expired delivery and returned its rewards to whoever offered them",
    "close an expired delivery and return its rewards to whoever offered them"],
];

test("each of the five has its record, said of its signer and of you, done and asked", () => {
  for (const [code, , , from, did, ask] of OPS) {
    assert.equal(R.hasRecord(code), true, `${code}: a record`);
    const who = from === ID ? `Identity ${L.short(ID)}` : L.short(WALLET);
    assert.equal(said(txv(code, from)), `${who} ${did}.`, code);
    assert.equal(said(txv(code, from, { own: "out" })), `You ${did}.`, code);
    const waiting = { state: "waiting_for_block", block: null, result: null };
    assert.equal(said(txv(code, from, { own: "out", ...waiting })), `You asked to ${ask}.`, code);
  }
});

test("must fail on 9c01b3985: a stopped export says so", () => {
  // a decision export with no contract stops its results going to Ethereum
  // (chain-api writes export_line null for it, with no notice or window)
  const stop = { type: "decision_export_set", export_line: null, notice_s: 0, window_s: 0 };
  const waiting = { state: "waiting_for_block", block: null, result: null };
  assert.equal(said(txv("0x060b", ID, { own: "out", op: stop })), "You stopped sending a decision's results to Ethereum.");
  assert.equal(said(txv("0x060b", ID, { own: "out", op: stop, ...waiting })), "You asked to stop sending a decision's results to Ethereum.");
  assert.equal(said(txv("0x060b", ID, { op: stop })), `Identity ${L.short(ID)} stopped sending a decision's results to Ethereum.`);
  // a contract keeps the sentence of a destination chosen, and so does a row
  // that leaves the field out
  const line = { ...stop, export_line: "0x" + "5a".repeat(20), notice_s: 86400, window_s: 2592000 };
  assert.equal(said(txv("0x060b", ID, { own: "out", op: line })), "You chose where a decision's results go on Ethereum.");
  assert.equal(said(txv("0x060b", ID, { own: "out", op: { type: "decision_export_set" } })), "You chose where a decision's results go on Ethereum.");
});

test("each has the node's name to its code, and its row in chain.js's table", () => {
  for (const [code, name, type] of OPS) {
    assert.equal(R.OP_CODE[name], code, name);
    assert.ok(Object.prototype.hasOwnProperty.call(C.TX_TYPES, type), `${type}: a row in TX_TYPES`);
    assert.equal(C.TX_TYPES[type].op, parseInt(code, 16), type);
    assert.ok(!Object.prototype.hasOwnProperty.call(C.NEVER_SIGNED, type), `${type}: not in NEVER_SIGNED`);
  }
});

test("their fields read under plain names, a delivery reward's amounts as money", () => {
  const label = (k, o) => (typeof D.FIELDS[k][0] === "function" ? D.FIELDS[k][0](o) : D.FIELDS[k][0]);
  const value = (k, v, o) => D.FIELDS[k][1](v, o, ctx, k);
  for (const k of ["export_line", "notice_s", "window_s", "at", "job", "rise_seconds"]) {
    assert.ok(Object.prototype.hasOwnProperty.call(D.FIELDS, k), `${k}: a plain name`);
  }
  // where a decision's results go, in the record's own words
  assert.equal(label("export_line", {}), "Where its results go on Ethereum");
  // the version a change is checked against is the chain's, not a choice
  assert.ok(D.HIDDEN.has("export_version"));
  // a fund's item by number, and its reward at first and at most in money,
  // as an allowance's total is, not as a date or a bare number
  const fund = { type: "delivery_job_fund" };
  assert.equal(label("entry", fund), "Item to deliver");
  assert.equal(label("start", fund), "Reward at first");
  assert.equal(label("max", fund), "Reward at most");
  const money = value("total_cap", "2500000000000000000", {});
  assert.ok(money);
  assert.deepEqual(value("start", "2500000000000000000", fund), money);
  assert.deepEqual(value("max", "2500000000000000000", fund), money);
  // the rows that wrote these names before keep theirs
  assert.equal(label("entry", { type: "submission_edit" }), "Submission");
  assert.equal(label("start", { type: "decision_create" }), "From");
  assert.equal(label("max", { type: "poll_create" }), "At most");
  // seconds as a span of time: a day's notice, a 30-day window, a 2-day rise
  assert.equal(value("notice_s", "86400", {}), "1 day");
  assert.equal(value("window_s", "2592000", {}), "30 days");
  assert.equal(value("rise_seconds", "172800", fund), "2 days");
});
