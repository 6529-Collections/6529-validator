// The bridge to Ethereum on the page, from rule version 18. Each of its
// three transactions has a record in plain words: done, yours, asked and
// tried. A returned transfer's number has a plain name. A burn's amount
// is in an asset its row doesn't name, so it is never shown as the
// currency. The page maps each name to the chain's code, and signs none
// of the three: chain.js lists them in NEVER_SIGNED.
//
//   node --test crates/node-ui/tools/ethbridge18.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf } from "./dom.mjs";

installDom();
const R = await import("../assets/records.js");
await import("../assets/txfamilies.js");
const D = await import("../assets/txdetails.js");
const C = await import("../assets/chain.js");
const L = await import("../assets/lib.js");

// Made-up accounts: a wallet here, an Ethereum address, a line's ID.
const WALLET = "0x6daa00000000000000000000000000000000dad1";
const YOU = "0x9f3300000000000000000000000000000000e5b7";
const ETH = "0x" + "e7".repeat(19) + "01";
const LINE = "0x" + "1e".repeat(32);
// a recipient that isn't an Ethereum address: its whole 32-byte word
const WORD = "0x" + "00".repeat(11) + "77".repeat(21);
const ctx = { unit: "$fake6529", mine: (a, own) => own === true || (own == null && a === YOU), name: () => null };
// A TxView of `kind` signed by WALLET, final in a block, its op decoded.
function txv(kind, op) {
  return { id: "0x" + kind.slice(2).padStart(64, "8"), kind, from: WALLET, to: null, amount: null, asset: null, fee: "220000000000000000", max_fee: "800000000000000000",
    computation: 100, nonce: 1, state: "final", result: { ok: true, code: "0x0000", detail: 0, words: "It went through." },
    block: { height: 57693, root: "0x" + "9d".repeat(32), position: 0, of: 1, time: 1798675200000, final: true, safe: true },
    final_time: 1798675600000, final_eta: null, own: null, op };
}
const said = (t) => R.sentence(R.txRecord(t, ctx), ctx);
const yours = (t) => said({ ...t, own: "out" });
const asked = (t) => said({ ...t, state: "waiting_for_block", block: null, result: null, fee: null });
const tried = (t) => said({ ...t, state: "failed", result: { ok: false, code: "0x2101", detail: 0 } });
const W = L.short(WALLET), TO = L.short(ETH);
const rows = (t) => Object.fromEntries(D.opDetails(t, ctx));

test("must fail on cc5aae978: a lock's record says how much of the currency went to Ethereum, and to which address", () => {
  const lock = txv("0x1301", { type: "bridge_lock", line: LINE, amount: "2500000000000000000", recipient: ETH });
  assert.equal(R.txRecord(lock, ctx).label, "Sent to Ethereum");
  assert.equal(said(lock), `${W} sent 2.50 $fake6529 to ${TO} on Ethereum.`);
  assert.equal(yours(lock), `You sent 2.50 $fake6529 to ${TO} on Ethereum.`);
  assert.equal(asked(lock), `${W} asked to send 2.50 $fake6529 to ${TO} on Ethereum.`);
  assert.equal(tried(lock), `${W} tried to send 2.50 $fake6529 to ${TO} on Ethereum.`);
  // a recipient that isn't an address: no address said
  assert.equal(said(txv("0x1301", { ...lock.op, recipient: WORD })), `${W} sent 2.50 $fake6529 to Ethereum.`);
  // no amount the page can read: the kind of change
  assert.equal(said(txv("0x1301", { ...lock.op, amount: null })), `${W} sent some of the currency to Ethereum.`);
  assert.equal(said(txv("0x1301", null)), `${W} sent some of the currency to Ethereum.`);
  // its details: the amount in the currency
  assert.equal(rows(lock).Amount, "2.50 $fake6529");
});

test("must fail on cc5aae978: a burn's record names the Ethereum address, and no amount in the currency", () => {
  const burn = txv("0x1302", { type: "bridge_burn", line: LINE, amount: "7000000", recipient: ETH });
  assert.equal(R.txRecord(burn, ctx).label, "Withdrawn to Ethereum");
  assert.equal(said(burn), `${W} withdrew some of an asset to ${TO} on Ethereum.`);
  assert.equal(yours(burn), `You withdrew some of an asset to ${TO} on Ethereum.`);
  assert.equal(asked(burn), `${W} asked to withdraw some of an asset to ${TO} on Ethereum.`);
  assert.equal(tried(burn), `${W} tried to withdraw some of an asset to ${TO} on Ethereum.`);
  assert.equal(said(txv("0x1302", { ...burn.op, recipient: WORD })), `${W} withdrew some of an asset to Ethereum.`);
  assert.equal(said(txv("0x1302", null)), `${W} withdrew some of an asset to Ethereum.`);
  // the line's asset isn't read here: its amount is left out of the
  // details, never written as the currency
  assert.ok(!("Amount" in rows(burn)), Object.keys(rows(burn)).join(", "));
  for (const [label, v] of D.opDetails(burn, ctx)) assert.doesNotMatch(typeof v === "string" ? v : textOf(v), /\$fake6529/, label);
});

test("must fail on cc5aae978: a returned transfer's record says which, and its number has a plain name", () => {
  const refund = txv("0x1304", { type: "bridge_refund", transfer: "12" });
  assert.equal(R.txRecord(refund, ctx).label, "Transfer returned");
  assert.equal(said(refund), `${W} returned unfinished Ethereum transfer 12 to its sender.`);
  assert.equal(yours(refund), "You returned unfinished Ethereum transfer 12 to its sender.");
  assert.equal(asked(refund), `${W} asked to return unfinished Ethereum transfer 12 to its sender.`);
  assert.equal(tried(refund), `${W} tried to return unfinished Ethereum transfer 12 to its sender.`);
  assert.equal(said(txv("0x1304", { type: "bridge_refund", transfer: "1234" })), `${W} returned unfinished Ethereum transfer 1,234 to its sender.`);
  assert.equal(said(txv("0x1304", null)), `${W} returned an unfinished Ethereum transfer to its sender.`);
  assert.deepEqual(D.opDetails(refund, ctx), [["Transfer number", "12"]]);
});

test("must fail on cc5aae978: the page names the bridge's operations by the chain's codes, and signs none of them", () => {
  assert.deepEqual([R.OP_CODE.bridge_lock, R.OP_CODE.bridge_burn, R.OP_CODE.bridge_refund], ["0x1301", "0x1302", "0x1304"]);
  for (const code of ["0x1301", "0x1302", "0x1304"]) assert.ok(R.hasRecord(code), code);
  for (const name of ["BRIDGE_LOCK", "BRIDGE_BURN", "BRIDGE_REFUND"]) {
    assert.ok(typeof C.NEVER_SIGNED[name] === "string" && C.NEVER_SIGNED[name].length > 0, `${name} says why no page here signs it`);
    assert.equal(C.txTypeOf(name), null, `${name} isn't signed here`);
    assert.equal(C.opCodeOf(name), null, `${name} isn't a name the draft check takes`);
  }
});
