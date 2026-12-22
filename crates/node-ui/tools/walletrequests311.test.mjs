// Release 0.31.1: the Wallet tab's draft requests are ones the validator's
// own draft code takes. The validator refuses `newSigners` on any change
// but a POLICY_SET or RECOVERY_START at opVersion 2 (chain-api
// api_mode/draft.rs, 400), and 0.31.0's draftRequest sent it on every
// change: sign-up's identity, Pay, Lock, stops and the stolen computer's
// lock were all refused by a real validator, while every page test,
// mocking fetch, passed.
//
// Each case below is a request the tab makes, built with draftRequest as
// the wallet.js call site it names builds it, with the wallet's rules in
// force then. They are written to
// crates/chain-api/src/api_mode/tests/wallet_tab_requests.json, and
// chain-api's the_wallet_tabs_own_requests_draft posts each one to
// /v1/draft over a chain with the wallet rules, expecting 200. This test
// checks the file still equals what draftRequest makes, so the two can't
// drift, and that every change wallet.js drafts has a case.
//
//   node --test crates/node-ui/tools/walletrequests311.test.mjs
//   WALLETREQUESTS_WRITE=<file> ... writes the requests to <file> instead
//
// WALLETDRAFT_ASSETS=<a folder of assets> runs it against another
// release's page: against 0.31.0's, the tests marked "must fail" fail, and
// with WALLETREQUESTS_WRITE it writes 0.31.0's requests, which chain-api's
// test refuses (WALLET_TAB_REQUESTS=<that file>).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { installDom } from "./dom.mjs";

installDom();
globalThis.location.hostname = "localhost";
globalThis.location.port = "3101";

const DIR = process.env.WALLETDRAFT_ASSETS ? pathToFileURL(process.env.WALLETDRAFT_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const API = await import(DIR + "wallet-api.js");
const R = await import(DIR + "wallet-rules.js");
const WL = await import(DIR + "wallet.js");
const FIXTURE = new URL("../../chain-api/src/api_mode/tests/wallet_tab_requests.json", import.meta.url);
const WALLET_JS = new URL("../assets/wallet.js", import.meta.url);

// The requests' time: a day after chain-api's test chain starts (its T0,
// 1_800_000_000_000), so the head is before it.
const NOW = 1_800_086_400_000;
const DAY = 86_400_000;
// The chain's currency, chain-tx ids::asset_fake6529 (chain-api's test
// checks it is).
const ASSET = "0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";
const ZERO32 = "0x" + "0".repeat(64);
const a = (b) => "0x" + b.repeat(20);
const word = (x) => "0x" + "0".repeat(24) + x.slice(2);
// This computer's passkey (the wallet's own key), a second device, the
// recovery code, the recovery contact's passkey, a new computer's passkey,
// a new recovery code, a MetaMask wallet, someone paid; a wallet this
// computer helps (its passkey and code), and an identity.
const P = { keyType: 6, keyAddress: a("a1"), rpId: "localhost" }, LAPTOP = a("a3");
const CODE = { keyType: 5, keyAddress: a("c0") };
const CONTACT = { keyType: 6, keyAddress: a("b3") };
const NEWP = { keyType: 6, keyAddress: a("a2"), rpId: "localhost" };
const FRESH = { keyType: 5, keyAddress: a("c1") };
const M = { keyType: 1, keyAddress: a("e1") };
const TO = a("9d");
const HW = a("d4"), HCODE = { keyType: 5, keyAddress: a("c4") };
const ID = "0xa0" + "00".repeat(30) + "09";
const W = P.keyAddress;

export function cases() {
  const two = R.twoSignerPolicy([W], CODE.keyAddress);
  const withContact = R.defaultPolicy([W], CODE.keyAddress, CONTACT.keyAddress);
  const twoDevices = R.twoSignerPolicy([W, LAPTOP], CODE.keyAddress);
  const helped = R.defaultPolicy([HW], HCODE.keyAddress, P.keyAddress);
  const pay = (amount) => ({ assetId: ASSET, amount: (BigInt(amount) * R.BASE).toString(), recipientKind: 2, recipient: word(TO), memo: ZERO32 });
  const out = [];
  const add = (name, site, wallet, rules, args) => out.push({ name, site, wallet, rules, request: API.draftRequest(args) });
  add("sign-up: the first rules", "wallet.js signUp rules", W, null,
    { op: API.OP.POLICY_SET, opVersion: 2, wallet: W, signer: P, newSigners: [CODE], lane: API.LANE.EVERYDAY, batch: 2, body: two });
  add("sign-up: the identity", "wallet.js signUp identity", W, null,
    { op: API.OP.IDENTITY_CREATE, wallet: W, signer: P, cosigners: [CODE], lane: API.LANE.EVERYDAY, nonce: "1", batch: 2, body: { legacyId: null, handle: "", profileDocCid: "0x" } });
  add("Pay: the fee shown before approving", "wallet.js payFee", W, two,
    { op: API.OP.BALANCE_TRANSFER, wallet: W, signer: P, lane: API.LANE.EVERYDAY, body: pay(5) });
  add("Pay: within the daily limit, the fee shown", "wallet.js sendPay", W, two,
    { op: API.OP.BALANCE_TRANSFER, wallet: W, signer: P, cosigners: [], lane: API.LANE.EVERYDAY, maxFee: 6_900_000_000_000_000n, body: pay(5) });
  add("Pay: over the daily limit, with the recovery code", "wallet.js sendPay", W, two,
    { op: API.OP.BALANCE_TRANSFER, wallet: W, signer: P, cosigners: [CODE], lane: API.LANE.EVERYDAY, body: pay(500) });
  add("Pay: held until a later time", "wallet.js sendPay (held)", W, two,
    { op: API.OP.BALANCE_TRANSFER, wallet: W, signer: P, cosigners: [], lane: API.LANE.HELD, notBefore: NOW + 2 * 3_600_000, expiresAt: NOW + 2 * 3_600_000 + 15 * 60_000, body: pay(5) });
  add("Lock", "wallet.js lockPage, change", W, two,
    { op: API.OP.WALLET_LOCK, opVersion: 1, wallet: W, principal: null, signer: P, cosigners: [], newSigners: [], lane: API.LANE.SAFETY, batch: 1, body: { action: 1 } });
  add("Unlock", "wallet.js lockPage, change", W, two,
    { op: API.OP.WALLET_LOCK, opVersion: 1, wallet: W, principal: null, signer: P, cosigners: [CODE], newSigners: [], lane: API.LANE.SAFETY, batch: 1, body: { action: 2 } });
  add("Stop a waiting change, this computer and the code", "wallet.js stopPage, change", W, two,
    { op: API.OP.POLICY_CANCEL, opVersion: 1, wallet: W, principal: null, signer: P, cosigners: [CODE], newSigners: [], lane: API.LANE.SAFETY, batch: 1, body: { kind: 1, proposalId: "0x" + "5c".repeat(32) } });
  add("Stop a recovery with the code alone", "wallet.js stopPage, change", W, withContact,
    { op: API.OP.POLICY_CANCEL, opVersion: 1, wallet: W, principal: null, signer: CODE, cosigners: [], newSigners: [], lane: API.LANE.SAFETY, batch: 1, body: { kind: 2, proposalId: "0x" + "5c".repeat(32) } });
  add("Stop a recovery alone on its last day", "wallet.js soloStop", W, two,
    { op: API.OP.POLICY_CANCEL, wallet: W, signer: P, lane: API.LANE.SOLO_STOP, notBefore: NOW + 6 * DAY, expiresAt: NOW + 7 * DAY - 30 * 60_000, body: { kind: 2, proposalId: "0x" + "5c".repeat(32) } });
  add("Change the daily limit", "wallet.js limitPage, change", W, two,
    { op: API.OP.POLICY_SET, opVersion: 2, wallet: W, principal: null, signer: P, cosigners: [CODE], newSigners: [], lane: API.LANE.EVERYDAY, batch: 1, body: R.policyBody(two, { dailyLimit: (50n * R.BASE).toString() }) });
  add("Remove a device", "wallet.js removeDevice, change", W, twoDevices,
    { op: API.OP.POLICY_SET, opVersion: 2, wallet: W, principal: null, signer: P, cosigners: [CODE], newSigners: [], lane: API.LANE.EVERYDAY, batch: 1, body: R.twoSignerPolicy([W], CODE.keyAddress) });
  add("End an Auto-approve", "wallet.js Auto-approve, change", W, two,
    { op: API.OP.CAPABILITY_REVOKE, opVersion: 1, wallet: W, principal: ID, signer: P, cosigners: [], newSigners: [], lane: API.LANE.EVERYDAY, batch: 1, body: { grantId: "0x" + "6a".repeat(32), expectedVersion: 0, p2pSeqCutoff: null } });
  // a lost computer in someone else's hands: each live grant of the
  // identity, by the recovery code alone, on a safety lane; the first
  // number the node's, the next ones explicit
  add("Turn off Auto-approve, stolen computer, by the code", "wallet.js endAutoApprove", W, two,
    { op: API.OP.CAPABILITY_REVOKE, wallet: W, principal: ID, signer: CODE, lane: API.LANE.SAFETY, body: { grantId: "0x" + "6a".repeat(32), expectedVersion: 1, p2pSeqCutoff: null } });
  add("Turn off Auto-approve, stolen computer, by the code: the next one", "wallet.js endAutoApprove", W, two,
    { op: API.OP.CAPABILITY_REVOKE, wallet: W, principal: ID, signer: CODE, lane: API.LANE.SAFETY, nonce: "1", body: { grantId: "0x" + "6b".repeat(32), expectedVersion: 2, p2pSeqCutoff: null } });
  add("Add a recovery contact: their approval", "wallet.js contactRequest", W, two,
    { op: API.OP.POLICY_SET, opVersion: 2, wallet: W, signer: { keyType: 6, keyAddress: W }, cosigners: [CODE], newSigners: [CONTACT], lane: API.LANE.EVERYDAY, notBefore: NOW - 60_000, expiresAt: NOW + 23 * 3_600_000, body: R.defaultPolicy([W], CODE.keyAddress, CONTACT.keyAddress, { dailyLimit: R.DEFAULT_LIMIT, days: R.DEFAULT_RECOVERY_DAYS }) });
  add("Replace the recovery code", "wallet.js replaceCode", W, withContact,
    { op: API.OP.POLICY_SET, opVersion: 2, wallet: W, signer: P, cosigners: [{ keyType: 6, keyAddress: CONTACT.keyAddress }], newSigners: [FRESH], lane: API.LANE.EVERYDAY, expiresAt: NOW + 23 * 3_600_000, body: R.defaultPolicy([W], FRESH.keyAddress, CONTACT.keyAddress) });
  const recovered = R.twoSignerPolicy([NEWP.keyAddress], CODE.keyAddress);
  add("Recover with the recovery code", "wallet.js recover", W, two,
    { op: API.OP.RECOVERY_START, opVersion: 2, wallet: W, signer: CODE, cosigners: [], newSigners: [NEWP], lane: API.LANE.SAFETY, body: { ...recovered, starters: 1 << 1 } });
  add("Recover a stolen computer's wallet: the lock after it", "wallet.js recover (stolen)", W, two,
    { op: API.OP.WALLET_LOCK, opVersion: 1, wallet: W, signer: CODE, cosigners: [], newSigners: [], lane: API.LANE.SAFETY, nonce: "1", body: { action: 1 } });
  add("Recover with the recovery code and the contact", "wallet.js recover (with contact)", W, withContact,
    { op: API.OP.RECOVERY_START, opVersion: 2, wallet: W, signer: CODE, cosigners: [{ keyType: 6, keyAddress: CONTACT.keyAddress }], newSigners: [NEWP], lane: API.LANE.SAFETY, expiresAt: NOW + 23 * 3_600_000, body: { ...R.defaultPolicy([NEWP.keyAddress], CODE.keyAddress, CONTACT.keyAddress), starters: (1 << 1) | (1 << 2) } });
  add("Recover with the contact, no code", "wallet.js noCode", W, withContact,
    { op: API.OP.RECOVERY_START, opVersion: 2, wallet: W, signer: { keyType: 6, keyAddress: CONTACT.keyAddress }, newSigners: [NEWP, FRESH], lane: API.LANE.SAFETY, expiresAt: NOW + 23 * 3_600_000, body: { ...R.defaultPolicy([NEWP.keyAddress], FRESH.keyAddress, CONTACT.keyAddress), starters: 1 << 2 } });
  add("Lock now, on a stolen computer", "wallet.js lockNow", W, two,
    { op: API.OP.WALLET_LOCK, wallet: W, signer: CODE, lane: API.LANE.SAFETY_LOCK, body: { action: 1 } });
  add("Help: lock their wallet", "wallet.js helperLock", HW, helped,
    { op: API.OP.WALLET_LOCK, wallet: HW, signer: P, lane: API.LANE.SAFETY, body: { action: 1 } });
  add("Help: recover their wallet", "wallet.js helpRecover", HW, helped,
    { op: API.OP.RECOVERY_START, opVersion: 2, wallet: HW, signer: HCODE, cosigners: [P], newSigners: [NEWP, FRESH], lane: API.LANE.SAFETY, body: { ...R.defaultPolicy([NEWP.keyAddress], FRESH.keyAddress, P.keyAddress), starters: (1 << 1) | (1 << 2) } });
  add("Protect a MetaMask wallet", "wallet.js protect", M.keyAddress, null,
    { op: API.OP.POLICY_SET, opVersion: 2, wallet: M.keyAddress, signer: M, newSigners: [CODE], body: R.twoSignerPolicy([M.keyAddress], CODE.keyAddress) });
  // From rule version 11 (held transfers): money sent to the wallet before
  // it signed anything, taken in. The test chain drafts these only where
  // the line carries held transfers (`needs`).
  if (API.claimBody) {
    const held = (name, site, rules, request) => out.push({ name, site, wallet: W, rules, needs: "held transfers (rule version 11)", request });
    const take = [`0x${"71".repeat(32)}`, `0x${"70".repeat(32)}`];
    held("Sign-up: take in money sent to the wallet, before the rules and the identity", "wallet.js signupPlan claim", null,
      WL.signupPlan({ pk: P, code: CODE, policy: two, take }).claim.req);
    held("Home: take in money still waiting", "wallet.js takeIn", two,
      API.draftRequest({ op: API.OP.PENDING_CLAIM, wallet: W, signer: P, lane: API.LANE.EVERYDAY, body: API.claimBody(take) }));
  }
  return out;
}
const fixtureOf = (list) => ({
  note: "The Wallet tab's draft requests (wallet-api.js draftRequest), written by crates/node-ui/tools/walletrequests311.test.mjs; chain-api's the_wallet_tabs_own_requests_draft drafts each.",
  nowMs: NOW, asset: ASSET, cases: list,
});
// one case a line
const text = (o) => `{"note": ${JSON.stringify(o.note)},\n "nowMs": ${o.nowMs},\n "asset": ${JSON.stringify(o.asset)},\n "cases": [\n${o.cases.map((c) => "  " + JSON.stringify(c)).join(",\n")}\n ]}\n`;

if (process.env.WALLETREQUESTS_WRITE) writeFileSync(process.env.WALLETREQUESTS_WRITE, text(fixtureOf(cases())));

// chain-api draft.rs's rule
const takes = (r) => Number(r.opVersion || 1) === 2 && [API.OP.POLICY_SET, API.OP.RECOVERY_START].includes(Number(r.opType));

test("must fail on 0.31.0: no request names new signers on a change that takes none, as the validator's draft code asks", () => {
  for (const c of cases()) {
    assert.equal(Object.prototype.hasOwnProperty.call(c.request, "newSigners"), takes(c.request), c.name);
  }
  for (const op of [API.OP.IDENTITY_CREATE, API.OP.BALANCE_TRANSFER, API.OP.WALLET_LOCK, API.OP.POLICY_CANCEL, API.OP.CAPABILITY_REVOKE, API.OP.PENDING_CLAIM, API.OP.HANDLE_CLAIM]) {
    const r = API.draftRequest({ op, wallet: W, signer: P, body: {} });
    assert.ok(!("newSigners" in r), `0x${op.toString(16)}`);
    assert.throws(() => API.draftRequest({ op, wallet: W, signer: P, newSigners: [FRESH], body: {} }), /newSigners/, "a caller's mistake, not sent");
  }
  // a POLICY_SET at opVersion 1 takes none either
  assert.ok(!("newSigners" in API.draftRequest({ op: API.OP.POLICY_SET, wallet: W, signer: P, body: {} })));
  // the two that take them always say which, even none
  assert.deepEqual(API.draftRequest({ op: API.OP.RECOVERY_START, opVersion: 2, wallet: W, signer: CODE, body: {} }).newSigners, []);
  assert.deepEqual(API.draftRequest({ op: API.OP.POLICY_SET, opVersion: 2, wallet: W, signer: P, newSigners: [FRESH], body: {} }).newSigners, [{ signer: FRESH.keyAddress, keyType: 5, proofBytes: 33 }]);
});

test("must fail on 0.31.0: chain-api's copy of the Wallet tab's requests is exactly what the page makes", () => {
  const have = JSON.parse(readFileSync(FIXTURE, "utf8"));
  assert.deepEqual(have, JSON.parse(text(fixtureOf(cases()))), "rewrite it: WALLETREQUESTS_WRITE=crates/chain-api/src/api_mode/tests/wallet_tab_requests.json");
});

test("the add-contact case is the request wallet.js's contactRequest makes", () => {
  if (typeof WL.contactRequest !== "function") return;
  const c = cases().find((x) => x.name === "Add a recovery contact: their approval");
  assert.deepEqual(WL.contactRequest({ wallet: W, kt: 6, ka: W }, R.twoSignerPolicy([W], CODE.keyAddress), CONTACT, NOW), c.request);
});

test("every change wallet.js drafts has a case", () => {
  const src = readFileSync(WALLET_JS, "utf8");
  const named = new Set([...src.matchAll(/API\.OP\.([A-Z_]+)/g)].map((m) => m[1]));
  const have = new Set(cases().map((c) => Number(c.request.opType)));
  for (const n of named) assert.ok(have.has(API.OP[n]), `wallet.js drafts ${n}: add a case`);
});
