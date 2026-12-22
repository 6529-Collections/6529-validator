// Held transfers' screens (assets/held.js, rule version 11): what Send says
// happens at the recipient before Sign, its limits, the second look at an
// address this wallet hasn't sent to, and the Claim page: what waits for a
// wallet, soonest to go back first, the claim's draft checked against the
// transfers chosen before the wallet sees it, and its words.
//
//   node --test crates/node-ui/tools/held30.test.mjs

import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all, clearNonces } from "./dom.mjs";

installDom();
// each case its own browser: no number an earlier case's change holds
beforeEach(() => clearNonces());
const H = await import("../assets/held.js");
const X = await import("../assets/escrow.js");
const SEND = await import("../assets/send.js");
const C = await import("../assets/chain.js");
const T = await import("../assets/transactions.js");

const src = (f) => readFileSync(new URL(f, import.meta.url), "utf8");
const ROUTES_RS = src("../src/routes.rs");
const PAGES = new Set([...ROUTES_RS.slice(ROUTES_RS.indexOf("pub const PAGES"), ROUTES_RS.indexOf("];", ROUTES_RS.indexOf("pub const PAGES"))).matchAll(/"(\/[^"]*)"/g)].map((m) => m[1]));

const E = 10n ** 18n;
const NOW = 1_800_000_000_000;
Date.now = () => NOW;
// GET /chain's base fees, at the transfer figures below (about 0.000284 a
// transfer): the whole draft check holds a fee limit to them, and fails
// closed without them. This computer's clock is the test's time (the check
// reads Date.now).
const SEND_BASE = [{ resource: 0, kind: "ru", per_unit: "2000000000" }, { resource: 1, kind: "bytes", per_unit: "1000000" }];
const DAY = 86_400_000;
const NET = "0x" + "4e".repeat(32);
const ASSET = "0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";
const ME = "0x7a3f00000000000000000000000000000000c91e";
const TO = "0x91c2000000000000000000000000000000004b2e";
const S1 = "0x1111000000000000000000000000000000000001";
const S2 = "0x2222000000000000000000000000000000000002";
const Z = "0x" + "0".repeat(64);
const P = (n) => "0x" + n.toString(16).padStart(2, "0").repeat(32);
const word = (a) => "0x" + "0".repeat(24) + a.slice(2);
// a timer's turn and the reads after it (the claim's fee is asked on a timer)
// a few more turns than the screens once took: the number a press signs is
// held as one across tabs (pending.js reserveAt) before the wallet opens
const settle = async () => { for (let i = 0; i < 12; i++) { await new Promise((r) => setTimeout(r, 1)); await new Promise((r) => setImmediate(r)); } };

// The held read (GET /v1/held/{address}).
const facts = (o = {}) => ({ address: TO, usedChain: false, holdsNow: true, waitingForYou: [], yourWaitingSends: [], counts: { asSender: 0, asRecipient: 0, limit: 64 }, minPendingAmount: E.toString(), pendingExpiryMs: String(30 * DAY), claimMaxItems: 16, ...o });
const waiting = (id, sender, amt, expiresAt, sentAt = null) => ({ pendingId: P(id), sender, amount: amt.toString(), expiresAt: String(expiresAt), ...(sentAt ? { sentAt: String(sentAt) } : {}), txId: P(id + 100) });

// ---------------------------------------------------------------- the routes and the read
test("routes: the Claim page, served by the node", () => {
  assert.equal(H.isHeldPath("/claim"), true);
  assert.equal(H.isHeldPath("/claim/x"), false);
  assert.ok(PAGES.has("/claim"));
  assert.match(src("../src/assets.rs"), /"held\.js" =>/);
  assert.match(src("../../node-api/src/chain.rs"), /\n    "held",\n/);
});

test("the held read: its shape checked, its figures as decimal strings", () => {
  const f = H.heldFacts(facts({ waitingForYou: [waiting(1, S1, 2n * E, NOW + DAY, NOW - DAY)], counts: { asSender: 3, asRecipient: 1, limit: 64 } }));
  assert.equal(f.usedChain, false);
  assert.equal(f.holdsNow, true);
  assert.deepEqual(f.waitingForYou[0], { pendingId: P(1), sender: S1, amount: (2n * E).toString(), expiresAt: NOW + DAY, sentAt: NOW - DAY, txId: P(101) });
  assert.deepEqual(f.counts, { asSender: 3, asRecipient: 1, limit: 64, recipientLimit: 64 });
  // the held read gives the recipient's limit apart
  assert.equal(H.heldFacts(facts({ counts: { asSender: 0, asRecipient: 0, limit: 64, recipientLimit: 32 } })).counts.recipientLimit, 32);
  // a sender the node gives as an account's 64-digit ID
  assert.equal(H.heldFacts(facts({ waitingForYou: [waiting(2, "0x" + "cd".repeat(32), E, NOW)] })).waitingForYou[0].sender, "0x" + "cd".repeat(32));
  assert.equal(H.heldFacts(facts({ yourWaitingSends: [{ ...waiting(2, S1, E, NOW), recipient: "0x" + "cd".repeat(32) }] })), null, "a recipient is always an address");
  assert.equal(f.minPending, E.toString());
  assert.equal(f.expiryMs, 30 * DAY);
  assert.equal(f.claimMax, 16);
  // a node that doesn't say holdsNow: the rule version's word stands
  assert.equal(H.heldFacts(facts({ holdsNow: undefined })).holdsNow, true);
  // anything else is not this read
  assert.equal(H.heldFacts(facts({ usedChain: "no" })), null);
  assert.equal(H.heldFacts(facts({ waitingForYou: [{ ...waiting(1, S1, E, NOW), amount: 5 }] })), null, "an amount as a number");
  assert.equal(H.heldFacts(facts({ waitingForYou: [{ ...waiting(1, S1, E, NOW), pendingId: "0x12" }] })), null);
  assert.equal(H.heldFacts(facts({ counts: { asSender: -1, asRecipient: 0 } })), null);
  assert.equal(H.heldFacts(null), null);
});

// ---------------------------------------------------------------- Send
// Send's model of a ready transfer, with the held reads as asked.
function sendState(o = {}) {
  const S = { chain: { rule_version: o.rv == null ? 11 : o.rv, currency: { symbol: "$fake6529" } }, now: () => NOW / 1000, held: { ask: {} } };
  if (o.to !== undefined) S.held.ask[`h:${TO}`] = { at: Date.now(), value: o.to };
  if (o.from !== undefined) S.held.ask[`h:${ME}`] = { at: Date.now(), value: o.from };
  return S;
}
const M = (amt = 10n * E) => ({ toOk: true, to: TO, from: ME, amt });
const F = (o) => H.heldFacts(facts(o));

test("Send: what happens at the recipient, said before Sign", () => {
  // before rule version 11: nothing asked, nothing said
  assert.deepEqual(H.holdOf(sendState({ rv: 10 }), M()), { state: "off" });
  // still asking: Sign waits
  let h = H.holdOf(sendState(), M());
  assert.equal(h.state, "asking");
  assert.equal(h.block, true);
  // an address that has used the chain: at once
  h = H.holdOf(sendState({ to: F({ usedChain: true }), from: F() }), M());
  assert.equal(h.state, "at_once");
  assert.equal(h.note[1], "10.00 $fake6529 arrives at once.");
  assert.ok(!h.block);
  // under the least held amount: at once
  h = H.holdOf(sendState({ to: F(), from: F() }), M(E / 2n));
  assert.equal(h.note[1], "This is under 1 $fake6529, so it arrives at once.");
  // never used: it waits, until 30 days from now, and comes back
  h = H.holdOf(sendState({ to: F(), from: F() }), M());
  assert.equal(h.state, "waits");
  assert.equal(h.until, NOW + 30 * DAY);
  assert.match(h.note[1], /^This address has never used the 6529 chain, so the 10\.00 \$fake6529 waits for it to claim it\. If it isn't claimed by .+, it comes back to your wallet\.$/);
  assert.ok(!h.block);
  // the head's rules don't hold transfers yet: nothing said
  assert.deepEqual(H.holdOf(sendState({ to: F({ holdsNow: false }), from: F() }), M()), { state: "off" });
  // the node didn't say about the recipient: it could wait, and the limits
  // can't be checked, so Sign waits
  h = H.holdOf(sendState({ to: "?", from: F() }), M());
  assert.equal(h.state, "unknown");
  assert.equal(h.block, true);
  assert.match(h.note[1], /^This validator didn't say whether this address has used the 6529 chain, so it can't tell whether the 10\.00 \$fake6529 would wait for it\. Try again in a minute\.$/);
});

test("Send (held.js:131): an unknown sender read keeps Sign off only for a transfer that would wait", () => {
  // it would wait, and this wallet's count of waiting sends is unknown: a
  // 65th would fail on chain with its fee charged, so Sign waits
  for (const from of ["?", null]) {
    const h = H.holdOf(sendState({ to: F(), from }), M());
    assert.equal(h.state, "unknown", String(from));
    assert.equal(h.block, true, String(from));
    assert.match(h.note[1], /would wait for it, and this validator didn't say how many of this wallet's sends already wait\. Try again in a minute\.$/);
  }
  // it arrives at once: the sender's count doesn't matter
  let h = H.holdOf(sendState({ to: F({ usedChain: true }), from: "?" }), M());
  assert.equal(h.state, "at_once");
  assert.ok(!h.block);
  h = H.holdOf(sendState({ to: F(), from: "?" }), M(E / 2n));
  assert.equal(h.state, "small");
  assert.ok(!h.block);
  // a recipient at its limit says so first
  h = H.holdOf(sendState({ to: F({ counts: { asSender: 0, asRecipient: 64, limit: 64, recipientLimit: 64 } }), from: "?" }), M());
  assert.equal(h.state, "full");
});

test("Send: the limits of 64 waiting, each way, keep Sign off with what to do", () => {
  let h = H.holdOf(sendState({ to: F({ counts: { asSender: 0, asRecipient: 64, limit: 64, recipientLimit: 64 } }), from: F() }), M());
  assert.equal(h.block, true);
  assert.equal(h.note[1], "0x91c2…4b2e already has 64 transfers waiting to be claimed. Try again after some are claimed or come back.");
  h = H.holdOf(sendState({ to: F(), from: F({ counts: { asSender: 64, asRecipient: 0, limit: 64 } }) }), M());
  assert.equal(h.block, true);
  assert.equal(h.note[1], "This wallet already has 64 sends waiting to be claimed. Try again after some are claimed or come back.");
  // a limit doesn't matter to a transfer that arrives at once
  h = H.holdOf(sendState({ to: F({ usedChain: true, counts: { asSender: 0, asRecipient: 64, limit: 64 } }), from: F() }), M());
  assert.ok(!h.block);
});

test("Send: the second look at an address this wallet hasn't sent to", () => {
  // not known to this wallet: asked
  assert.equal(H.holdOf(sendState({ to: F({ usedChain: true }), from: F() }), M()).check, true);
  // Send knows this wallet sent there before
  assert.equal(H.holdOf(sendState({ to: F(), from: F() }), M(), true).check, false);
  // one of this wallet's sends already waits for it
  assert.equal(H.holdOf(sendState({ to: F(), from: F({ yourWaitingSends: [{ pendingId: P(7), recipient: TO, amount: E.toString(), expiresAt: String(NOW + DAY) }] }) }), M()).check, false);
  // the address in full, in groups of four
  assert.equal(H.fullAddress(TO), "0x 91c2 0000 0000 0000 0000 0000 0000 0000 0000 4b2e");
  const G = {};
  const m = { ...M(), ready: true, hold: { check: true } };
  assert.equal(H.needsAddressCheck(G, m), true);
  G.confirming = H.addressKey(m);
  assert.equal(H.checkingAddress(G, m), true);
  G.addrOk = H.addressKey(m);
  assert.equal(H.needsAddressCheck(G, m), false);
  // another recipient asks again
  assert.equal(H.needsAddressCheck(G, { ...m, to: S1 }), true);
});

// Send's page at rule version 11, as send16.test.mjs draws it
const chainOf = (o = {}) => ({ state: "live", reason: null, proposes: true, start_day: 20774, network_id: NET, rule_version: 11, head: { height: 4710, slot: 4721, time: NOW }, currency: { symbol: "$fake6529", asset_id: ASSET, decimals: 18, test: true }, switch: null, rules: { vest_divisor: 91, vest_dust: E.toString() }, fees: { base: SEND_BASE, transfer_estimate: "284000000000000", transfer_most: "568000000000000" }, ...o });
function mmWallet() {
  const w = { calls: [] };
  w.provider = { request: async ({ method }) => { w.calls.push(method); if (method === "eth_requestAccounts") return [ME]; return "0x" + "11".repeat(32) + "22".repeat(32) + "1b"; } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
let sent = [];
function serve(answers) {
  sent = [];
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const key = Object.keys(answers).find((k) => String(path).startsWith(k));
    const [status, out] = key ? answers[key](body) : [404, {}];
    return { ok: status < 400, status, json: async () => out };
  };
}
const actions = () => { const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} }; return A; };
const buttons = (v) => [...all(v.main, "button")];

test("Send at rule version 11: the wait said before Sign, then the address in full before the wallet opens", async () => {
  serve({
    [`/api/v1/chain/id/held/${TO}`]: () => [200, { data: facts() }],
    [`/api/v1/chain/id/held/${ME}`]: () => [200, { data: facts({ address: ME }) }],
    [`/api/v1/address/${TO}`]: () => [200, { own: false, last_sent: null, signed: false }],
  });
  const S = { session: { admin: true, mode: "node", network: "devnet" }, now: () => NOW / 1000, chain: chainOf(), awards: { account: ME, kind: "address", role: "signer", spendable: (500n * E).toString(), vesting: "0" },
    send: { wallet: mmWallet(), account: ME, phase: "idle", to: TO, amt: "10", addr: {}, msg: null, req: 0, mostSeen: null, checked: null } };
  const A = actions();
  SEND.sendPage(S, A, null);
  await settle();
  SEND.sendPage(S, A, null);
  await settle();
  let v = SEND.sendPage(S, A, null);
  let words = textOf(v.main);
  assert.match(words, /This address has never used the 6529 chain, so the 10\.00 \$fake6529 waits for it to claim it\./);
  assert.match(words, /it comes back to your wallet\./);
  // Sign first shows the address in full and asks; nothing is drafted yet
  buttons(v).find((b) => /^Sign in MetaMask$/.test(textOf(b))).click();
  v = SEND.sendPage(S, A, null);
  words = textOf(v.main);
  assert.match(words, /Is this the right address\?/);
  assert.match(words, /0x 91c2 0000 0000 0000 0000 0000 0000 0000 0000 4b2e/);
  assert.equal(sent.filter(([p]) => /\/draft$/.test(p)).length, 0, "no draft before the holder says yes");
  // "Change it" goes back to the form
  buttons(v).find((b) => /^Change it$/.test(textOf(b))).click();
  v = SEND.sendPage(S, A, null);
  assert.ok(!/Is this the right address\?/.test(textOf(v.main)));
  // yes: the transfer is drafted (and checked, as Send always does)
  buttons(v).find((b) => /^Sign in MetaMask$/.test(textOf(b))).click();
  v = SEND.sendPage(S, A, null);
  buttons(v).find((b) => /^Yes, sign in MetaMask$/.test(textOf(b))).click();
  await settle();
  assert.equal(sent.filter(([p]) => p === "/api/v1/transfers/draft").length, 1);
});

test("Send before rule version 11 asks nothing new and says nothing new", async () => {
  serve({});
  const S = { session: { admin: true, mode: "node", network: "devnet" }, now: () => NOW / 1000, chain: chainOf({ rule_version: 7 }), awards: { account: ME, kind: "address", role: "signer", spendable: (500n * E).toString(), vesting: "0" },
    send: { wallet: mmWallet(), account: ME, phase: "idle", to: TO, amt: "10", addr: {}, msg: null, req: 0, mostSeen: null, checked: null } };
  const A = actions();
  SEND.sendPage(S, A, null);
  await settle();
  const v = SEND.sendPage(S, A, null);
  assert.equal(sent.filter(([p]) => p.includes("/held/")).length, 0);
  assert.ok(!/waits for it to claim it|Is this the right address/.test(textOf(v.main)));
});

// ---------------------------------------------------------------- Claim
test("a claim's transfers: ascending, once each, soonest to go back first, and when it can't pay its fee", () => {
  assert.deepEqual(H.claimBody([P(3), P(1), P(3).toUpperCase().replace("0X", "0x"), P(2)]), { pendingIds: [P(1), P(2), P(3)] });
  const list = [waiting(1, S1, 2n * E, NOW + 5 * DAY), waiting(2, S2, E, NOW + DAY), waiting(3, S1, E, NOW + DAY)].map((x) => H.heldFacts(facts({ waitingForYou: [x] })).waitingForYou[0]);
  assert.deepEqual(H.soonestFirst(list).map((x) => x.pendingId), [P(2), P(3), P(1)]);
  assert.deepEqual(H.claimCheck([], null), { ok: false, why: "Tick at least one transfer to claim." });
  assert.match(H.claimCheck(Array(17).fill(list[0]), null).why, /^A claim takes up to 16 transfers\./);
  assert.deepEqual(H.claimCheck(list, (E / 1000n).toString()), { ok: true, total: 4n * E });
  // one too small for the most its claim's fee can be: when it goes back
  const tiny = { ...list[1], amount: "1000" };
  assert.match(H.claimCheck([tiny], "5000").why, /^Too small to claim\. It goes back to the sender on .+\.$/);
  assert.match(H.claimCheck([tiny, { ...tiny, pendingId: P(9) }], "5000").why, /^Together these come to less than the most the fee can be\./);
});

// a PENDING_CLAIM draft, as the node gives it
function claimTyped(body, o = {}) {
  const types = {
    EIP712Domain: [["name", "string"], ["version", "string"], ["salt", "bytes32"]].map(([name, type]) => ({ name, type })),
    PendingClaim: [{ name: "header", type: "TxHeader" }, { name: "body", type: "PendingClaimBody" }],
    TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })),
    PendingClaimBody: [{ name: "pendingIds", type: "bytes32[]" }],
  };
  const header = { ruleVersion: 11, principal: Z, keyType: 1, keyId: word(ME), authRef: Z, nonceLane: 0, nonce: "4", notBefore: String(NOW - 60_000), expiresAt: String(NOW + X.VALID_MS), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "500000000000000", maxWork: "61500", tipPerRU: "0", ...(o.header || {}) };
  return { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: "PendingClaim", types, message: { header, body } };
}
const claimOpts = (body, t, o = {}) => ({ op: "PENDING_CLAIM", say: H.CLAIM_SAY, body, principal: null, signer: ME, networkId: NET, txId: C.eip712Digest(t), maxFee: "500000000000000", now: NOW, ...o });

test("the claim's draft is checked against the transfers chosen, item by item, before any wallet sees it", () => {
  const body = H.claimBody([P(1), P(2)]);
  const good = claimTyped(body);
  assert.deepEqual(X.checkEscrowDraft(good, claimOpts(body, good)), []);
  const with_ = (f) => { const t = JSON.parse(JSON.stringify(good)); f(t); return X.checkEscrowDraft(t, claimOpts(body, t)); };
  assert.deepEqual(with_((t) => { t.message.body.pendingIds[1] = P(3); }), ["the transfers it claims aren't the ones you chose"]);
  assert.deepEqual(with_((t) => { t.message.body.pendingIds.reverse(); }), ["the transfers it claims aren't the ones you chose"]);
  assert.deepEqual(with_((t) => { t.message.body.pendingIds.push(P(3)); }), ["the transfers it claims aren't the ones you chose"]);
  assert.deepEqual(with_((t) => { t.types.PendingClaimBody[0].type = "bytes32"; }), ["its PendingClaimBody type isn't the chain's"]);
  assert.deepEqual(with_((t) => { t.message.header.principal = "0x" + "ab".repeat(32); }), ["it is for an identity, not this wallet"]);
  assert.deepEqual(with_((t) => { t.message.header.keyId = word(S1); }), ["its signer isn't the connected wallet"]);
  // the schema's own type: a set of bytes32 under the name pendingIds
  const SCHEMA = src("../../chain-tx/src/schema.rs");
  assert.match(SCHEMA, /"PENDING_CLAIM",\s*Some\("PendingClaim"\),\s*Some\(vec!\[\("pendingIds", set\(bn\(32\), 16\)\)\]\)/);
});

test("the chain's refusals of a claim, in the page's words, never a code", () => {
  const e = (name) => ({ data: { error: { code: "refused", message: `0x2903 ${name}: x` } } });
  assert.equal(H.heldRefusal(e("NOT_PENDING_RECIPIENT")), "One of these transfers isn't waiting for this wallet any more. Nothing was claimed.");
  for (const n of ["CLAIM_CREDITS_EXCEEDED", "PENDING_TOO_SMALL", "INSUFFICIENT_BALANCE"]) assert.ok(!/0x|_/.test(H.heldRefusal(e(n))), n);
});

test("the Transactions page lists Claim in Money, opening its own screen", () => {
  const money = T.groups("$fake6529", undefined, { held: true }).find((g) => g.key === "money");
  const e = money.entries.find((x) => x.route === "/claim");
  assert.equal(e.name, "Claim transfers");
  assert.match(e.line, /signs/);
  assert.equal(T.groups("$fake6529", () => false, { held: true }).find((g) => g.key === "money").entries.some((x) => x.route === "/claim"), false);
});

test("the copy: plain words, no codes, no banned words, no exclamation marks", () => {
  const code = src("../assets/held.js").split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");
  assert.ok(!/\b(seamlessly|effortlessly|robust|leverage|unlock|empower|elevate|journey|dive in|simply|just|easily|coming soon)\b/i.test(code));
  assert.ok(!/[a-z]!["`]/.test(code));
  // no spec terms in what the page shows
  const shown = [...code.matchAll(/"([A-Z][^"]{12,})"|`([A-Z][^`]{12,})`/g)].map((m) => m[1] || m[2]);
  for (const w of shown) assert.ok(!/\b(principal|nonce|pending credit|Receivable|PENDING_)\b/.test(w), w);
});

// Claim signs on escrow.js's signScreen (M6): its wallet and draft in
// S.esc; the ticked transfers and a refused claim's place in S.held.
function claimState(o = {}) {
  return { path: "/claim", session: { admin: true }, now: () => NOW / 1000, escPreMs: 0, chain: { rule_version: 11, network_id: NET, currency: { symbol: "$fake6529" } },
    esc: { wallet: mmWallet(), account: ME, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, at: "/claim" }, ...o };
}
// the node's fee: maxWork at least the header's (signScreen bounds the draft's by the pre-draft's)
const FEE = { maxFee: "500000000000000", worst: "400000000000000", maxWork: "61500" };
const draftOf = (b) => { const t = claimTyped(b.body); return [200, { data: { typedData: t, txId: C.eip712Digest(t), unsigned: "0x01", fee: FEE } }]; };

test("Claim: what waits for this wallet, soonest first, the fee from the claim, and only the ticked transfers drafted", async () => {
  const list = [waiting(1, S1, 2n * E, NOW + 9 * DAY, NOW - 21 * DAY), waiting(2, S2, 3n * E, NOW + 2 * DAY), waiting(3, S1, E, NOW + 5 * DAY)];
  serve({
    [`/api/v1/chain/id/held/${ME}`]: () => [200, { data: facts({ address: ME, waitingForYou: list }) }],
    [`/api/v1/chain/id/identities/by-wallet/${S1}`]: () => [200, { data: { handle: "sample_one" } }],
    "/api/v1/chain/id/draft": draftOf,
    "/api/v1/chain/id/submit": () => [200, { data: { txId: P(200) } }],
  });
  const S = claimState();
  const A = actions();
  H.claimPage(S, A);
  await settle();
  H.claimPage(S, A);
  await settle();
  let v = H.claimPage(S, A);
  await settle();
  v = H.claimPage(S, A);
  const words = textOf(v.main);
  assert.match(words, /Claim transfers\./);
  // soonest to go back first, each with its sender, by name where the chain has one
  const rows = all(v.main, "[data-pending]").map((r) => r.getAttribute("data-pending"));
  assert.deepEqual(rows, [P(2), P(3), P(1)]);
  assert.match(words, /2\.00 \$fake6529 from @sample_one ?, sent /); // scrub-check: allow(at-handle)
  assert.match(words, /3\.00 \$fake6529 from 0x2222…0002/);
  assert.match(words, /Claim by .+ or it goes back to the sender\./);
  assert.match(words, /Fee: about 0\.00040 \$fake6529, at most 0\.00050, taken from what you claim\./);
  assert.match(words, /3 transfers, 6\.00 \$fake6529\. About 6\.00 \$fake6529 arrives in this wallet after the fee\./);
  assert.match(words, /The money goes to this wallet\. If it's one of an identity's wallets, the identity's balance includes it\./);
  // the check table (M3): each pending ID the wallet shows, ascending as the body has them
  const tbody = all(all(all(v.main, "table.idchecktab")[0], "tbody")[0], "tr").map((r) => `${textOf(all(r, "td")[0])} | ${textOf(all(r, "td")[1])}`);
  assert.equal(tbody[0], "pendingIds | the 3 transfers you ticked, each below in the order the wallet lists them");
  const who = { [P(1)]: "2.00 $fake6529 from @sample_one", [P(2)]: "3.00 $fake6529 from 0x2222…0002", [P(3)]: "1.00 $fake6529 from @sample_one" }; // scrub-check: allow(at-handle)
  assert.deepEqual(tbody.slice(1, 4), [P(1), P(2), P(3)].sort().map((id) => `pendingIds ends ${id.slice(-8)} | ${who[id]}`));
  assert.match(tbody[4], /^maxFee 500000000000000 \| the most the fee can be/);
  // untick the 3.00: the claim is drafted without it
  const box = all(v.main, "[data-pending]").find((r) => r.getAttribute("data-pending") === P(2)).querySelectorAll("input")[0];
  box.listeners.change[0]({ target: box });
  for (let i = 0; i < 3; i++) { H.claimPage(S, A); await settle(); }
  v = H.claimPage(S, A);
  assert.match(textOf(v.main), /2 transfers, 3\.00 \$fake6529\./);
  const claimBtn = buttons(v).find((b) => /^Sign with MetaMask$/.test(textOf(b)));
  assert.ok(claimBtn && !claimBtn.disabled && claimBtn.getAttribute("disabled") === null, "Sign is on");
  claimBtn.click();
  await settle();
  const drafts = sent.filter(([p]) => p === "/api/v1/chain/id/draft").map(([, b]) => b);
  assert.deepEqual(drafts[drafts.length - 1], { opType: "PENDING_CLAIM", principal: null, signer: ME, body: { pendingIds: [P(1), P(3)] } });
  assert.equal(S.esc.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
  assert.equal(A.went, `/chain/tx/${P(200)}`);
  // what waits is read again on the way back
  assert.equal(S.held.ask[`h:${ME}`], undefined);
});

test("Claim: nothing waiting, the chain not holding transfers yet, and a node that didn't answer", async () => {
  serve({ [`/api/v1/chain/id/held/${ME}`]: () => [200, { data: facts({ address: ME, usedChain: true }) }] });
  let S = claimState();
  const A = actions();
  H.claimPage(S, A);
  await settle();
  let v = H.claimPage(S, A);
  assert.match(textOf(v.main), /Nothing is waiting for 0x7a3f…c91e\. This wallet has used the 6529 chain, so transfers to it arrive at once\./);
  S = claimState({ chain: { rule_version: 10, network_id: NET } });
  v = H.claimPage(S, A);
  assert.match(textOf(v.main), /The chain doesn't hold transfers yet, so nothing waits to be claimed\./);
  assert.equal(buttons(v).filter((b) => /Sign with/.test(textOf(b))).length, 0);
  serve({ [`/api/v1/chain/id/held/${ME}`]: () => [500, {}] });
  S = claimState();
  H.claimPage(S, A);
  await settle();
  v = H.claimPage(S, A);
  assert.match(textOf(v.main), /This validator didn't answer\. Try again in a minute\./);
});

// ---------------------------------------------------------------- signed again in the same place
test("a refusal's code, a draft's place, and whether a new draft takes it", () => {
  assert.equal(H.refusalCode({ data: { code: "0x290E", detail: 1, words: "x" } }), "0x290e");
  assert.equal(H.refusalCode({ data: { error: { message: "0x290E SIGNED_BEFORE_HOLD, detail 256" } } }), "0x290e");
  assert.equal(H.refusalCode({ data: { error: { message: "no code here" } } }), null);
  const typed = (nonce, lane = 0) => ({ message: { header: { nonce: String(nonce), nonceLane: lane } } });
  assert.deepEqual(H.placeOf(typed(7, 2)), { nonce: "7", lane: 2 });
  const G = {};
  const m = { from: ME, to: TO, amt: 2n * E };
  H.keepPlace(G, m, typed(7));
  assert.deepEqual(H.placeFor(G, m), { key: H.addressKey(m), amt: String(2n * E), nonce: "7", lane: 0 });
  assert.equal(H.placeFor(G, { ...m, amt: E }), null, "another amount is another transfer");
  assert.equal(H.placeFor(G, { ...m, to: S1 }), null, "another recipient too");
  assert.equal(H.samePlace(typed(7), H.placeFor(G, m)), true);
  assert.equal(H.samePlace(typed(8), H.placeFor(G, m)), false);
  assert.equal(H.samePlace(typed(7, 1), H.placeFor(G, m)), false);
  assert.equal(H.samePlace(typed(9), null), true, "nothing kept: any place");
  assert.deepEqual(H.placeFields(H.placeFor(G, m)), { nonce: "7", nonceLane: 0 });
  for (const w of [H.SIGN_AGAIN, H.LOST_PLACE]) assert.ok(!/\b(nonce|0x290e|lane)\b/i.test(w), w);
});

// Send's own draft (POST /api/v1/transfers/draft), at rule version 11, numbered `nonce`.
function ownDraft(nonce, at = NOW) {
  const t = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: "BalanceTransfer",
    types: { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }],
      BalanceTransfer: [{ name: "header", type: "TxHeader" }, { name: "body", type: "BalanceTransferBody" }],
      TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), BalanceTransferBody: C.TRANSFER_BODY.map(([name, type]) => ({ name, type })) },
    message: { header: { ruleVersion: 11, principal: Z, keyType: 1, keyId: C.addressWord(ME), authRef: Z, nonceLane: 0, nonce: String(nonce),
      notBefore: String(at - 60_000), expiresAt: String(at + 3_600_000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z,
      maxFee: "568000000000000", maxWork: "143200", tipPerRU: "0" },
    body: { assetId: ASSET, amount: (10n * E).toString(), recipientKind: 2, recipient: C.addressWord(TO), memo: Z } } };
  return { draft_id: `d-${nonce}`, typed_data: t, tx_id: C.eip712Digest(t), fee: { estimate: "284000000000000", most: "568000000000000" }, expires: at + 3_600_000, replaces: null };
}

test("Send: refused 0x290E, the same transfer signed again takes the refused one's place, never a new one", async () => {
  let nonce = 3, refuse = true;
  serve({
    [`/api/v1/chain/id/held/${TO}`]: () => [200, { data: facts({ usedChain: true }) }],
    [`/api/v1/chain/id/held/${ME}`]: () => [200, { data: facts({ address: ME }) }],
    [`/api/v1/address/${TO}`]: () => [200, { own: false, last_sent: NOW - DAY, signed: true }],
    "/api/v1/transfers/draft": () => [200, ownDraft(nonce)],
    "/api/v1/transfers": () => (refuse ? [409, { code: "0x290E", detail: 1, words: "Signed before the rule." }] : [200, { id: "0x" + "7a".repeat(32) }]),
  });
  const w = mmWallet();
  const S = { session: { admin: true, mode: "node", network: "devnet" }, now: () => NOW / 1000, chain: chainOf(), awards: { account: ME, kind: "address", role: "signer", spendable: (500n * E).toString(), vesting: "0" },
    send: { wallet: w, account: ME, phase: "idle", to: TO, amt: "10", addr: {}, msg: null, req: 0, mostSeen: null, checked: null } };
  const A = actions();
  const press = async () => {
    for (let i = 0; i < 3; i++) { SEND.sendPage(S, A, null); await settle(); }
    buttons(SEND.sendPage(S, A, null)).find((b) => /^Sign in MetaMask$/.test(textOf(b))).click();
    await settle();
  };
  await press();
  assert.equal(S.send.msg, H.SIGN_AGAIN);
  assert.equal(S.send.resign.nonce, "3");
  assert.equal(w.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
  // the node drafts it in a new place: refused before the wallet opens
  nonce = 4;
  await press();
  // with when the refused one can't go through any more: once the chain's blocks past its expiry are final
  assert.equal(S.send.msg, `${H.LOST_PLACE} Once the chain's blocks past ${(await import("../assets/lib.js")).here(Math.floor((NOW + 3_600_000) / 1000))} are final, usually about 10 minutes after it, the refused one can't go through any more, and it can be sent then.`);
  assert.equal(w.calls.filter((c) => c === "eth_signTypedData_v4").length, 1, "the wallet never opened");
  // in the refused one's place: signed and sent, and the place let go
  nonce = 3;
  refuse = false;
  await press();
  assert.equal(w.calls.filter((c) => c === "eth_signTypedData_v4").length, 2);
  assert.equal(A.went, `/awards/send/0x${"7a".repeat(32)}`);
  assert.equal(S.send.resign, null);
});

test("Claim: a transfer holding 0 is never offered, and a claim refused after signing is signed again in its place", async () => {
  assert.deepEqual(H.claimable([{ amount: "0" }, { amount: "5" }]).map((x) => x.amount), ["5"]);
  const list = [waiting(1, S1, 2n * E, NOW + 9 * DAY), waiting(2, S2, 0n, NOW + 2 * DAY)];
  let nonce = 5, refuse = true;
  serve({
    [`/api/v1/chain/id/held/${ME}`]: () => [200, { data: facts({ address: ME, waitingForYou: list }) }],
    "/api/v1/chain/id/draft": (b) => { const t = claimTyped(b.body); t.message.header.nonce = String(nonce); return [200, { data: { typedData: t, txId: C.eip712Digest(t), unsigned: "0x01", fee: FEE } }]; },
    "/api/v1/chain/id/submit": () => (refuse ? [422, { error: { code: "inadmissible", message: "0x2903 NOT_PENDING_RECIPIENT, detail 0" } }] : [200, { data: { txId: P(201) } }]),
  });
  const S = claimState();
  const A = actions();
  for (let i = 0; i < 4; i++) { H.claimPage(S, A); await settle(); }
  let v = H.claimPage(S, A);
  assert.deepEqual(all(v.main, "[data-pending]").map((r) => r.getAttribute("data-pending")), [P(1)], "the 0 isn't offered");
  const claimNow = async () => { for (let i = 0; i < 3; i++) { H.claimPage(S, A); await settle(); } buttons(H.claimPage(S, A)).find((b) => /^Sign with MetaMask$/.test(textOf(b))).click(); await settle(); };
  await claimNow();
  assert.match(S.esc.msg, /isn't waiting for this wallet any more\. Nothing was claimed\./);
  assert.deepEqual(S.held.claimPlace, { acct: ME, nonce: "5", lane: 0 });
  // the next draft asks for that place; one in another place never reaches the wallet
  nonce = 6;
  await claimNow();
  const asked = sent.filter(([p]) => p === "/api/v1/chain/id/draft").map(([, b]) => b).pop();
  assert.deepEqual([asked.nonce, asked.nonceLane], ["5", 0]);
  assert.match(S.esc.msg, /it is a new claim instead of one in place of the refused one, so both could go through\. Nothing was changed\./);
  assert.equal(S.esc.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
  nonce = 5;
  refuse = false;
  await claimNow();
  assert.equal(A.went, `/chain/tx/${P(201)}`);
  assert.equal(S.held.claimPlace, null);
});

test("a refusal of the place itself lets it go: another transaction took that number", () => {
  assert.equal(H.placeGone({ data: { code: "0x0301", detail: 0, words: "x" } }), true);
  assert.equal(H.placeGone({ data: { error: { message: "0x0381 NONCE_WINDOW, detail 0" } } }), true);
  assert.equal(H.placeGone({ data: { code: "0x290E" } }), false);
});

// ---------------------------------------------------------------- records
test("records: a held transfer's line, from the node's `held`, and a return of its own", async () => {
  const R = await import("../assets/records.js");
  assert.match(R.heldWords({ until: NOW + 30 * DAY, state: "waiting", at: null }), /^Waiting to be claimed until .+\.$/);
  assert.match(R.heldWords({ until: NOW + 30 * DAY, state: "claimed", at: NOW }), /^Claimed on .+\.$/);
  assert.match(R.heldWords({ until: NOW, state: "returned", at: NOW + DAY }), /^Not claimed in time, so it came back to the sender on .+\.$/);
  assert.equal(R.heldWords(null), null, "landed at once, or the node doesn't say");
  assert.equal(R.heldWords({ until: NOW, state: "later_state", at: null }), null);
  // a /transfers row carries it to its record
  const ctx = { unit: "$fake6529", mine: () => false, name: () => null };
  const row = { id: P(9), dir: "out", counterparty: TO, amount: (2n * E).toString(), fee: "4000000000000000", max_fee: "6000000000000000", state: "final", height: 9, time: NOW, held: { until: NOW + 30 * DAY, state: "waiting", at: null } };
  assert.match(R.transferRecord(row, ME, ctx).held, /^Waiting to be claimed until/);
  assert.equal(R.transferRecord({ ...row, held: null }, ME, ctx).held, null);
  // the return, which no transaction makes
  const back = R.returnRecord({ kind: "held_return", tx_id: P(9), amount: (2n * E).toString(), recipient: TO, at: NOW + DAY, height: 40 }, ctx);
  assert.equal(R.sentence(back, ctx), "2.00 $fake6529 came back: 0x91c2…4b2e didn't claim it in time.");
  assert.equal(back.tx, P(9));
});

test("records: where the node doesn't know whether a transfer waited for a claim, it says so", async () => {
  const R = await import("../assets/records.js");
  const ctx = { unit: "$fake6529", mine: () => false, name: () => null };
  const row = { id: P(9), dir: "out", counterparty: TO, amount: (2n * E).toString(), fee: "4000000000000000", max_fee: "6000000000000000", state: "final", height: 9, time: NOW, held: null, held_unknown: true };
  assert.equal(R.transferRecord(row, ME, ctx).held, R.HELD_UNKNOWN);
  assert.equal(R.HELD_UNKNOWN, "This validator doesn't know whether it waited for a claim.");
  assert.equal(R.transferRecord({ ...row, held_unknown: false }, ME, ctx).held, null);
});

// The kept place after a 0x290E refusal, when a new draft comes on another
// number (SHOULD 3): by the refused transfer's own row and the
// chain's finality. Kept while it can still land, whatever took the
// number; let go once the node says no block holds it and the chain's final
// blocks reach past its expiry; its page when a block holds it.
const L = await import("../assets/lib.js");
const UNTIL = NOW + 3_600_000;
const LOST_WORDS = `${H.LOST_PLACE} Once the chain's blocks past ${L.here(Math.floor(UNTIL / 1000))} are final, usually about 10 minutes after it, the refused one can't go through any more, and it can be sent then.`;
function placeRig() {
  const R = { nonce: 3, refuse: true, tx: null };
  serve({
    [`/api/v1/chain/id/held/${TO}`]: () => [200, { data: facts({ usedChain: true }) }],
    [`/api/v1/chain/id/held/${ME}`]: () => [200, { data: facts({ address: ME }) }],
    [`/api/v1/address/${TO}`]: () => [200, { own: false, last_sent: NOW - DAY, signed: true }],
    // the refused transfer's own row: none (404), the node failing (503), or its state
    "/api/v1/chain/tx/": () => (R.tx === null ? [404, {}] : R.tx === "err" ? [503, {}] : [200, { id: R.refusedId, kind: "transfer", state: R.tx, block: { height: 98, final: !!R.blockFinal }, ...(R.result ? { result: R.result } : {}) }]),
    "/api/v1/transfers/draft": () => [200, ownDraft(R.nonce)],
    "/api/v1/transfers": () => (R.refuse ? [409, { code: "0x290E", detail: 1, words: "Signed before the rule." }] : [200, { id: "0x" + "7a".repeat(32) }]),
  });
  R.w = mmWallet();
  R.S = { session: { admin: true, mode: "node", network: "devnet" }, now: () => NOW / 1000, chain: chainOf({ final_after_ms: 600_000, finalized: { height: 90, slot: 90, time: NOW - 600_000, root: "0x00", epoch: 2 } }),
    awards: { account: ME, kind: "address", role: "signer", spendable: (500n * E).toString(), vesting: "0" },
    send: { wallet: R.w, account: ME, phase: "idle", to: TO, amt: "10", addr: {}, msg: null, req: 0, mostSeen: null, checked: null } };
  R.A = { went: null, flashed: null, rerender() {}, go(p) { R.A.went = p; }, flash(x) { R.A.flashed = x; } };
  R.press = async () => {
    for (let i = 0; i < 3; i++) { SEND.sendPage(R.S, R.A, null); await settle(); }
    buttons(SEND.sendPage(R.S, R.A, null)).find((b) => /^Sign in MetaMask$/.test(textOf(b))).click();
    await settle();
  };
  R.signed = () => R.w.calls.filter((c) => c === "eth_signTypedData_v4").length;
  // refused 0x290E at number 3, then the node drafts it on number 4
  R.refuseFirst = async () => { await R.press(); R.refusedId = R.S.send.resign.tx; R.nonce = 4; R.refuse = false; };
  return R;
}

test("Send: a kept place is kept until the chain's final blocks reach past the refused one's expiry, whatever took its number; then let go", async () => {
  const R = placeRig();
  await R.press();
  assert.deepEqual([R.S.send.resign.nonce, R.S.send.resign.until, R.S.send.resign.tx], ["3", UNTIL, ownDraft(3).tx_id.toLowerCase()]);
  R.refusedId = R.S.send.resign.tx;
  R.nonce = 4;
  R.refuse = false;
  // no block holds it (404), the final blocks not past its expiry: kept, and the page says until when
  await R.press();
  assert.equal(R.S.send.msg, LOST_WORDS);
  assert.equal(R.signed(), 1);
  // final a millisecond short of its expiry: still kept
  R.S.chain.finalized.time = UNTIL - 1;
  await R.press();
  assert.equal(R.signed(), 1);
  assert.equal(R.S.send.resign.nonce, "3");
  // final at its expiry: it can never land, the place goes, the new draft is signed
  R.S.chain.finalized.time = UNTIL;
  await R.press();
  assert.equal(R.signed(), 2, "signed on the new number");
  assert.equal(R.A.went, `/awards/send/0x${"7a".repeat(32)}`);
  assert.equal(R.S.send.resign, null);
});

test("Send: when this validator can't say what became of the refused transfer, the place is kept, even past finality", async () => {
  const R = placeRig();
  await R.refuseFirst();
  R.tx = "err";
  R.S.chain.finalized.time = UNTIL + DAY;
  await R.press();
  assert.equal(R.S.send.msg, "This validator couldn't check your earlier transfer, so nothing was sent. Try again in a minute.");
  assert.equal(R.signed(), 1);
  assert.equal(R.S.send.resign.nonce, "3");
});

test("Send: the refused transfer final after all: it went through, its page, the form cleared, nothing new signed", async () => {
  const R = placeRig();
  await R.refuseFirst();
  R.tx = "final";
  await R.press();
  assert.equal(R.signed(), 1, "nothing new signed");
  assert.equal(R.A.went, `/chain/tx/${R.refusedId}`);
  assert.equal(R.A.flashed, "The transfer you signed before went through after all, so nothing new was signed.");
  assert.deepEqual([R.S.send.amt, R.S.send.resign], ["", null]);
});

test("Send: the refused transfer failed in a final block: said so, its number let go, the amount kept, and signed again on request", async () => {
  const R = placeRig();
  await R.refuseFirst();
  R.tx = "failed";
  R.blockFinal = true;
  await R.press();
  assert.equal(R.S.send.msg, "Your earlier transfer failed in its block: only its fee was paid, nothing moved. Sign again to send it.");
  assert.equal(R.signed(), 1, "nothing signed yet");
  assert.deepEqual([R.S.send.amt, R.S.send.resign], ["10", null]);
  await R.press();
  assert.equal(R.signed(), 2, "signed again on the new number");
});

test("Send: the refused transfer failed in a block that isn't final yet: the place kept until it is, and the page says when", async () => {
  const R = placeRig();
  await R.refuseFirst();
  R.tx = "failed";
  R.blockFinal = false;
  await R.press();
  assert.equal(R.S.send.msg, "Your earlier transfer failed in its block: only its fee was paid, nothing moved. You can send it again once that block is final, in about 10 minutes.");
  assert.equal(R.signed(), 1);
  assert.equal(R.S.send.resign.nonce, "3", "kept: the block can still leave the chain");
  assert.equal(R.S.send.amt, "10");
});

test("Send: with the chain's final blocks behind, the kept place says so instead of the usual minutes", async () => {
  const R = placeRig();
  await R.refuseFirst();
  R.S.chain.head = { height: 5000, slot: 5000, time: NOW };
  R.S.chain.finalized.time = NOW - 4 * 600_000;
  await R.press();
  assert.equal(R.S.send.msg, `${H.LOST_PLACE} Once the chain's blocks past ${L.here(Math.floor(UNTIL / 1000))} are final, the refused one can't go through any more, and it can be sent then. The chain's final blocks are behind right now, so that may take longer than usual.`);
  // final blocks back within their usual time: the usual minutes again
  R.S.chain.finalized.time = NOW - 600_000;
  await R.press();
  assert.equal(R.S.send.msg, LOST_WORDS);
});

test("Send: the refused transfer in a block, not final yet: its page and when it becomes final, the place kept", async () => {
  const R = placeRig();
  await R.refuseFirst();
  R.tx = "in_block";
  R.result = { ok: true };
  await R.press();
  assert.equal(R.signed(), 1);
  assert.equal(R.A.went, `/chain/tx/${R.refusedId}`);
  assert.equal(R.A.flashed, "The transfer you signed before went through after all, so nothing new was signed. Final in a few minutes.");
  // its result not recorded: only that it is in a block
  R.result = null;
  await R.press();
  assert.equal(R.A.flashed, "Your earlier transfer is in a block, so nothing new was signed. Final in a few minutes.");
  assert.equal(R.S.send.resign.nonce, "3", "kept until it is final");
  assert.equal(R.S.send.amt, "10");
});

test("Send: the refused transfer's fate, by its own row and the chain's finality alone", async () => {
  const place = { key: "k", amt: "1", nonce: "3", lane: 0, tx: P(5), until: UNTIL };
  const chainAt = (fin) => ({ chain: { finalized: fin == null ? null : { time: fin } } });
  const reads = (status, tx) => { globalThis.fetch = async () => ({ ok: status < 400, status, json: async () => tx || {} }); };
  reads(200, { id: P(5), state: "final", block: { height: 9 } });
  assert.equal((await SEND.placeFate(chainAt(NOW), place)).fate, "final");
  reads(200, { id: P(5), state: "failed", block: { height: 9, final: true } });
  assert.equal((await SEND.placeFate(chainAt(NOW), place)).fate, "failed");
  reads(200, { id: P(5), state: "failed", block: { height: 9, final: false } });
  assert.equal((await SEND.placeFate(chainAt(UNTIL + DAY), place)).fate, "failed_pending", "a block that isn't final can still leave the chain");
  reads(200, { id: P(5), state: "in_block", block: { height: 9 } });
  assert.equal((await SEND.placeFate(chainAt(NOW), place)).fate, "in_block");
  // not in a block: kept until the final blocks reach its expiry
  reads(200, { id: P(5), state: "waiting_for_block", block: { height: 9 } });
  assert.equal((await SEND.placeFate(chainAt(UNTIL - 1), place)).fate, "kept");
  assert.equal((await SEND.placeFate(chainAt(UNTIL), place)).fate, "gone");
  reads(404);
  assert.equal((await SEND.placeFate(chainAt(UNTIL), place)).fate, "gone");
  assert.equal((await SEND.placeFate(chainAt(null), place)).fate, "kept", "nothing final yet");
  // the node failing, or not answering: kept, whatever the clock or finality
  reads(503);
  assert.deepEqual(await SEND.placeFate(chainAt(UNTIL + DAY), place), { fate: "kept", error: true });
  globalThis.fetch = async () => { throw new Error("down"); };
  assert.deepEqual(await SEND.placeFate(chainAt(UNTIL + DAY), place), { fate: "kept", error: true });
  // the finality point read before the node is asked: one that moves while the read is out doesn't count
  const S1 = chainAt(UNTIL - 1);
  globalThis.fetch = async () => { S1.chain.finalized.time = UNTIL + DAY; return { ok: false, status: 404, json: async () => ({}) }; };
  assert.equal((await SEND.placeFate(S1, place)).fate, "kept");
  // a place kept without the refused one's ID is never let go this way
  assert.equal((await SEND.placeFate(chainAt(UNTIL + DAY), { ...place, tx: undefined })).fate, "kept");
});
