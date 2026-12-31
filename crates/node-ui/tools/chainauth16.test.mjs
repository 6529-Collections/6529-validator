// rc.16, the chain authorization (assets/chainauth.js), fed the node's
// answers in API-SAMPLES.md's own shapes (sections 8,
// 9 and 10): the wallet's sentence word for word, each wallet for its own
// TDH, the draft checked before any wallet sees it (the keys exactly the
// chain's plus this computer's), and the days the key joins and first earns.
//
//   node --test crates/node-ui/tools/chainauth16.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const Q = await import("../assets/chainauth.js");
// The signing flow, kept for the release after rc.16 (rc.16 itself offers
// none: its own tests are at the end, with signing off).
Q.setChainSigning(true);
const C = await import("../assets/chain.js");

const NET = "0x" + "4e".repeat(32);
const SALT = "0x" + "ab".repeat(32);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const OTHER = "0x51aa00000000000000000000000000000000e2c0";
const PUB = "0x" + "9f".repeat(44) + "9f3a2c71";
const PUB2 = "0x" + "11".repeat(44) + "1c07e9b4";
const Z = "0x" + "0".repeat(64);
const D0 = 20777; // Fri 20 Nov 2026
const settle = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };

// GET /chain/authorization?wallet= (section 8), in the sample's shape
const info = (o = {}) => ({ wallet: ME, state: "none", auth_version: 0, tdh: { day: 20779, date: "2026-11-22", wallet_tdh: o.tdh ?? "1843211", counted: o.counted ?? o.tdh ?? "1843211" }, other_wallets: [{ wallet: OTHER, wallet_tdh: "402118", state: "none" }], keys: o.keys || [], joins_day: D0 + 1, full_weight_day: D0 + 2, first_spendable_day: D0 + 3, cut_time: null });
function wallet(sign = () => "0x" + "cd".repeat(65)) {
  const w = { calls: [] };
  w.provider = { request: async ({ method }) => { w.calls.push(method); if (method === "eth_requestAccounts") return [ME]; return sign(); } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
function state(o = {}) {
  return {
    session: { admin: true, mode: "node", network: "devnet" },
    status: { keys: [{ key: { pubkey: PUB, label: "Mac mini" } }] },
    setup: { os: "macos", device: "Mac mini" },
    chain: { state: o.chainState || "live", start_day: "start" in o ? o.start : D0, network_id: "net" in o ? o.net : NET, registry_domain: SALT, currency: { symbol: "$fake6529" }, finalized: { tdh_day: D0 } },
    cauth: { wallet: o.wallet || wallet(), account: ME, phase: "idle", msg: null, req: 0, done: null, draftKeys: null, info: info(o) },
  };
}
const actions = () => ({ rerender() {}, go() {}, flash() {} });
const text = (S) => textOf(Q.chainAuthPage(S, actions()).main);
// POST /chain/authorization/draft (section 9), in the sample's shape
function draft(change = (x) => x) {
  const t = { domain: { name: "6529 Validator", version: "1", salt: SALT }, primaryType: "ValidatorAuthorization",
    types: { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], ValidatorAuthorization: C.AUTH_TYPE.map(([name, type]) => ({ name, type })), ValidatorKey: [{ name: "pubkey", type: "bytes" }, { name: "share", type: "uint16" }], CapabilityGrantBody: C.GRANT_BODY.map(([name, type]) => ({ name, type })), BudgetLimit: C.BUDGET_LIMIT.map(([name, type]) => ({ name, type })), Scope: C.SCOPE.map(([name, type]) => ({ name, type })) },
    message: { purpose: C.AUTH_PURPOSE, wallet: ME, authVersion: String(Date.now()), refBlockNumber: "21000000", refBlockHash: "0x" + "cd".repeat(32), keys: [{ pubkey: PUB, share: 10000 }], networkId: NET, principal: Z, machineGroup: Z, limitedKey: [] } };
  change(t);
  return { draft_id: "a-01JC9T2M", typed_data: t, auth_version: Date.now(), keys: [{ code: "9f3a2c71", name: "Mac mini", share: 10000, new: true }], expires: Date.now() + 3600000 };
}
let sent = [];
let reply = {};
globalThis.fetch = async (path, o = {}) => {
  sent.push([path, o.body ? JSON.parse(o.body) : null]);
  const r = reply[path];
  const [status, body] = r ? r() : [404, {}];
  return { ok: status < 400, status, json: async () => body };
};
const press = (S, re) => [...all(Q.chainAuthPage(S, actions()).main, "button")].find((b) => re.test(textOf(b))).click();

test("ready: the wallet's sentence word for word, and the account's whole TDH from the node's answer", () => {
  const t = text(state());
  assert.match(t, /Authorize your key for the chain\./);
  assert.match(t, /One more signature lets your key vote on the 6529 chain and earn awards\. No gas, and it moves nothing\./);
  assert.ok(t.includes(C.AUTH_PURPOSE), "the sentence the wallet shows");
  assert.match(t, /Your wallet shows this sentence/);
  assert.match(t, /This wallet counts for 1,843,211 TDH ?, your identity's whole TDH\. Your identity's awards are paid to this wallet\./);
  // identity weight (spec 8.1 "The weight is the identity's"): the
  // account's TDH the node counts, never the wallet's own
  const hot = state({ tdh: "0", counted: "2245329" });
  assert.match(text(hot), /This wallet counts for 2,245,329 TDH ?, your identity's whole TDH\./, "a wallet with none of its own signs for its identity");
  assert.match(text(hot), /Sign in MetaMask/);
  // the account's other wallets need not sign: one seat per identity
  assert.match(t, /Your other wallet ?Your identity's other wallet doesn't need to sign\. The chain counts all its TDH through one wallet\./);
  assert.doesNotMatch(t, /402,118|To count it too|its part of/);
  assert.match(t, /The pubkey ends in these characters\..*9f3a2c71.*Mac mini, this computer/);
  assert.match(t, /At the top, MetaMask shows who asked\. It starts with 127\.0\.0\.1 ?, this computer\. If it doesn't, press Reject\./);
  assert.match(t, /Why a second signature/);
  assert.match(t, /Why a second signature .*“This account” is your identity, or this wallet alone if it's in no identity\./);
});

test("a key the chain names already counts in the heading and the card", () => {
  const t = text(state({ keys: [{ code: "1c07e9b4", name: null, share: 10000, status: "named" }] }));
  assert.match(t, /Authorize your 2 keys for the chain\./);
  assert.match(t, /Each pubkey ends in one of these\..*1c07e9b4.*another computer/);
});

test("a wallet whose account has no TDH can't authorize", () => {
  const t = text(state({ tdh: "0", counted: "0" }));
  assert.match(t, /Use a wallet of an identity with TDH\./);
  assert.match(t, /No TDH counts for wallet 0x\S+ ?, so it can't authorize\./);
  assert.match(t, /No TDH counts for this wallet\. Connect a wallet of an identity with TDH\./);
  assert.doesNotMatch(t, /wallet's identity holds|identity, and it has none/);
  assert.match(t, /The chain counts the TDH of a wallet's whole identity, or of the wallet alone if it's in none\./);
  assert.match(t, /switch to a wallet of an identity with TDH, then connect again\./);
});

test("a draft with another sentence, or an extra key, never reaches the wallet", async () => {
  for (const [name, change] of [["the old sentence", (t) => { t.message.purpose = "These keys may sign daily TDH roots, blocks and block votes for this account on the 6529 Network. They cannot move NFTs or funds."; }],
    ["an extra key", (t) => { t.message.keys.push({ pubkey: "0x" + "22".repeat(48), share: 10000 }); }]]) {
    reply = { "/api/v1/chain/authorization/draft": () => [200, draft(change)] };
    const w = wallet();
    const S = state({ wallet: w });
    press(S, /Sign in MetaMask/);
    await settle();
    assert.deepEqual(w.calls, [], name);
    assert.match(S.cauth.msg, /prepared a different authorization from the one this page shows, so it never reached MetaMask/, name);
  }
});

test("a named key with its full pubkey (sections 8 and 9): a stand-in with the same code never reaches the wallet", async () => {
  const SAME = "0x" + "66".repeat(44) + "1c07e9b4"; // PUB2's code, another key
  const named = [{ code: "1c07e9b4", name: "Office PC", share: 10000, status: "named", pubkey: PUB2 }];
  // the draft swaps the named key for one that ends the same way
  reply = { "/api/v1/chain/authorization/draft": () => [200, draft((t) => { t.message.keys.push({ pubkey: SAME, share: 10000 }); })] };
  const w = wallet();
  const S = state({ wallet: w, keys: named });
  press(S, /Sign in MetaMask/);
  await settle();
  assert.deepEqual(w.calls, []);
  assert.match(S.cauth.msg, /it drops key 1c07e9b4/);
  // the real one passes, and the card names it from the draft's list by its full key
  let release;
  reply = { "/api/v1/chain/authorization/draft": () => { const d = draft((t) => { t.message.keys.push({ pubkey: PUB2, share: 10000 }); }); d.keys.push({ code: "1c07e9b4", name: "Office PC", share: 10000, new: false, pubkey: PUB2 }); return [200, d]; } };
  const w2 = wallet(() => new Promise((r) => { release = r; }));
  const S2 = state({ wallet: w2, keys: named });
  press(S2, /Sign in MetaMask/);
  await settle();
  assert.deepEqual(w2.calls, ["eth_signTypedData_v4"]);
  assert.deepEqual(S2.cauth.draftKeys.map((k) => k.name), ["Mac mini", "Office PC"]);
  release("0x" + "cd".repeat(65));
});

test("the card shows the draft's own keys while the wallet is open", async () => {
  let release;
  reply = { "/api/v1/chain/authorization/draft": () => [200, draft((t) => { t.message.keys.push({ pubkey: PUB2, share: 10000 }); })] };
  const w = wallet(() => new Promise((r) => { release = r; }));
  const S = state({ wallet: w, keys: [{ code: "1c07e9b4", name: null, share: 10000, status: "named" }] });
  press(S, /Sign in MetaMask/);
  await settle();
  assert.equal(S.cauth.phase, "signing");
  assert.deepEqual(S.cauth.draftKeys.map((k) => k.code), ["9f3a2c71", "1c07e9b4"]);
  assert.match(text(S), /9f3a2c71.*1c07e9b4/);
  release("0x" + "cd".repeat(65));
});

test("signed before the chain starts: when the key joins and first earns", async () => {
  sent = [];
  reply = { "/api/v1/chain/authorization/draft": () => [200, draft()], "/api/v1/chain/authorization": () => [200, { id: "0x5e", state: "sent" }] };
  const w = wallet();
  const S = state({ wallet: w, chainState: "before_start" });
  press(S, /Sign in MetaMask/);
  await settle();
  assert.deepEqual(w.calls, ["eth_signTypedData_v4"]);
  assert.deepEqual(sent.find(([p]) => p === "/api/v1/chain/authorization")[1], { draft_id: "a-01JC9T2M", signature: "0x" + "cd".repeat(65) });
  const t = text(S);
  assert.match(t, /Your key joins the chain Sat 21 Nov\./);
  assert.match(t, /It earns from that day\. Your first \$fake6529 is available Mon 23 Nov after 00:04 UTC\./);
  assert.match(t, /Nothing to do\. This computer keeps your signature and sends it when the chain starts\./);
  assert.doesNotMatch(t, /Authorize your other wallet/, "signing another wallet adds no TDH");
});

test("no Sign until the node says which keys the chain names, and it says why", async () => {
  const S = state();
  S.cauth.info = null; // GET /chain/authorization failed
  const t = text(S);
  assert.ok(!/Sign in MetaMask/.test(t), "no Sign");
  assert.match(t, /This validator couldn't read this wallet's keys on the chain\./);
  assert.match(t, /Signing waits until it can, so this authorization can't drop a key your other computers use\./);
  // an answer without its keys or the wallet's TDH is no answer: an unknown field is null
  for (const [name, change] of [["keys null", (i) => { i.keys = null; }], ["keys missing", (i) => { delete i.keys; }], ["tdh missing", (i) => { delete i.tdh; }], ["tdh null", (i) => { i.tdh = null; }]]) {
    const w = wallet();
    const S2 = state({ wallet: w });
    change(S2.cauth.info);
    const t2 = text(S2);
    assert.ok(!/Sign in MetaMask/.test(t2), `${name}: no Sign`);
    assert.match(t2, /couldn't read this wallet's keys on the chain/, name);
  }
  // Try again while the node still can't answer: no guess at the cause
  reply = {};
  press(S, /Try again/);
  await settle();
  assert.equal(S.cauth.msg, "It still couldn't. Try again in a minute.");
  // Try again reads it, and Sign comes back
  reply = { "/api/v1/chain/authorization?wallet=0x7a3f00000000000000000000000000000000c91e": () => [200, info()] };
  press(S, /Try again/);
  await settle();
  assert.match(text(S), /Sign in MetaMask/);
});

test("a draft this page can't read never reaches the wallet, and leaves Sign there", async () => {
  for (const [name, body] of [["null", null], ["no typed data", { draft_id: "a-1" }], ["no keys", { draft_id: "a-1", typed_data: { message: {} } }]]) {
    reply = { "/api/v1/chain/authorization/draft": () => [200, body] };
    const w = wallet();
    const S = state({ wallet: w });
    press(S, /Sign in MetaMask/);
    await settle();
    assert.deepEqual(w.calls, [], name);
    assert.equal(S.cauth.phase, "idle", name);
    assert.match(S.cauth.msg, /sent back an authorization this page can't read, so it never reached MetaMask\. Nothing was signed\./, name);
  }
});

test("a validator that doesn't answer in time (503), before and after the wallet signs", async () => {
  reply = { "/api/v1/chain/authorization/draft": () => [503, { error: "busy" }] };
  const w = wallet();
  const S = state({ wallet: w });
  press(S, /Sign in MetaMask/);
  await settle();
  assert.deepEqual(w.calls, []);
  assert.equal(S.cauth.msg, "This validator didn't answer in time. Nothing was signed. Try again in a minute.");
  reply = { "/api/v1/chain/authorization/draft": () => [200, draft()], "/api/v1/chain/authorization": () => [503, { error: "busy" }] };
  const S2 = state();
  press(S2, /Sign in MetaMask/);
  await settle();
  assert.equal(S2.cauth.msg, "This validator didn't answer in time, and this page can't tell whether your signature went out. Signing again is safe.");
});

test("the node's refusal in its own words, and a body without words", async () => {
  const DAY = "This account took an authorization today already. The chain takes one a day, so sign this one again after 00:00 UTC.";
  reply = { "/api/v1/chain/authorization/draft": () => [200, draft()], "/api/v1/chain/authorization": () => [409, { code: "0x2C15", detail: 3, words: DAY }] };
  const S = state();
  press(S, /Sign in MetaMask/);
  await settle();
  assert.equal(S.cauth.msg, DAY);
  // a node before words.rs: a code and no words
  reply = { "/api/v1/chain/authorization/draft": () => [200, draft()], "/api/v1/chain/authorization": () => [409, { code: "0x2C15", detail: 3 }] };
  const S2 = state();
  press(S2, /Sign in MetaMask/);
  await settle();
  assert.equal(S2.cauth.msg, "The chain refused this authorization. Nothing changed. This validator's log has the reason.");
});

// ---------------------------------------------------------------- the first roster, no genesis, and the status (rc.16)
const CUT = D0 * 86400000 - 2 * 3600000; // Thu 19 Nov, 22:00 UTC

test("before the cut: sign before it and the key validates from the first day; after signing, collected", async () => {
  const realNow = Date.now;
  Date.now = () => CUT - 86400000; // Wed 18 Nov, 22:00
  try {
    sent = [];
    const S = state({ chainState: "before_start" });
    S.cauth.info.cut_time = CUT;
    const t = text(S);
    assert.match(t, /Sign before Thu 19 Nov, 22:00 UTC and your key validates from the chain's first day, Fri 20 Nov\./);
    assert.match(t, /No fee, so a wallet with no \$fake6529 can join\./);
    const collected = { ...info(), state: "collected", auth_version: Date.now(), joins_day: D0, full_weight_day: D0, first_spendable_day: D0 + 2, cut_time: CUT, keys: [{ code: "9f3a2c71", pubkey: PUB, name: "Mac mini", share: 10000, status: "named" }] };
    reply = { "/api/v1/chain/authorization/draft": () => [200, draft()], "/api/v1/chain/authorization": () => [200, { id: "0x5e", state: "collected" }], [`/api/v1/chain/authorization?wallet=${ME}`]: () => [200, collected] };
    press(S, /Sign in MetaMask/);
    await settle();
    const d = text(S);
    assert.match(d, /From the first day/);
    assert.match(d, /Your key validates from the chain's first day\./);
    assert.match(d, /It earns from Fri 20 Nov\. Your first \$fake6529 is available Sun 22 Nov after 00:04 UTC\./);
    assert.match(d, /Set for the first day/);
    assert.ok(!/sends it when the chain starts/.test(d), "nothing left to send");
    // after the cut, before the start: it joins the day after
    const late = state({ chainState: "before_start" });
    late.cauth.info.cut_time = CUT - 2 * 86400000;
    assert.match(text(late), /The chain starts Fri 20 Nov\. Sign now and your key joins on Sat 21 Nov\./, "the node's day");
    late.cauth.info.joins_day = null;
    assert.match(text(late), /Sign now and your key joins the day after it starts\./);
  } finally { Date.now = realNow; }
});

test("no chain announced: signing isn't open, nothing to sign, and no day named", () => {
  const S = state({ chainState: "before_start", start: null, net: null });
  S.cauth.info = { ...info(), joins_day: null, full_weight_day: null, first_spendable_day: null };
  const t = text(S);
  assert.match(t, /Signing for the chain isn't open yet\./);
  assert.match(t, /It opens when a release announces the 6529 chain\. This page then shows the day it starts\./);
  assert.match(t, /Nothing to do\./);
  assert.ok(!/Sign in|Wallets in this browser|No wallet in this browser/.test(t), "nothing to sign");
  assert.ok(!/(Mon|Tue|Wed|Thu|Fri|Sat|Sun) \d+ (Nov|Dec|Jan)/.test(t), "no day");
  const card = textOf(Q.chainKeysCard({ chain: { state: "before_start", start_day: null, network_id: null }, chainAuth: null }));
  assert.match(card, /Signing for the chain opens when a release announces it\./);
  assert.ok(!/Authorize/.test(card), "no link to sign");
});

test("German voting status agrees with the number of named keys", async () => {
  const { useLanguage } = await import("../assets/language.js");
  const { readFileSync } = await import("node:fs");
  const read = (path) => JSON.parse(readFileSync(new URL(".." + path, import.meta.url), "utf8"));
  try {
    await useLanguage("de-DE", [], read);
    const S = state({ chainState: "live" });
    S.cauth.wallet = null;
    const keys = [{ code: "9f3a2c71", pubkey: PUB, name: "Mac mini", share: 10000, status: "named" }];
    S.chainAuth = { ...info(), state: "in_roster", auth_version: 1795300000000, keys, joins_day: D0 + 1, height: 1440 };
    assert.match(text(S), /Dein Schlüssel stimmt auf der Chain ab\./);
    keys[0].share = 5000;
    keys.push({ code: "1c07e9b4", pubkey: PUB2, name: "Laptop", share: 5000, status: "named" });
    assert.match(text(S), /Deine Schlüssel stimmen auf der Chain ab\./);
  } finally {
    await useLanguage("en-US", [], read);
  }
});

test("after a reload: the node's own view, in each state, with the way on", () => {
  const view = (o) => ({ ...info(), auth_version: 1795300000000, keys: [{ code: "9f3a2c71", pubkey: PUB, name: "Mac mini", share: 10000, status: "named" }], id: "0x5e", height: null, left_day: null, ...o });
  const show = (o, chainState = "live") => { const S = state({ chainState }); S.cauth.wallet = null; S.chainAuth = view(o); return text(S); };
  const sent1 = show({ state: "sent", joins_day: null, first_spendable_day: null });
  assert.match(sent1, /Your signature is waiting for a block\..*A block usually takes it within a minute\. This computer sends it again every hour until one does\./);
  assert.match(sent1, /Voting and earning ?Once it's in a block/);
  const inBlock = show({ state: "in_block", height: 59170, joins_day: D0 + 21, first_spendable_day: D0 + 23 });
  assert.match(inBlock, /Authorized for the chain\..*The recorded join date is Fri 11 Dec\./);
  assert.doesNotMatch(inBlock, /earns? from that day|Your first .* is available|Validating from/);
  const unknownDay = show({ state: "in_block", height: 59170, joins_day: null, first_spendable_day: null });
  assert.match(unknownDay, /Authorized for the chain\..*No start date is shown\./);
  assert.doesNotMatch(unknownDay, /from that day|Your first .* is available|Validating from/);
  assert.match(inBlock, /In a block ?Block 59,170/);
  const on = show({ state: "in_roster", height: 1440, joins_day: D0 + 1 });
  assert.match(on, /Your key votes on the chain\..*It has been validating since Sat 21 Nov, earning \$fake6529 each day\./);
  // Account, by the tab's own name (the design review, 15 Nov 2026)
  assert.match(on, /Back to Keys/);
  assert.match(on, /\bBalance\b/);
  assert.doesNotMatch(on, /See your awards/);
  // "roster" is the chain's word, not the holder's (14 Nov 2026)
  for (const st of ["collected", "sent", "in_block", "in_roster", "left_roster", "left", "superseded"]) assert.doesNotMatch(show({ state: st, joins_day: D0 + 1, left_day: D0 + 14 }), /roster/i, st);
  const off = show({ state: "left_roster", joins_day: D0 + 1, left_day: D0 + 14 });
  assert.match(off, /Your key isn't validating\..*It left on Fri 4 Dec\. It rejoins by itself once it's up to date\./);
  assert.ok(!/Authorize again/.test(off), "a lapse rejoins by itself");
  assert.match(off, /Nothing to do\./, "a lapse needs nothing from the holder");
  // with the node's roster run for its account: its last vote too
  const R = state();
  R.cauth.wallet = null;
  R.chainAuth = view({ state: "left_roster", joins_day: D0 + 1, left_day: D0 + 14 });
  R.awards = { account: ME, roster: { on: false, since_day: null, last_vote_day: D0 + 6, left_day: D0 + 14 } };
  assert.match(text(R), /It left on Fri 4 Dec, after its last vote on Thu 26 Nov\. It rejoins by itself once it's up to date\./);
  // superseded by one that names this computer's key: nothing to sign
  const sup = show({ state: "superseded" });
  assert.match(sup, /A newer authorization took its place\./);
  assert.match(sup, /This wallet signed a newer authorization, and the chain took that one\. It names this computer's key\./);
  assert.match(sup, /Nothing to do\./);
  assert.ok(!/Authorize again/.test(sup), "no signature it doesn't need");
  // by one that doesn't: authorize again to add it
  const sup2 = show({ state: "superseded", keys: [{ code: "1c07e9b4", pubkey: PUB2, name: null, share: 10000, status: "named" }] });
  assert.match(sup2, /It doesn't name this computer's key\. Authorize again to add it\./);
  assert.match(sup2, /Authorize again/);
  // the key as the ready screen shows it, and the button before the others
  assert.match(on, /9f3a2c71 ?Mac mini, this computer/);
  // Authorize again leads to the wallet, past the status
  const S = state();
  S.cauth.wallet = null;
  // the holder's own leave (no keys named) is the one that asks for it
  S.chainAuth = view({ state: "left", joins_day: D0 + 1, left_day: D0 + 14, keys: [] });
  press(S, /Authorize again/);
  assert.match(text(S), /Wallets in this browser|No wallet in this browser/);
  // nothing authorized yet: the first signature, as before
  const N0 = state();
  N0.chainAuth = info();
  assert.match(text(N0), /Sign in MetaMask/);
});

test("Keys: one line for where this computer's chain authorization is", () => {
  const card = (V, chainState = "live", start = D0) => textOf(Q.chainKeysCard({ chain: { state: chainState, start_day: start, finalized: { tdh_day: D0 } }, chainAuth: V }));
  assert.match(card(null), /The 6529 chain ?Not authorized yet\. One signature, no fee\. ?Authorize/);
  assert.equal(Q.notOpen({ chain: { state: "before_start", start_day: null, network_id: null } }), true);
  assert.equal(Q.notOpen({ chain: { state: "before_start", start_day: null, network_id: NET } }), false, "announced: open before its first day");
  assert.match(card({ state: "collected", joins_day: D0 }, "before_start"), /Validating from the chain's first day, Fri 20 Nov\. ?Details/);
  assert.match(card({ state: "sent" }, "before_start"), /Signed\. This computer sends it when the chain starts, Fri 20 Nov\./);
  assert.match(card({ state: "sent" }, "before_start", null), /Signed\. This computer sends it when the chain starts\. ?Details/);
  assert.match(card({ state: "sent" }), /Sent\. Waiting for a block\./);
  // plain words for "on the roster" (14 Nov 2026), and what a
  // validating key does: blocks only where this computer makes them
  assert.match(card({ state: "in_roster", joins_day: D0 + 1 }), /Validating since Sat 21 Nov\. ?It votes and earns \$fake6529\. ?Details/);
  assert.match(textOf(Q.chainKeysCard({ chain: { state: "live", start_day: D0, proposes: true }, chainAuth: { state: "in_roster", joins_day: D0 + 1 } })), /Validating since Sat 21 Nov\. ?It makes blocks and votes, and earns \$fake6529\. ?Details/);
  for (const st of ["collected", "sent", "in_block", "in_roster", "left_roster", "left", "superseded"]) assert.doesNotMatch(card({ state: st, joins_day: D0 + 1, left_day: D0 + 14 }), /roster/i, st);
  assert.match(card({ state: "left_roster", left_day: D0 + 14 }), /Your key stopped validating on Fri 4 Dec\. It rejoins by itself once it's up to date\. ?Details/);
  // the holder's own leave: its latest authorization names no keys
  assert.match(card({ state: "left", auth_version: 1795300000000, keys: [], left_day: D0 + 14 }), /Your wallet took your validator off the chain on Fri 4 Dec\. ?Authorize again/);
  assert.match(card({ state: "superseded", keys: [] }), /A newer authorization of this wallet took its place\. It doesn't name this computer's key\. ?Authorize again/);
  const mineCard = textOf(Q.chainKeysCard({ chain: { state: "live", start_day: D0 }, status: { keys: [{ key: { pubkey: PUB } }] }, chainAuth: { state: "superseded", keys: [{ code: "9f3a2c71", pubkey: PUB, status: "named" }] } }));
  assert.match(mineCard, /It names this computer's key\. ?Details/);
  // not read yet: no line, until the node answers
  assert.equal(Q.chainKeysCard({ chain: { state: "live", start_day: D0 }, awards: { account: ME } }), null);
  assert.equal(Q.chainKeysCard({ chain: null }), null, "no chain here, no line");
  // the wallet asked about: the node's chain/me, else the awards' account
  assert.equal(Q.myWallet({ chainMe: { wallet: OTHER }, awards: { account: ME } }), OTHER);
  assert.equal(Q.myWallet({ chainMe: null, awards: { account: ME } }), ME);
  assert.equal(Q.myWallet({}), null);
});

test("the refusals of P61 8.1's checks, and the pool's: the node's words, word for word, and no table of the page's own", async () => {
  // words.rs's rows (C2, L10), as the 409 body carries them
  const ROWS = [
    ["0x2C11", "This validator prepared an authorization the chain can't take. Nothing changed. Update the validator, then sign again."],
    ["0x2C12", "The chain couldn't confirm that this computer holds its key. Nothing changed. Restart the validator, then sign again."],
    ["0x2C13", "This wallet can't authorize keys for this account. If it belongs to an identity on the 6529 chain, the identity authorizes keys for its wallets. Nothing changed."],
    ["0x2C17", "A key here already votes for another identity. A key votes for one account. Make a new key for this one."],
    ["0x2C18", "A key here left another account less than two days ago. It can join this one two days after it left. Nothing changed."],
    ["0x0382", "This validator's queue for the chain is full. Try again in a few minutes. Nothing was sent."],
    ["not_open", "Signing for the chain opens when a release announces it. Nothing was signed."],
    // a code the page never heard of reads as the node words it
    ["0x2C1B", "The chain's list of candidates is full, so this account can't join it now."],
  ];
  for (const [code, words] of ROWS) {
    reply = { "/api/v1/chain/authorization/draft": () => [200, draft()], "/api/v1/chain/authorization": () => [409, { code, detail: 0, words }] };
    const S = state();
    press(S, /Sign in MetaMask/);
    await settle();
    assert.equal(S.cauth.msg, words, code);
    assert.ok(text(S).includes(words), code);
  }
  // the node's words win over anything the page might once have said
  reply = { "/api/v1/chain/authorization/draft": () => [200, draft()], "/api/v1/chain/authorization": () => [409, { code: "0x2C15", detail: 3, words: "Some other words." }] };
  const S = state();
  press(S, /Sign in MetaMask/);
  await settle();
  assert.equal(S.cauth.msg, "Some other words.");
  // no table: the page's source names none of 8.1's codes
  const src = (await import("node:fs")).readFileSync(new URL("../assets/chainauth.js", import.meta.url), "utf8");
  assert.ok(!/"0x2C1[0-9A-F]"|"0x0382"|"0x010D"/.test(src), "chainauth.js keeps no words of its own for the node's codes");
});

test("before the node answers, the page reads the chain, and shows neither the first signature nor a status", () => {
  const S = state();
  S.cauth.wallet = null;
  S.awards = { account: ME };
  const t = text(S);
  assert.match(t, /Reading the 6529 chain\./);
  assert.ok(!/Wallets in this browser|No wallet in this browser|Sign in/.test(t));
  // a node with no wallet to ask about: the first signature
  const N1 = state();
  N1.cauth.wallet = null;
  N1.chainMe = null;
  N1.awards = null;
  assert.ok(!/Reading the 6529 chain/.test(text(N1)));
  // on the roster from the chain's first day: by the first roster, not a block
  const F1 = state();
  F1.cauth.wallet = null;
  F1.chainAuth = { ...info(), state: "in_roster", auth_version: 1795300000000, keys: [{ code: "9f3a2c71", pubkey: PUB, name: "Mac mini", share: 10000, status: "named" }], joins_day: D0, height: null, id: null, left_day: null };
  const f1 = text(F1);
  assert.match(f1, /Set for the first day/);
  assert.ok(!/In a block/.test(f1));
});

test("announced before its first day: sign before the cut to validate from the first day, with no day named for the start", () => {
  const realNow = Date.now;
  Date.now = () => CUT - 86400000;
  try {
    const S = state({ chainState: "before_start", start: null });
    S.cauth.info = { ...info(), cut_time: CUT, joins_day: null, full_weight_day: null, first_spendable_day: null };
    const t = text(S);
    assert.match(t, /Sign before Thu 19 Nov, 22:00 UTC and your key validates from the chain's first day\./);
    assert.match(t, /Sign in MetaMask/, "signing is open");
    // collected, its first day not set yet
    const K = state({ chainState: "before_start", start: null });
    K.cauth.wallet = null;
    K.chainAuth = { ...info(), state: "collected", auth_version: CUT - 86400000, joins_day: null, full_weight_day: null, first_spendable_day: null, cut_time: CUT, keys: [{ code: "9f3a2c71", pubkey: PUB, name: "Mac mini", share: 10000, status: "named" }] };
    const k = text(K);
    assert.match(k, /Your key validates from the chain's first day\./);
    assert.match(k, /It earns from the chain's first day, which isn't set yet\./);
    assert.match(k, /Voting and earning ?From the first day/);
    assert.match(textOf(Q.chainKeysCard({ chain: { state: "before_start", start_day: null, network_id: NET }, chainAuth: { state: "collected", joins_day: null } })), /Validating from the chain's first day\./);
  } finally { Date.now = realNow; }
});

test("signed before the cut: kept, and set for the first day at the cut", () => {
  const realNow = Date.now;
  Date.now = () => CUT - 86400000;
  try {
    const S = state({ chainState: "before_start" });
    S.cauth.wallet = null;
    S.chainAuth = { ...info(), state: "sent", auth_version: CUT - 90000000, joins_day: D0, full_weight_day: D0, first_spendable_day: D0 + 2, cut_time: CUT, keys: [{ code: "9f3a2c71", pubkey: PUB, name: "Mac mini", share: 10000, status: "named" }] };
    const t = text(S);
    assert.match(t, /Signed for the chain's first day\./);
    assert.match(t, /It joins the chain's validators on Thu 19 Nov at 22:00 UTC and earns from the first day, Fri 20 Nov\./);
    assert.match(t, /Nothing to do\. This computer keeps your signature until then\./);
    assert.match(t, /Set for the first day ?Thu 19 Nov, 22:00 UTC/);
    assert.ok(!/Why not the first day/.test(t));
    assert.match(textOf(Q.chainKeysCard({ chain: { state: "before_start", start_day: D0, network_id: NET }, chainAuth: S.chainAuth })), /Signed\. It joins the chain's validators on Thu 19 Nov at 22:00 UTC\./);
  } finally { Date.now = realNow; }
});

test("before the chain seats it, the node gives no figure (counted null), and the wallet still signs", () => {
  const S = state();
  S.cauth.info.tdh = { day: 20779, date: "2026-11-22", wallet_tdh: null, counted: null };
  const t = text(S);
  assert.match(t, /The chain counts your identity's whole TDH when it takes the authorization\. Your identity's awards are paid to this wallet\./);
  assert.match(t, /Sign in MetaMask/, "signing goes on");
  assert.ok(!/holds no TDH/.test(t), "unknown is never none");
  // the status says the same
  const V = state();
  V.cauth.wallet = null;
  V.chainAuth = { ...info(), state: "in_roster", auth_version: 1795300000000, tdh: { day: 20779, date: "2026-11-22", wallet_tdh: null, counted: "1997882" }, keys: [{ code: "9f3a2c71", pubkey: PUB, name: "Mac mini", share: 10000, status: "named" }], joins_day: D0, height: 0, id: null, left_day: null };
  assert.match(text(V), /Your identity's TDH ?1,997,882/, "the chain's counted weight");
  V.chainAuth.tdh.counted = null;
  V.chainAuth.tdh.wallet_tdh = "402118";
  assert.match(text(V), /Your identity's TDH ?Not known yet/, "the wallet's own TDH is never the account's");
});

// ---------------------------------------------------------------- rc.16: no chain signature
test("rc.16: a validator with no chain authorization joins with the next update, and nothing offers to sign", () => {
  Q.setChainSigning(false);
  try {
    // registered for the daily network: its key counts there
    const S = state();
    S.cauth.wallet = null;
    S.status.keys[0].granted_for = ME;
    S.chainAuth = info();
    const t = text(S);
    assert.match(t, /Your validator joins with the next update\./);
    assert.match(t, /Until then it signs daily TDH as before and earns no \$fake6529\./);
    assert.match(t, /Nothing to do\./);
    // with updates off, the holder installs it
    S.status.update = { auto: { on: false } };
    assert.match(text(S), /Install the next update when it's out\./);
    delete S.status.update;
    assert.ok(!/Sign in|Wallets in this browser|No wallet in this browser|Authorize/.test(t), "nothing to sign");
    // the node's 404: no authorization at all, the same screen
    S.chainAuth = null;
    assert.match(text(S), /Your validator joins with the next update\./);
    // not registered for the daily network: there first
    const U = state();
    U.cauth.wallet = null;
    U.chainAuth = null;
    const u = text(U);
    assert.match(u, /Your validator isn't authorized yet\./);
    assert.match(u, /Authorize it for daily TDH on Keys\. It joins the chain with the next update after that\./);
    assert.match(u, /Open Keys/);
    // off the roster: it rejoins with the next update, and no button signs
    const R = state();
    R.cauth.wallet = null;
    R.status.keys[0].granted_for = ME;
    R.chainAuth = { ...info(), state: "left_roster", auth_version: 1795300000000, keys: [{ code: "9f3a2c71", pubkey: PUB, name: "Mac mini", share: 10000, status: "named" }], joins_day: D0, left_day: D0 + 14, height: 0, id: null };
    const r = text(R);
    assert.match(r, /It left on Fri 4 Dec\. It rejoins the chain with the next update\. Until then it earns no \$fake6529\./);
    assert.ok(!/Authorize again|Authorize your other wallet/.test(r), "no signing button");
    // Keys' line
    const card = (V, granted) => textOf(Q.chainKeysCard({ chain: { state: "live", start_day: D0, network_id: NET }, status: { keys: [{ key: { pubkey: PUB }, granted_for: granted ? ME : null }] }, chainAuth: V }));
    assert.match(card(null, true), /Your validator joins the chain with the next update\. ?Details/);
    assert.match(card(null, false), /Not on the chain\. Authorize this validator for daily TDH first\./);
    assert.ok(!/Authorize$|Authorize again/.test(card(null, false)));
    assert.match(card({ state: "left_roster", left_day: D0 + 14 }, true), /Your key stopped validating on Fri 4 Dec\. It rejoins with the next update\. ?Details/);
  } finally { Q.setChainSigning(true); }
});

test("the holder's own leave, and a validator that rejoined but isn't voting", () => {
  const view = (o) => ({ ...info(), auth_version: 1795300000000, id: "0x5e", height: 41, ...o });
  // the leave: in rc.16 the wallet signs again after the next update
  Q.setChainSigning(false);
  try {
    const S = state(); S.cauth.wallet = null;
    S.chainAuth = view({ state: "left", keys: [], left_day: D0 + 14 });
    const t = text(S);
    assert.match(t, /Your validator left the chain\./);
    assert.match(t, /Your wallet took your validator off the chain on Fri 4 Dec\. Your wallet can't authorize it again from this version\./);
    assert.ok(!/Authorize again/.test(t), "rc.16 offers no chain signature");
    // the daily side from its own state: Keys › Stop ends both
    assert.match(t, /Daily TDH signing stopped too\./);
    S.status.keys[0].granted_for = ME;
    assert.match(text(S), /Daily TDH signing goes on as before\./);
  } finally { Q.setChainSigning(true); }
  const S2 = state(); S2.cauth.wallet = null;
  S2.chainAuth = view({ state: "left", keys: [], left_day: D0 + 14 });
  assert.match(text(S2), /Your wallet took your validator off the chain on Fri 4 Dec\. Authorize it again to come back\./);
  // the next release: rejoined by its own key, then out again with no vote
  const S3 = state(); S3.cauth.wallet = null;
  S3.chainAuth = view({ state: "left_roster", keys: [{ code: "9f3a2c71", pubkey: PUB, name: "Mac mini", share: 10000, status: "named" }], left_day: D0 + 14 });
  S3.awards = { account: ME, roster: { on: false, since_day: null, last_vote_day: D0 + 2, left_day: D0 + 14, rejoined_day: D0 + 6 } };
  const r = text(S3);
  assert.match(r, /Your validator isn't voting\./);
  assert.match(r, /It rejoined on Thu 26 Nov, but none of its votes reached the chain, so it stopped validating again\./);
  assert.match(r, /Check that it's online and connected to other validators, on Network\./);
  assert.match(r, /Open Network/);
});

test("an authorization the node can't read yet (its 503) reads the chain, and never offers a first signature", () => {
  // app.js leaves chainAuth unread on any failure but a 404
  const S = state(); S.cauth.wallet = null;
  S.chainAuth = undefined; S.awards = { account: ME }; S.chainAuthUnknown = true;
  const t = text(S);
  assert.match(t, /Reading the 6529 chain\./);
  assert.ok(!/Sign in|Wallets in this browser|joins with the next update/.test(t));
  assert.equal(Q.chainKeysCard({ chain: { state: "live", start_day: D0, network_id: NET }, awards: { account: ME } }), null, "no Keys line until it's read");
});

test("left out of the first roster: why, and what brings it in, never more than the rules do", () => {
  const out = (reason, granted = null) => { const S = state(); S.cauth.wallet = null; S.status.keys[0].granted_for = granted; S.chainAuth = { ...info(), state: "none", auth_version: null, keys: [], tdh: { day: 20779, date: "2026-11-22", wallet_tdh: "0", counted: "0" }, left_out: { reason, tdh_day: 20768 } }; return S; };
  Q.setChainSigning(false);
  try {
    const z = text(out("zero_weight", ME));
    assert.match(z, /Your validator isn't on the chain\./);
    assert.match(z, /Your identity held no TDH on Wed 11 Nov\. Once it holds TDH, it joins with the next update\./);
    assert.match(z, /Not validating/, "the state's tag");
    // it holds TDH now (the node's current figure): it joins with the next update
    const zn = out("zero_weight", ME); zn.chainAuth.tdh = { day: 20779, date: "2026-11-22", wallet_tdh: "1843211", counted: "1843211" };
    assert.match(text(zn), /Your identity held no TDH on Wed 11 Nov\. It holds TDH now, so it joins with the next update\./);
    assert.ok(!/Sign in|Authorize/.test(z), "nothing to sign");
    for (const [reason, re] of [["no_grant", /Your wallet had no daily authorization when the chain started\. Authorize it on Keys, and it joins with the next update\./], ["no_key", /Your wallet's daily authorization names no keys\. Authorize this computer's key on Keys, and it joins with the next update\./], ["pooled_key", /Another wallet's authorization names this computer's key too\. Replace the key on Keys, and it joins with the next update\./]]) {
      const t = text(out(reason));
      assert.match(t, re, reason);
      assert.match(t, /Open Keys/, reason);
    }
    const st = text(out("stale", ME));
    // identity weight (11 Nov): the seated wallet carries all the account's TDH
    assert.match(st, /Your identity joined through another wallet\./);
    assert.match(st, /All your identity's TDH counts through that wallet, this one's included, and the awards are paid to it\./);
    assert.match(st, /Nothing to do\./);
    assert.doesNotMatch(st, /doesn't count|can't join|only that wallet/i);
    assert.doesNotMatch(st, /Through another wallet/, "no tag on this one");
    // registered again since: its key counts on the daily side under a grant
    // newer than the genesis's TDH day; the next update seats it
    const again = (reason, from) => { const S = out(reason, ME); S.keys = { keys: [], grants: [{ account: ME, auth_version: 2, keys: [], state: "FINAL", effective_from_day: from }] }; return text(S); };
    for (const reason of ["no_grant", "no_key", "pooled_key", "tie", "void", "invalid"]) {
      assert.match(again(reason, 20770), /Your validator joins with the next update\./, `${reason}: registered since`);
      assert.doesNotMatch(again(reason, 20760), /Your validator joins with the next update\./, `${reason}: an older grant isn't "since"`);
    }
    // no TDH, or seated through another wallet: a new grant changes nothing
    assert.match(again("zero_weight", 20770), /held no TDH/);
    assert.match(again("stale", 20770), /joined through another wallet/);
    // the Keys line
    const card = (reason) => textOf(Q.chainKeysCard({ chain: { state: "live", start_day: D0, network_id: NET }, status: { keys: [{ key: { pubkey: PUB }, granted_for: null }] }, chainAuth: { state: "none", keys: [], left_out: { reason, tdh_day: 20768 } } }));
    assert.match(card("zero_weight"), /Not on the chain\. Your identity held no TDH on Wed 11 Nov\./);
    assert.match(card("pooled_key"), /Not on the chain\. Another wallet names this computer's key too\./);
    // the no-TDH line switches with the screen once the wallet holds TDH
    const held = textOf(Q.chainKeysCard({ chain: { state: "live", start_day: D0, network_id: NET }, status: { keys: [{ key: { pubkey: PUB }, granted_for: null }] }, chainAuth: { state: "none", keys: [], tdh: { day: 20779, date: "2026-11-22", wallet_tdh: "5000", counted: "5000" }, left_out: { reason: "zero_weight", tdh_day: 20768 } } }));
    assert.match(held, /Not on the chain yet\. It joins with the next update\./);
    for (const [reason, re] of [["no_leaf", /Your identity held no TDH on Wed 11 Nov/], ["tie", /Your wallet's daily authorization doesn't count either\. Authorize it again on Keys, and it joins with the next update\./], ["void", /daily authorization doesn't count either/], ["invalid", /daily authorization doesn't count either/]]) assert.match(text(out(reason)), re, reason);
    // a reason this page doesn't know: the join-later state, never an error
    assert.match(text(out("some_later_reason", ME)), /Your validator joins with the next update\./);
    // not on the daily network's roster for the first roster's cycle (Thu
    // 12 Nov, tdh_day + 1): signing daily TDH again brings it in from the
    // next update, with nothing to sign. "Now" is the node's own view: its
    // key's weight on today's daily roster, which counts only live keys.
    const quiet = (last, o = {}) => { const S = out("not_on_daily_roster", ME); S.status.today = 20779; Object.assign(S.status.keys[0], { last_signed_day: last, weight: "weight" in o ? o.weight : last != null && 20779 - last < 7 ? 5000 : null }); return S; };
    const off = text(quiet(20760));
    assert.match(off, /Your validator isn't on the chain\./);
    assert.match(off, /It signed no daily TDH in the week to Thu 12 Nov\. Once it signs, it joins with the next update\./);
    assert.match(off, /Check that it's online and connected to other validators, on Network\./);
    assert.match(off, /Not validating/);
    assert.match(off, /Open Network/);
    assert.doesNotMatch(off, /Nothing to do|Open Keys|Sign in|Authorize|daily network/);
    const on = text(quiet(20778));
    assert.match(on, /It signed no daily TDH in the week to Thu 12 Nov\. It does now, so it joins with the next update\./);
    assert.match(on, /Nothing to do\./);
    assert.doesNotMatch(on, /Open Network|Check that it's online/);
    // signed lately by its own record but not on today's roster: not
    // signing now; on the roster, whatever its own record says: signing
    assert.match(text(quiet(20778, { weight: null })), /Once it signs/);
    assert.match(text(quiet(20778, { weight: 0 })), /Once it signs/);
    assert.match(text(quiet(20778, { weight: "0" })), /Once it signs/);
    assert.match(text(quiet(null, { weight: 5000 })), /It does now/);
    const line = (last, weight) => textOf(Q.chainKeysCard({ chain: { state: "live", start_day: D0, network_id: NET }, status: { today: 20779, keys: [{ key: { pubkey: PUB }, granted_for: ME, last_signed_day: last, weight }] }, chainAuth: { state: "none", keys: [], left_out: { reason: "not_on_daily_roster", tdh_day: 20768 } } }));
    assert.match(line(20760, null), /Not on the chain\. Your validator signed no daily TDH in the week to Thu 12 Nov\.\s*Details/);
    assert.match(line(20778, 5000), /Not on the chain yet\. It joins with the next update\.\s*Details/);
  } finally { Q.setChainSigning(true); }
  // never a signature for a left-out wallet, even with the next release's signing on
  for (const reason of ["zero_weight", "no_leaf", "no_grant", "no_key", "pooled_key", "stale", "tie", "void", "invalid", "not_on_daily_roster"]) {
    const t = text(out(reason));
    assert.ok(!/Sign in|Wallets in this browser|No wallet in this browser/.test(t), reason);
  }
});

test("visual round: a key the chain lists without its pubkey still draws this computer's striped chip", () => {
  const S = state({ keys: [{ code: "9f3a2c71", name: "Mac mini", share: 10000, status: "named" }] });
  const page = Q.chainAuthPage(S, actions()).main;
  const chips = [...all(page, ".checkcard")].flatMap((c) => [...all(c, ".keyline")]);
  assert.equal(chips.length, 1);
  const chip = all(chips[0], ".keycode")[0];
  assert.equal(chip.children.length, 2, "the stripes and the code, not the code alone");
  assert.match(textOf(chip), /9f3a2c71/);
  // and on the status screen, from the node's view
  const V = state(); V.cauth.wallet = null;
  V.chainAuth = { ...info(), state: "in_roster", auth_version: 1795300000000, keys: [{ code: "9f3a2c71", name: "Mac mini", share: 10000, status: "named" }], joins_day: D0 + 1 };
  const kc = [...all(Q.chainAuthPage(V, actions()).main, ".authkv")].flatMap((c) => [...all(c, ".keycode")])[0];
  assert.equal(kc.children.length, 2, "the status's key draws its stripes too");
});
