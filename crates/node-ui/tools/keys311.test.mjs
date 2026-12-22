// 0.31.1, Keys and its Details (assets/chainauth.js; a tester who moved to
// a new computer with "keep only this computer's key"): on the chain the
// new key had a 100% share but no weight today, the old key keeping
// today's seat, since a day's list of validators is fixed the day before
// (a grant counts from the day's cutoff block). Keys > Details said
// "Validating ... Voting and earning" for it, and "Signed Thu 1 Jan, 00:00
// UTC" from the authorization's version number. Now a named key today's
// list doesn't seat says when it joins, promising a day only where the
// chain keeps it: "joins" once the node has read that day's
// fixed list (named_seat fixed), "should join" before (pending), "once
// the chain lists it" with no day, and "isn't on the newest list" when a
// fix left it out. The signed time is signed_at's alone, and no zero is a
// date anywhere (lib.js timeMs): delegations, Auto-approve, the Tor
// report. Every wallet, key and day is made up.
//
//   node --test crates/node-ui/tools/keys311.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf } from "./dom.mjs";

installDom();
const Q = await import("../assets/chainauth.js");
const L = await import("../assets/lib.js");
const I = await import("../assets/identity.js");
const Wd = await import("../assets/wallet-words.js");
const TS = await import("../assets/torspeed.js");

const NET = "0x" + "4e".repeat(32);
const SALT = "0x" + "ab".repeat(32);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const NEW = "0x" + "9f".repeat(44) + "9f3a2c71";
const NEW2 = "0x" + "77".repeat(44) + "77d0a5e3";
const OLD = "0x" + "11".repeat(44) + "1c07e9b4";
const D0 = 20777; // Fri 20 Nov 2026
const DEC3 = 20790; // Thu 3 Dec 2026

const key = (pubkey, o = {}) => ({ code: pubkey.slice(-8), pubkey, name: null, share: 10000, status: "named", seated: false, ...o });
// The node's view (GET /api/v1/chain/authorization) after the key change:
// on today's roster by the old key, the new one named and not seated, due
// on 3 Dec (the node has worked the day out, not read its list yet).
const view = (o = {}) => ({
  wallet: ME, state: "in_roster", auth_version: 3, tdh: { day: D0, date: "", wallet_tdh: "1843211", counted: "1843211" }, other_wallets: [],
  keys: [key(NEW, { name: "Mac mini" })],
  joins_day: D0 + 1, full_weight_day: D0 + 2, first_spendable_day: D0 + 3, cut_time: null, id: "0x5e", height: 61200, left_day: null,
  seated_keys: [{ code: "1c07e9b4", pubkey: OLD }], named_from_day: DEC3, named_seat: "pending", named_left_out: null,
  ...o,
});
// `here`: this computer's key, the new one by default; the old computer
// holds OLD.
function state(V, here = NEW) {
  return {
    session: { admin: true, mode: "node", network: "devnet" },
    status: { keys: [{ key: { pubkey: here, label: "Mac mini" } }] },
    setup: { os: "macos", device: "Mac mini" },
    chain: { state: "live", start_day: D0, network_id: NET, registry_domain: SALT, currency: { symbol: "$fake6529" }, finalized: { tdh_day: D0 + 11 } },
    cauth: { wallet: null, account: ME, phase: "idle", msg: null, req: 0, done: null, draftKeys: null, info: null },
    chainAuth: V,
  };
}
const actions = () => ({ rerender() {}, go() {}, flash() {} });
const details = (V, here) => textOf(Q.chainAuthPage(state(V, here), actions()).main);
const card = (V, here = NEW) => textOf(Q.chainKeysCard({ ...state(V, here), chain: { state: "live", start_day: D0, finalized: { tdh_day: D0 + 11 } } }));

// ---------------------------------------------------------------- the tester's case
test("a new key today's list doesn't seat, due 3 Dec: it should join then, never 'Voting and earning' now", () => {
  const t = details(view());
  assert.match(t, /Due Thu 3 Dec/);
  assert.match(t, /Your key should join the chain's validators Thu 3 Dec, 00:00 UTC\./);
  assert.match(t, /The chain fixes each day's validators the day before\. Today's list still has the key your identity used before\./);
  assert.match(t, /Voting and earning ?Due Thu 3 Dec, 00:00 UTC/);
  // must fail before 0.31.1: validating, voting and earning since a past day
  assert.doesNotMatch(t, /Validating|votes on the chain|been validating|Voting and earning ?Since/);
  // a day the node only works out is never promised
  assert.doesNotMatch(t, /\bjoins the chain's validators Thu/);
  const k = card(view());
  assert.match(k, /Your key should join the chain's validators Thu 3 Dec, 00:00 UTC\. Today's list still has the key your identity used before\. ?Details/);
  assert.doesNotMatch(k, /Validating since|votes and earns/);
});

test("fixed against pending: 'joins' only once the node has read that day's fixed list", () => {
  const fixed = details(view({ named_seat: "fixed" }));
  assert.match(fixed, /Joins Thu 3 Dec/);
  assert.match(fixed, /Your key joins the chain's validators Thu 3 Dec, 00:00 UTC\./);
  assert.match(fixed, /Voting and earning ?From Thu 3 Dec, 00:00 UTC/);
  assert.doesNotMatch(fixed, /should join|Due /);
  const pending = details(view({ named_seat: "pending" }));
  assert.match(pending, /Due Thu 3 Dec/);
  assert.match(pending, /should join/);
  assert.doesNotMatch(pending, /Joins Thu|joins the chain's validators Thu|From Thu 3 Dec/);
  // a day from a node that names no seat state: due, not promised
  assert.match(details(view({ named_seat: null })), /Your key should join the chain's validators Thu 3 Dec, 00:00 UTC\./);
  assert.match(card(view({ named_seat: "fixed" })), /Your key joins the chain's validators Thu 3 Dec, 00:00 UTC\./);
});

test("no day from the node: once the chain lists it, never tomorrow or the next day", async () => {
  const t = details(view({ named_from_day: null, named_seat: null }));
  assert.match(t, /Not on the list yet/);
  assert.match(t, /Your key joins the chain's validators once the chain lists it\./);
  assert.match(t, /Voting and earning ?Once the chain lists it/);
  // The validator-cover sentence (chain.js VALIDATOR_COVER, E30) on the same page speaks of
  // another wallet taking the seat "from the next day"; only the key's own day is checked here.
  const C = await import("../assets/chain.js");
  // (before rule version 12, the auditor's words, COVER_BEFORE_SEAT)
  // (its last words are a link: the test DOM puts a space before the stop)
  const seen = t.replace(/ ([,.;])/g, "$1");
  const rest = seen.split(C.VALIDATOR_COVER).join(" ").split(C.COVER_BEFORE_SEAT).join(" ");
  assert.ok(rest !== seen || !/next day/i.test(seen), "the only next day is the cover sentence's");
  assert.doesNotMatch(rest, /tomorrow|next day|From /i);
  assert.match(card(view({ named_from_day: null, named_seat: null })), /Your key joins the chain's validators once the chain lists it\./);
});

test("a fix left it out: not on the list, no day promised, and what today's list holds", () => {
  const out = view({ named_from_day: null, named_seat: "left_out", named_left_out: [{ code: "9f3a2c71", pubkey: NEW }] });
  const o = details(out);
  assert.match(o, /Not on the list/);
  assert.doesNotMatch(o, /Not on the list yet/);
  assert.match(o, /Your key isn't on the chain's newest list of validators\. ?A later list may add it\. Today's list still has the key your identity used before\./);
  assert.match(o, /Voting and earning ?Not on the list/);
  assert.doesNotMatch(o, /joins|should join|Due /i, "no day promised");
  assert.match(card(out), /Your key isn't on the chain's newest list of validators\. Today's list still has the key your identity used before\./);
});

// ---------------------------------------------------------------- two keys
test("two keys: Your keys join, Your keys aren't, Your new keys should join", () => {
  const two = [key(NEW, { name: "Mac mini", share: 5000 }), key(NEW2, { name: null, share: 5000 })];
  assert.match(card(view({ keys: two, named_seat: "fixed" })), /^The 6529 chain Your keys join the chain's validators Thu 3 Dec, 00:00 UTC\./);
  assert.match(card(view({ keys: two })), /Your keys should join the chain's validators Thu 3 Dec, 00:00 UTC\./);
  assert.match(card(view({ keys: two, named_from_day: null, named_seat: null })), /Your keys join the chain's validators once the chain lists them\./);
  assert.match(card(view({ keys: two, named_from_day: null, named_seat: "left_out" })), /Your keys aren't on the chain's newest list of validators\./);
  assert.match(details(view({ keys: two, named_seat: "fixed" })), /Voting and earning ?From Thu 3 Dec, 00:00 UTC/);
  // two new keys beside a seated one
  const beside = view({ keys: [key(OLD, { share: 4000, seated: true }), ...two.map((k) => ({ ...k, share: 3000 }))], seated_keys: [] });
  assert.match(card(beside), /Validating since Sat 21 Nov\. Your new keys should join the chain's validators Thu 3 Dec, 00:00 UTC\./);
  assert.match(details(beside), /Your keys vote on the chain\..*Your new keys should join the chain's validators Thu 3 Dec, 00:00 UTC\./);
  // one new key beside a seated one
  const one = view({ keys: [key(OLD, { share: 5000, seated: true }), key(NEW, { name: "Mac mini", share: 5000 })], seated_keys: [], named_seat: "fixed" });
  assert.match(card(one), /Validating since Sat 21 Nov\. Your new key joins the chain's validators Thu 3 Dec, 00:00 UTC\./);
});

// ---------------------------------------------------------------- the old computer
test("the old computer, its key seated today and no longer named: the identity's new key, and this computer's key on today's list only", () => {
  // the authorization names only the new key, which the old computer doesn't hold
  const V = view({ keys: [key(NEW)] });
  const k = card(V, OLD);
  assert.match(k, /Your identity's new key should join the chain's validators Thu 3 Dec, 00:00 UTC\. This computer's key is on today's list only\./);
  assert.match(k, /It votes and earns \$fake6529\./, "it does vote today");
  assert.doesNotMatch(k, /Your key should join/);
  const t = details(V, OLD);
  assert.match(t, /Your identity's new key should join the chain's validators Thu 3 Dec, 00:00 UTC\./);
  assert.match(t, /This computer's key is on today's list only\./);
  assert.doesNotMatch(t, /Today's list still has the key your identity used before/);
});

test("every key seated, or a node that doesn't say: as before", () => {
  for (const seated of [true, undefined, null]) {
    const v = view({ keys: [key(NEW, { name: "Mac mini", seated })], named_from_day: null, named_seat: null, seated_keys: seated === true ? [] : null });
    assert.match(details(v), /Your key votes on the chain\..*It has been validating since Sat 21 Nov/, String(seated));
    assert.match(card(v), /Validating since Sat 21 Nov\. ?It votes and earns \$fake6529\./, String(seated));
    assert.equal(Q.unseated(v), null);
  }
});

// ---------------------------------------------------------------- no zero as a date
test("Signed: signed_at's time alone; the authorization's version is never a time", () => {
  const seated = [key(NEW, { name: "Mac mini", seated: true })];
  for (const auth_version of [0, 1, 7, 86399999, Date.UTC(2026, 11, 2, 9, 41)]) {
    const t = details(view({ auth_version, keys: seated }));
    // must fail before 0.31.1: "Signed Thu 1 Jan, 00:00" (and a version read as a date)
    assert.doesNotMatch(t, /1 Jan|1970|Wed 2 Dec/, String(auth_version));
    assert.match(t, /Signed ?In a block/, String(auth_version));
  }
  assert.match(details(view({ keys: seated, signed_at: Date.UTC(2026, 11, 2, 9, 41) })), /Signed ?Wed 2 Dec, \d\d:\d\d/);
  assert.match(details(view({ keys: seated, signed_at: 0 })), /Signed ?In a block/);
});

test("lib.js timeMs: zero, empty and anything before 2020 are no time", () => {
  for (const x of [0, "0", 0n, null, undefined, "", "abc", -5, NaN, 1, 1577836799999]) assert.equal(L.timeMs(x), null, String(x));
  assert.equal(L.timeMs(1796200000000), 1796200000000);
  assert.equal(L.timeMs("1796200000000"), 1796200000000);
  assert.equal(L.timeMs(1796200000, "s"), 1796200000000);
  assert.equal(L.timeMs(1796200000n, "s"), 1796200000000);
  assert.equal(L.timeMs(0, "s"), null);
});

test("a delegation with expiry 0 (the chain's no end, as a Safe's reads): No end, never Thu 1 Jan 1970", () => {
  // must fail before 0.31.1: "Thu 1 Jan 1970"
  assert.equal(I.expiryWords({ expiry: "0", expired: false }), "No end");
  assert.equal(I.expiryWords({ expiry: 0, expired: false }), "No end");
  assert.equal(I.expiryWords({ expiry: String(I.NEVER), expired: false }), "No end");
  assert.match(I.expiryWords({ expiry: "1796256000", expired: false }), /^Thu 3 Dec/);
  assert.match(I.expiryWords({ expiry: "1796256000", expired: true }), /^Ended Thu 3 Dec/);
  // only exactly 0 is no end: an imported NFTDelegation record's
  // Ethereum-era expiry is a date, ended (6cf103054 read it "No end")
  assert.equal(I.expiryWords({ expiry: "1500000000", expired: true }), "Ended Fri 14 Jul 2017");
});

test("an Auto-approve grant without an end: with no end, never until Thu 1 Jan", () => {
  const now = Date.UTC(2026, 11, 2);
  const rows = Wd.autoApproveRows({ keys: [{ status: "active", keyId: "k1", grant: { grantId: "g1", version: 1, live: true, expiresAt: 0 } }, { status: "active", keyId: "k2", grant: { grantId: "g2", version: 1, live: true, expiresAt: Date.UTC(2026, 11, 5, 15) } }] }, now, { utc: true });
  // must fail before 0.31.1: "Auto-approve until Thu 1 Jan"
  assert.deepEqual(rows.map((r) => r.title), ["Auto-approve with no end", "Auto-approve until Sat 5 Dec"]);
  assert.equal(Wd.autoApproveUntil(undefined), "Auto-approve with no end");
});

test("a Tor speed report with no finish time: no date in its first line", () => {
  // must fail before 0.31.1: "..., Thu 1 Jan, 00:00 UTC"
  assert.equal(TS.resultText({ finished_unix: 0, ways: [] }, "0.31.1").split("\n")[0], "Tor speed, 6529 Validator 0.31.1");
  assert.match(TS.resultText({ finished_unix: 1796200000, ways: [] }, "0.31.1").split("\n")[0], /^Tor speed, 6529 Validator 0\.31\.1, Wed 2 Dec, \d\d:\d\d UTC$/);
});
