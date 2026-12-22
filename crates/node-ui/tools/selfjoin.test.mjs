// Joining by itself (assets/chainauth.js selfJoin and joinsWhen): under
// rule version 2's join rules, the chain's rule version 2 or later on
// $fake6529, the node sends its daily grant and, after a lapse, its own
// key's rejoin, with nothing for the holder to sign. The wallet's own chain
// signature (chainSigning) stays off. Before the rules' day the words name
// it; with neither, and under $6529, the next update still joins it.
//
//   node --test crates/node-ui/tools/selfjoin.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const Q = await import("../assets/chainauth.js");
const W = await import("../assets/awards.js");
const X = await import("../assets/send.js");
Q.setChainSigning(false);

const E = 10n ** 18n;
const NET = "0x" + "4e".repeat(32);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const PUB = "0x" + "9f".repeat(44) + "9f3a2c71";
const D0 = 20777; // Fri 20 Nov 2026
const NOW = (D0 + 3) * 86400000 + 14 * 3600000;

// GET /chain: rule version `rv` at the next slot, `pending` the rule changes
// coming, on the test currency unless `test` is false; finalized on a chain
// that has applied TDH day `tdh` (D0 + 1), or none with `tdh: 0`
function chain(o = {}) {
  const tdh = o.tdh ?? D0 + 1;
  return {
    state: "live", reason: null, network_id: NET, registry_domain: "0x" + "ab".repeat(32), proposes: true, proposes_why: null,
    start_day: D0 - 2, start_date: "2026-11-18", head: { height: 900, slot: 900, time: NOW },
    finalized: { height: 880, slot: 880, time: NOW - 600000, root: "0x" + "fa".repeat(32), epoch: 110, tdh_day: tdh }, catch_up: null,
    slot_ms: 30000, epoch_slots: 8, final_after_ms: 600000, rule_version: o.rv ?? 1, pending: o.pending || [],
    currency: { symbol: o.test === false ? "$6529" : "$fake6529", asset_id: "0x805b", decimals: 18, test: o.test !== false },
    switch: null, rules: { vest_divisor: 91, vest_dust: E.toString() }, fees: { base: [], transfer_estimate: "1", transfer_most: "2" },
  };
}
const RV2_DAY = D0 + 4; // Tue 24 Nov
const OPEN = { rv: 2 };
const SOON = { pending: [{ rule_version: 2, day: RV2_DAY, date: "2026-11-24", slot: 9000, time: RV2_DAY * 86400000 }] };
const LATER = { pending: [{ rule_version: 3, day: RV2_DAY, date: "2026-11-24", slot: 9000, time: RV2_DAY * 86400000 }], rv: 2 };

// GET /chain/authorization, this wallet's
const view = (o = {}) => ({ wallet: ME, state: "none", auth_version: null, tdh: { day: 20779, date: "2026-11-22", wallet_tdh: null, counted: null }, other_wallets: [], keys: [], joins_day: null, full_weight_day: null, first_spendable_day: null, cut_time: null, ...o });
function keysState(c, V, granted = ME) {
  return {
    session: { admin: true, mode: "node", network: "devnet" },
    status: { keys: [{ key: { pubkey: PUB, label: "Mac mini" }, granted_for: granted }] },
    chain: chain(c), chainAuth: V,
    cauth: { wallet: null, account: ME, phase: "idle", msg: null, req: 0, done: null, draftKeys: null, info: null },
  };
}
const page = (S) => textOf(Q.chainAuthPage(S, { rerender() {}, go() {}, flash() {} }).main);
const card = (S) => textOf(Q.chainKeysCard(S));

test("the switch: the join rules running, coming on a day, or neither", () => {
  assert.deepEqual(Q.selfJoin({ chain: chain(OPEN) }), { day: null });
  assert.deepEqual(Q.selfJoin({ chain: chain(SOON) }), { day: RV2_DAY });
  assert.deepEqual(Q.selfJoin({ chain: chain(LATER) }), { day: null }, "rule version 2 in force, 3 coming");
  assert.equal(Q.selfJoin({ chain: chain() }), null, "rule version 1 alone");
  assert.equal(Q.selfJoin({ chain: chain({ ...OPEN, test: false }) }), null, "$6529: the join rules stop at the switch");
  assert.equal(Q.selfJoin({}), null);
  assert.equal(Q.joinsWhen({ chain: chain(OPEN) }), "by itself");
  assert.equal(Q.joinsWhen({ chain: chain(SOON) }), "by itself from Tue 24 Nov");
  assert.equal(Q.joinsWhen({ chain: chain(SOON) }, true), "by themselves from Tue 24 Nov");
  assert.equal(Q.joinsWhen({ chain: chain() }), "with the next update");
  // the chain off or stopped here: nothing sends, whatever the rules
  assert.equal(Q.selfJoin({ chain: { ...chain(OPEN), state: "off" } }), null);
  assert.equal(Q.selfJoin({ chain: { ...chain(SOON), state: "stopped" } }), null);
  // no read yet: rule version 1 read at the first slot, its day come
  const past = { pending: [{ rule_version: 2, day: D0 + 1, date: "2026-11-21", slot: 9000, time: (D0 + 1) * 86400000 }] };
  assert.deepEqual(Q.selfJoin({ chain: chain(past) }), { day: null }, "a day already come runs");
  // said once, in the form true now (the merge review, 15 Nov): following
  // the chain here, it is online; with no other validator connected, or
  // in Help, the full sentence
  assert.equal(Q.rejoinsLine({ chain: chain(OPEN) }), "It rejoins by itself once it's up to date.");
  assert.equal(Q.rejoinsLine({ chain: { ...chain(OPEN), state: "no_peers" } }), "It rejoins by itself once it's back online and up to date.", "the sentence of 15 Nov");
  assert.equal(Q.rejoinsLine({ chain: chain(OPEN) }, false, true), "It rejoins by itself once it's back online and up to date.", "Help's");
  assert.equal(Q.rejoinsLine({ chain: { ...chain(SOON), state: "no_peers" } }, true), "From Tue 24 Nov they rejoin by themselves once they're back online and up to date.");
  for (const state of ["stalled", "catching_up"]) assert.equal(Q.rejoinsLine({ chain: { ...chain(OPEN), state } }), "It rejoins by itself once it's up to date.", state);
  assert.equal(Q.rejoinsLine({ chain: chain(SOON) }, true), "From Tue 24 Nov they rejoin by themselves once they're up to date.");
});

// The chain refuses every join and rejoin (AUTH_NO_TDH) until it has
// applied a TDH day (GET /chain finalized.tdh_day above 0): until then the
// words say the next update, under the join rules or not, and turn to
// "by itself" once a day applies.
test("before the chain applies a TDH day nothing joins or rejoins by itself: the next update does", () => {
  for (const c of [OPEN, SOON, LATER]) {
    const S = { chain: chain({ ...c, tdh: 0 }) };
    assert.equal(Q.tdhApplied(S), false);
    assert.equal(Q.selfJoin(S), null, JSON.stringify(c));
    assert.equal(Q.joinsWhen(S), "with the next update");
    assert.equal(Q.joinsWhen(S, true), "with the next update");
    assert.equal(Q.rejoinsLine(S), "It rejoins the chain with the next update.");
    assert.equal(Q.rejoinsLine(S, true, true), "They rejoin the chain with the next update.");
  }
  // no block final yet, or a node before rc.20 that sends no tdh_day
  assert.equal(Q.selfJoin({ chain: { ...chain(OPEN), finalized: null } }), null);
  const older = chain(OPEN);
  delete older.finalized.tdh_day;
  assert.equal(Q.selfJoin({ chain: older }), null);
  // once a day applies, by itself
  assert.equal(Q.tdhApplied({ chain: chain({ ...OPEN, tdh: D0 - 1 }) }), true);
  assert.equal(Q.joinsWhen({ chain: chain({ ...OPEN, tdh: D0 - 1 }) }), "by itself");
  // the pages: joining and rejoining wait for the next update
  const none = page(keysState({ ...OPEN, tdh: 0 }, view()));
  assert.match(none, /Your validator joins with the next update\./);
  assert.match(none, /Until then it signs daily TDH as before and earns no \$fake6529\./);
  // the joining words; the validator's note says the validator of an
  // identity with one wallet counts (chain.js VALIDATOR_COVER)
  assert.doesNotMatch(none, /joins?( the chain)? by itself/);
  assert.match(card(keysState({ ...SOON, tdh: 0 }, null)), /Your validator joins the chain with the next update\. ?Details/);
  const key = { code: "9f3a2c71", pubkey: PUB, name: "Mac mini", share: 10000, status: "named" };
  const left = keysState({ ...OPEN, tdh: 0 }, view({ state: "left_roster", auth_version: 3, keys: [key], left_day: D0 + 1 }));
  assert.match(page(left), /rejoins? the chain with the next update/);
  assert.doesNotMatch(page(left), /joins?( the chain)? by itself/);
  assert.doesNotMatch(card(left), /by itself/);
});

// rc.21: before a TDH day applies, the chain names its switch (GET /chain
// `tdh_days`), and the update is installed, so the words name the switch:
// with its date only where this computer follows (follows true), without
// while it's unknown, and the next update where it can't follow. After the
// switch time with no day yet, the first day. A chain that names no switch
// keeps rc.20's words.
test("before a TDH day, from rc.21: joining waits for the switch, with its date where this computer follows", () => {
  const X = Date.UTC(2026, 10, 27, 21, 0); // Fri 27 Nov 21:00 UTC, after NOW
  const at = (follows, from_ms = X) => ({ chain: { ...chain({ ...OPEN, tdh: 0 }), tdh_days: { from_ms, follows } } });
  const dated = "when the chain starts taking in TDH days, on Fri 27 Nov about 21:00 UTC unless it's called off";
  assert.equal(Q.joinsWhen(at(true)), `by itself ${dated}`);
  assert.equal(Q.joinsWhen(at(true), true), `by themselves ${dated}`);
  assert.equal(Q.rejoinsLine(at(true)), `It rejoins the chain by itself ${dated}.`);
  assert.equal(Q.rejoinsLine(at(true), true, true), `They rejoin the chain by themselves ${dated}.`);
  assert.equal(Q.joinsWhen(at(null)), "by itself when the chain starts taking in TDH days", "no date while unknown");
  assert.equal(Q.joinsWhen(at(false)), "with the next update", "a computer that can't follow");
  assert.equal(Q.rejoinsLine(at(false)), "It rejoins the chain with the next update.");
  const past = at(true, NOW - 3600000);
  assert.equal(Q.joinsWhen(past), "by itself once the chain applies its first TDH day");
  // no switch named, or a day applied: as before
  assert.equal(Q.joinsWhen({ chain: { ...chain({ ...OPEN, tdh: 0 }), tdh_days: null } }), "with the next update");
  assert.equal(Q.switchWords({ chain: { ...chain(OPEN), tdh_days: { from_ms: X, follows: true } } }), null);
  assert.equal(Q.joinsWhen({ chain: { ...chain(OPEN), tdh_days: { from_ms: X, follows: true } } }), "by itself");
  // the pages
  const S = keysState({ ...OPEN, tdh: 0 }, view());
  S.chain.tdh_days = { from_ms: X, follows: true };
  assert.match(page(S), new RegExp(`Your validator joins the chain by itself ${dated}\\.`));
});

test("not on the chain yet: it joins by itself with its daily authorization, and nothing asks to sign", () => {
  const S = keysState(OPEN, view());
  const t = page(S);
  assert.match(t, /Your validator joins the chain by itself\./);
  assert.match(t, /It uses its daily authorization, so there is nothing to sign\. Until it joins, it signs daily TDH as before and earns no \$fake6529\./);
  assert.match(t, /Nothing to do\./);
  // with updates off nothing waits for an update
  S.status.update = { auto: { on: false } };
  assert.doesNotMatch(page(S), /Install the next update/);
  assert.doesNotMatch(t, /Sign in|Wallets in this browser|Authorize|next update/);
  assert.match(page(keysState(SOON, view())), /Your validator joins the chain by itself from Tue 24 Nov\./);
  // neither: as rc.16 said it
  const old = page(keysState({}, view()));
  assert.match(old, /Your validator joins with the next update\./);
  assert.doesNotMatch(old, /joins?( the chain)? by itself/);
  // not registered for the daily network: there first
  const U = keysState(OPEN, null, null);
  assert.match(page(U), /Authorize it for daily TDH on Keys\. It joins the chain by itself after that\./);
  // Keys' line
  assert.match(card(keysState(OPEN, null)), /Your validator joins the chain by itself\. ?Details/);
  assert.match(card(keysState(SOON, null)), /Your validator joins the chain by itself from Tue 24 Nov\. ?Details/);
});

test("left out of the first roster: once the reason is gone it joins by itself", () => {
  const out = (reason, c = OPEN) => keysState(c, view({ left_out: { reason, tdh_day: 20768 } }), null);
  assert.match(page(out("no_grant")), /Your wallet had no daily authorization when the chain started\. Authorize it on Keys, and it joins by itself\./);
  assert.match(page(out("pooled_key")), /Replace the key on Keys, and it joins by itself\./);
  assert.match(page(out("tie")), /Authorize it again on Keys, and it joins by itself\./);
  assert.match(page(out("zero_weight")), /Once it holds TDH, it joins by itself\./);
  assert.match(page(out("no_key", SOON)), /Authorize this computer's key on Keys, and it joins by itself from Tue 24 Nov\./);
  const quiet = out("not_on_daily_roster");
  quiet.status.keys[0].weight = 5000;
  assert.match(page(quiet), /It does now, so it joins by itself\./);
  assert.match(card(quiet), /Not on the chain yet\. It joins by itself\./);
});

test("off the chain's validators: it rejoins by itself once it's up to date, with nothing to sign", () => {
  const key = { code: "9f3a2c71", pubkey: PUB, name: "Mac mini", share: 10000, status: "named" };
  const S = keysState(OPEN, view({ state: "left_roster", auth_version: 3, keys: [key], left_day: D0 + 1 }));
  const t = page(S);
  assert.match(t, /It left on Sat 21 Nov\. It rejoins by itself once it's up to date\./);
  assert.doesNotMatch(t, /Authorize again|next update/);
  assert.match(card(S), /Your key stopped validating on Sat 21 Nov\. It rejoins by itself once it's up to date\./);
  assert.match(page(keysState(SOON, S.chainAuth)), /It left on Sat 21 Nov\. From Tue 24 Nov it rejoins by itself once it's up to date\./);
  // several keys
  const two = keysState(OPEN, view({ state: "left_roster", auth_version: 3, keys: [key, { ...key, code: "1c07e9b4", pubkey: "0x" + "11".repeat(44) + "1c07e9b4", name: "Closet Pi" }], left_day: D0 + 1 }));
  assert.match(page(two), /They left on Sat 21 Nov\. They rejoin by themselves once they're up to date\./);
  // no other validator connected: this computer can't tell it is online
  const unheard = keysState(OPEN, S.chainAuth);
  unheard.chain = { ...unheard.chain, state: "no_peers" };
  assert.match(card(unheard), /Your key stopped validating on Sat 21 Nov\. It rejoins by itself once it's back online and up to date\./);
  assert.match(page(unheard), /It left on Sat 21 Nov\. It rejoins by itself once it's back online and up to date\./);
  // the holder's own leave needs the wallet, which this version can't ask
  const left = page(keysState(OPEN, view({ state: "left", auth_version: 4, keys: [], left_day: D0 + 1 })));
  assert.match(left, /Your wallet took your validator off the chain on Sat 21 Nov\. Your wallet can't authorize it again from this version\./);
});

test("Awards and Send say the same", () => {
  // GET /awards always gives totals (node-api AwardsView.totals); Account's headline reads them
  const awards = (o) => ({ account: ME, kind: "address", role: "signer", spendable: "0", vesting: (1000n * E).toString(), next_payout: null, today: null, totals: { earned: (1000n * E).toString(), released: "0", fees_earned: "0", received: "0", sent: "0", fees_paid: "0", forfeited: "0" }, incident: null, as_of: { height: 900, time: NOW, final: false }, keys: [], ...o });
  const watcher = (c) => textOf(W.awardsPage({ chain: chain(c), awards: awards({ role: "watcher" }), status: { keys: [{ key: {}, granted_for: ME }] } }, null).main);
  const w = watcher(OPEN);
  assert.match(w, /Your validator joins the chain by itself\./);
  assert.match(w, /Nothing to do\./);
  assert.doesNotMatch(w, /Authorize for the chain|next update/);
  assert.match(watcher(SOON), /Your validator joins the chain by itself from Tue 24 Nov\./);
  assert.match(watcher({}), /Your validator joins with the next update\./);
  const unreg = textOf(W.awardsPage({ chain: chain(OPEN), awards: awards({ role: "watcher" }), status: { keys: [{ key: {}, granted_for: null }] } }, null).main);
  assert.match(unreg, /Authorize it for daily TDH on Keys\. It joins the chain by itself after that\./);
  // off the roster, as the awards' line says it
  const np = { day: D0 + 4, date: "2026-11-24", time: (D0 + 4) * 86400000 + 240000, amount: (2650n * E).toString(), first_day: D0, last_day: D0 + 3, expected: true };
  const off = (c) => W.headline({ chain: chain(c), awards: awards({ next_payout: np, roster: { on: false, since_day: null, last_vote_day: D0 - 1, left_day: D0, rejoined_day: null } }) }, "$fake6529", null);
  assert.match(textOf(off(OPEN).line), /Your validator last voted on Thu 19 Nov and left the chain's validators on Fri 20 Nov\. It rejoins by itself once it's up to date\./);
  assert.match(textOf(off({}).line), /It rejoins the chain with the next update\./);
  // Account with no other validator connected: the full sentence
  const unheard = W.headline({ chain: { ...chain(OPEN), state: "no_peers" }, awards: awards({ next_payout: np, roster: { on: false, since_day: null, last_vote_day: D0 - 1, left_day: D0, rejoined_day: null } }) }, "$fake6529", null);
  assert.match(textOf(unheard.line), /left the chain's validators on Fri 20 Nov\. It rejoins by itself once it's back online and up to date\./);
  // Send, for a computer whose account isn't on the chain yet
  const send = (c) => textOf(X.sendPage({ session: { admin: true, mode: "node", network: "devnet" }, chain: chain(c), awards: awards({ role: "watcher" }), send: { wallet: null, account: ME, phase: "idle", to: "", amt: "", addr: {}, msg: null, req: 0, mostSeen: null, checked: null } }, { rerender() {}, go() {}, flash() {} }, null).main);
  const s = send(OPEN);
  assert.match(s, /Your validator joins the 6529 chain by itself, and earns \$fake6529 from then on\./);
  assert.match(s, /Nothing to do\./);
  assert.ok(![...all(X.sendPage({ session: { admin: true }, chain: chain(OPEN), awards: awards({ role: "watcher" }), send: { account: ME, phase: "idle", addr: {} } }, { rerender() {}, go() {}, flash() {} }, null).main, "a")].some((a) => /Authorize/.test(textOf(a))));
});

test("off the chain's validators with no vote since it joined: it can't rejoin by itself, and the page says how back", () => {
  const key = { code: "9f3a2c71", pubkey: PUB, name: "Mac mini", share: 10000, status: "named" };
  const S = keysState(OPEN, view({ state: "left_roster", auth_version: 3, keys: [key], left_day: D0 + 1 }));
  // a genesis seat that never voted: no vote day, none since it joined
  S.awards = { account: ME, roster: { on: false, since_day: null, last_vote_day: null, left_day: D0 + 1, rejoined_day: null, voted_since_joined: false, listed: false } };
  const t = page(S);
  assert.match(t, /Your validator isn't voting\./);
  assert.match(t, /None of its votes reached the chain since it joined, so it can't rejoin by itself\. Once it's online and connected to other validators, authorize it again on Keys\./);
  assert.match(t, /Open Network/);
  assert.doesNotMatch(t, /rejoins by itself/);
  assert.match(card(S), /Your validator isn't voting, so it can't rejoin by itself\./);
  // just rejoined: back on the chain's list, no vote yet, waiting for the
  // next roster: no action, no "can't"
  S.awards.roster = { ...S.awards.roster, listed: true };
  const back = page(S);
  assert.match(back, /It left on Sat 21 Nov\. It is back in line to validate\. The chain fixes each day's validators at 22:00 UTC the day before\./);
  assert.doesNotMatch(back, /can't rejoin|isn't voting|authorize it again/);
  assert.match(card(S), /Your key is back in line to validate\. The chain fixes each day's validators at 22:00 UTC the day before\./);
  S.awards.roster = { ...S.awards.roster, listed: false };
  // with a vote since: as before
  S.awards.roster = { ...S.awards.roster, last_vote_day: D0 - 1, voted_since_joined: true };
  assert.match(page(S), /It rejoins by itself once it's up to date\./);
  // a node before the field: as before
  delete S.awards.roster.voted_since_joined;
  assert.match(page(S), /It rejoins by itself once it's up to date\./);
  // Awards
  const awards = (o) => ({ account: ME, kind: "address", role: "signer", spendable: "0", vesting: (1000n * E).toString(), next_payout: null, today: null, totals: { earned: (1000n * E).toString(), released: "0", fees_earned: "0", received: "0", sent: "0", fees_paid: "0", forfeited: "0" }, incident: null, as_of: { height: 900, time: NOW, final: false }, keys: [], ...o });
  const np = { day: D0 + 4, date: "2026-11-24", time: (D0 + 4) * 86400000 + 240000, amount: (2650n * E).toString(), first_day: D0, last_day: D0 + 3, expected: true };
  const roster = { on: false, since_day: null, last_vote_day: null, left_day: D0, rejoined_day: null, voted_since_joined: false, listed: false };
  const hl = W.headline({ chain: chain(OPEN), awards: awards({ next_payout: np, roster }) }, "$fake6529", null);
  assert.match(textOf(hl.line), /Your validator left the chain's validators on Fri 20 Nov, and none of its votes reached the chain since it joined, so it can't rejoin by itself\./);
  const rejoined = W.headline({ chain: chain(OPEN), awards: awards({ next_payout: np, roster: { ...roster, last_vote_day: D0 - 2, listed: true } }) }, "$fake6529", null);
  assert.match(textOf(rejoined.line), /Your validator is back in line to validate\. The chain fixes each day's validators at 22:00 UTC the day before\./);
  // the Awards page's action: none while back in line
  const full = (r) => awards({
    next_payout: np, roster: r, spendable: (21n * E).toString(),
    today: { day: D0 + 3, date: "2026-11-23", blocks: 0, votes: 0, estimate: "0", settles_at: NOW + 3600000 },
    totals: { earned: (1021n * E).toString(), released: (21n * E).toString(), fees_earned: "0", received: "0", sent: "0", fees_paid: "0", forfeited: "0" },
  });
  const day = { day: D0 - 1, date: "", award: { total: E.toString(), blocks_part: "0", votes_part: E.toString() }, blocks: 0, released: "0", fees: "0", forfeited: "0", credit_fees: "0", vesting_after: (1000n * E).toString(), settled_height: 10, final: true, off_ms: 0 };
  const page2 = (r) => textOf(W.awardsPage({ chain: chain(OPEN), awards: full(r), awardsDays: { account: ME, days: [day] }, transfers: { transfers: [], more: false } }, null).main);
  assert.match(page2(roster), /Once it's online and connected to other validators, authorize it again on Keys\./);
  const waiting = page2({ ...roster, listed: true });
  assert.match(waiting, /back in line to validate/);
  assert.doesNotMatch(waiting, /authorize it again on Keys/);
});

// The roster's facts follow the join rules with or without a TDH day: a
// key whose votes never reached the chain can't rejoin by itself either
// way, and one back on the list is in line. Only the way back changes:
// before a TDH day the chain refuses a new authorization too, so the page
// asks only for its connection.
test("before a TDH day, a key with no vote since it joined still isn't voting, and nothing asks to authorize again", () => {
  const key = { code: "9f3a2c71", pubkey: PUB, name: "Mac mini", share: 10000, status: "named" };
  const NO = { ...OPEN, tdh: 0 };
  const S = keysState(NO, view({ state: "left_roster", auth_version: 3, keys: [key], left_day: D0 + 1 }));
  S.awards = { account: ME, roster: { on: false, since_day: null, last_vote_day: null, left_day: D0 + 1, rejoined_day: null, voted_since_joined: false, listed: false } };
  const t = page(S);
  assert.match(t, /Your validator isn't voting\./);
  assert.match(t, /None of its votes reached the chain since it joined, so it can't rejoin by itself\. Check that it's online and connected to other validators, on Network\./);
  assert.doesNotMatch(t, /connected to other validators[^]*connected to other validators/, "said once");
  assert.doesNotMatch(t, /authorize it again|next update|rejoins by itself/);
  assert.match(card(S), /Your validator isn't voting, so it can't rejoin by itself\./);
  // back on the list, no vote yet: in line, as with a day applied
  S.awards.roster = { ...S.awards.roster, listed: true };
  assert.match(page(S), /It is back in line to validate\./);
  assert.match(card(S), /Your key is back in line to validate\./);
  // with a vote since: the next update, not by itself
  S.awards.roster = { ...S.awards.roster, listed: false, last_vote_day: D0 - 1, voted_since_joined: true };
  assert.match(page(S), /rejoins? the chain with the next update/);
  assert.doesNotMatch(page(S), /by itself once/);
  // Account: the line and the action
  const roster = { on: false, since_day: null, last_vote_day: null, left_day: D0, rejoined_day: null, voted_since_joined: false, listed: false };
  const np = { day: D0 + 4, date: "2026-11-24", time: (D0 + 4) * 86400000 + 240000, amount: (2650n * E).toString(), first_day: D0, last_day: D0 + 3, expected: true };
  const awards = { account: ME, kind: "address", role: "signer", spendable: (21n * E).toString(), vesting: (1000n * E).toString(), next_payout: np,
    today: { day: D0 + 3, date: "2026-11-23", blocks: 0, votes: 0, estimate: "0", settles_at: NOW + 3600000 },
    totals: { earned: (1021n * E).toString(), released: (21n * E).toString(), fees_earned: "0", received: "0", sent: "0", fees_paid: "0", forfeited: "0" },
    incident: null, as_of: { height: 900, time: NOW, final: false }, keys: [], roster };
  const hl = W.headline({ chain: chain(NO), awards }, "$fake6529", null);
  assert.match(textOf(hl.line), /none of its votes reached the chain since it joined, so it can't rejoin by itself\./);
  const day = { day: D0 - 1, date: "", award: { total: E.toString(), blocks_part: "0", votes_part: E.toString() }, blocks: 0, released: "0", fees: "0", forfeited: "0", credit_fees: "0", vesting_after: (1000n * E).toString(), settled_height: 10, final: true, off_ms: 0 };
  const acct = textOf(W.awardsPage({ chain: chain(NO), awards, awardsDays: { account: ME, days: [day] }, transfers: { transfers: [], more: false } }, null).main);
  assert.match(acct, /Check that it's online and connected to other validators\./);
  assert.doesNotMatch(acct, /authorize it again on Keys|Open Keys/);
});

test("a newer authorization that doesn't name this computer's key: the key joins again by itself once authorized", () => {
  const S = keysState(OPEN, view({ state: "superseded", auth_version: 5, keys: [{ code: "51aa0000", pubkey: "0x" + "22".repeat(48), name: null, share: 10000, status: "named" }] }));
  const t = page(S);
  assert.match(t, /It doesn't name this computer's key\. Authorize the key again on Keys, and it joins by itself\./);
  assert.doesNotMatch(t, /next update/);
  const old = page(keysState({}, S.chainAuth));
  assert.match(old, /It doesn't name this computer's key, which joins with the next update\./);
});

test("left out of the first roster, before the rules' day: each reason names the day", () => {
  const out = (reason) => keysState(SOON, view({ left_out: { reason, tdh_day: 20768 } }), null);
  for (const reason of ["no_grant", "no_key", "pooled_key", "tie", "void", "invalid"]) {
    assert.match(page(out(reason)), /it joins by itself from Tue 24 Nov\./, reason);
  }
  assert.match(page(out("zero_weight")), /Once it holds TDH, it joins by itself from Tue 24 Nov\./);
});

// ---------------------------------------------------------------- rc.24: the chain's own record of the seat
// The wave, 17 Nov: Account said "Your validator joins the chain by itself"
// for an account on the chain since 20770, its named key voting. The page
// reads the chain's own record of the account's named keys (GET /chain/me,
// and GET /chain/authorization's keys NAMED and DROPPED; chainauth.js
// chainSeat): this computer's key named is on the chain; another
// computer's key named, while this computer's key holds the account's daily
// grant (a reinstalled computer whose old key the chain still names), says
// the seat is there and that this computer takes it over by itself.
const C = await import("../assets/chainpage.js");
const MINE = { code: "9f3a2c71", pubkey: PUB, name: "Mac mini", share: 10000, status: "named" };
const OTHER = { code: "51aa0000", pubkey: "0x" + "22".repeat(44) + "51aa0000", name: null, share: 10000, status: "named" };
// GET /awards for the account: a watcher here (none of this computer's keys
// is named), on the chain's validators, with what it earned
function seatedAwards(o = {}) {
  return {
    account: ME, kind: "address", role: "watcher", spendable: (21n * E).toString(), vesting: (1000n * E).toString(), next_payout: null,
    today: { day: D0 + 3, date: "2026-11-23", blocks: 2, votes: 900, estimate: (30n * E).toString(), settles_at: NOW + 3600000 },
    totals: { earned: (1021n * E).toString(), released: (21n * E).toString(), fees_earned: "0", received: "0", sent: "0", fees_paid: "0", forfeited: "0" },
    roster: { on: true, since_day: 20770, last_vote_day: D0 + 3, left_day: null, rejoined_day: null },
    incident: null, as_of: { height: 900, time: NOW, final: false }, keys: [{ code: "51aa0000", name: null, share: "1.0000" }], ...o,
  };
}
const DAY1 = { day: D0 - 1, date: "", award: { total: E.toString(), blocks_part: "0", votes_part: E.toString() }, blocks: 0, released: "0", fees: "0", forfeited: "0", credit_fees: "0", vesting_after: (1000n * E).toString(), settled_height: 10, final: true, off_ms: 0 };
// the Account page's state: this computer's key PUB holds the account's
// daily grant (granted_for), the chain's view of the wallet V
function seatState(c, V, o = {}) {
  const S = keysState(c, V, o.granted === undefined ? ME : o.granted);
  S.awards = o.awards === undefined ? seatedAwards() : o.awards;
  S.awardsDays = { account: ME, days: o.days || [DAY1] };
  S.transfers = { transfers: [], more: false };
  if (o.me !== undefined) S.chainMe = o.me;
  return S;
}
const account = (S) => textOf(W.awardsPage(S, null).main);
const chainHero = (S) => textOf(all(C.chainPage(S, { rerender() {} }).main, "section.hero")[0]);
const SEAT = "Your identity's chain seat is on another computer's key.";

test("rc.24: the chain names this computer's key: Account shows the account, never \"joins the chain\"", () => {
  // the authorization's view names this computer's key; GET /awards reads
  // it as a watcher
  const S = seatState(OPEN, view({ state: "in_roster", auth_version: 3, keys: [MINE], joins_day: 20770 }));
  const t = account(S);
  assert.doesNotMatch(t, /joins the chain|joins with the next update/);
  assert.match(t, /Earned so far/);
  assert.deepEqual(Q.chainSeat(S), { mine: true, wallet: ME });
  assert.doesNotMatch(t, /chain seat is on another computer/);
  // GET /chain/me names the key, and GET /awards has no account yet (404):
  // on the chain, in the hero
  const me = { keys: [{ code: "9f3a2c71", pubkey: PUB, wallet: ME }], wallet: ME };
  const N = seatState(OPEN, view(), { awards: null, me });
  assert.deepEqual(Q.chainSeat(N), { mine: true, wallet: ME });
  const n = account(N);
  assert.match(n, /Your validator is on the chain\./);
  assert.match(n, /The chain names this computer's key for your wallet\. Its awards show here once this computer has read them\./);
  assert.doesNotMatch(n, /joins the chain|joins with/);
  // Keys' line and the chain page, the wallet's view not caught up yet
  assert.match(card(N), /Your validator is on the chain\./);
  assert.doesNotMatch(card(N), /joins the chain|joins with/);
  assert.match(page({ ...N, awards: undefined }), /Your validator is on the chain\. ?The chain names this computer's key for your wallet\./);
  // GET /chain/me with no key named, and no view naming one: as before
  const none = seatState(OPEN, view(), { awards: seatedAwards({ roster: { on: false, since_day: null, last_vote_day: null, left_day: null, rejoined_day: null } }), me: { keys: [{ code: "9f3a2c71", pubkey: PUB, wallet: null }], wallet: ME } });
  assert.equal(Q.chainSeat(none), null);
  assert.match(account(none), /Your validator joins the chain by itself\./);
});

test("rc.24: the seat on another computer's key: Account, Keys, the chain's page and Chain say this computer takes it over by itself", () => {
  const V = view({ state: "in_roster", auth_version: 3, keys: [OTHER], joins_day: 20770 });
  const S = seatState(OPEN, V);
  // Account: the account's figures, the seat's line first, never "joins"
  const t = account(S);
  assert.doesNotMatch(t, /joins the chain|joins with the next update/);
  assert.match(t, /Earned so far/);
  assert.match(t, new RegExp(`${SEAT} This computer takes it over by itself\\.`));
  assert.deepEqual(Q.chainSeat(S), { mine: false, wallet: ME, from: null, joins: false });
  assert.equal(Q.seatLine(S), `${SEAT} This computer takes it over by itself.`);
  // nothing earned yet: the hero says it
  const first = seatState(OPEN, V, { awards: seatedAwards({ spendable: "0", vesting: "0" }), days: [] });
  const f = account(first);
  assert.match(f, /Your identity's chain seat is on another computer\./);
  assert.match(f, /This computer takes it over by itself\. Daily TDH signing goes on as before\./);
  assert.match(f, /Nothing to do\./);
  assert.doesNotMatch(f, /joins the chain|joins with/);
  // Keys: the line, with the calm mark, no "Validating since"
  const k = card(S);
  assert.match(k, new RegExp(`${SEAT} This computer takes it over by itself\\.`));
  assert.doesNotMatch(k, /Validating since|It makes blocks and votes/);
  assert.equal(Q.chainStanding(S).elsewhere, true);
  // the chain's page for the wallet: not validating here, no steps
  const p = page(S);
  assert.match(p, /Not validating/);
  assert.match(p, /Your identity's chain seat is on another computer\. ?This computer takes it over by itself\./);
  assert.match(p, /Daily TDH signing goes on as before\./);
  assert.doesNotMatch(p, /vote on the chain\.|Voting and earning/);
  // Chain: this computer isn't validating; the line says how it takes over
  assert.equal(C.validating(S), false);
  const ch = chainHero(S);
  assert.match(ch, /Not validating\./);
  assert.match(ch, new RegExp(SEAT));
  // Send: the account's balance sends as Account shows it, never "joins"
  const send = textOf(X.sendPage({ ...S, send: { wallet: null, account: ME, phase: "idle", to: "", amt: "", addr: {}, msg: null, req: 0, mostSeen: null, checked: null } }, { rerender() {}, go() {}, flash() {} }, null).main);
  assert.doesNotMatch(send, /joins the 6529 chain|Nothing to send yet/);
});

test("rc.24: how this computer takes the seat over follows the join rules, the TDH days and whether it follows the chain", () => {
  const V = view({ state: "in_roster", auth_version: 3, keys: [OTHER], joins_day: 20770 });
  const line = (c, o = {}) => { const S = seatState(c, V); Object.assign(S.chain, o); return Q.takesOver(S); };
  assert.equal(line(OPEN), "This computer takes it over by itself.");
  assert.equal(line(OPEN, { state: "stalled" }), "This computer takes it over by itself.", "following, blocks not final");
  // not following here: only once it does (chain-node joiner: "while the node follows the chain")
  assert.equal(line(OPEN, { state: "no_peers" }), "This computer takes it over by itself once it follows the chain.");
  assert.equal(line(OPEN, { state: "catching_up" }), "This computer takes it over by itself once it follows the chain.");
  // the join rules' day to come
  assert.equal(line(SOON), "From Tue 24 Nov this computer takes it over by itself.");
  // before the chain applies a TDH day: the switch where it names one, else the next update
  assert.equal(line({ ...OPEN, tdh: 0 }), "This computer takes it over with the next update.");
  const at = Date.UTC(2026, 10, 27, 21, 0);
  assert.equal(line({ ...OPEN, tdh: 0 }, { tdh_days: { from_ms: at, follows: true } }), "This computer takes it over by itself when the chain starts taking in TDH days, on Fri 27 Nov about 21:00 UTC unless it's called off.");
  assert.equal(line({}), "This computer takes it over with the next update.", "no join rules");
  // lapsed with the seat elsewhere: the seat's line, not "rejoins by itself"
  const L = seatState(OPEN, view({ state: "left_roster", auth_version: 3, keys: [OTHER], left_day: D0 + 1 }));
  assert.match(card(L), new RegExp(`${SEAT} This computer takes it over by itself\\.`));
  assert.doesNotMatch(card(L), /rejoins by itself/);
});

test("rc.24: the seat's line only where the chain's record says so", () => {
  const V = view({ state: "in_roster", auth_version: 3, keys: [OTHER], joins_day: 20770 });
  // this computer's key holds no grant of the account: no claim to take over
  for (const granted of [null, "0x5eed0000000000000000000000000000000000ab"]) {
    const S = seatState(OPEN, V, { granted });
    assert.equal(Q.chainSeat(S), null, String(granted));
    assert.doesNotMatch(card(S), /chain seat/, String(granted));
  }
  // the node reads this computer's key as named (GET /awards signer): never the seat's line
  const signer = seatState(OPEN, V, { awards: seatedAwards({ role: "signer" }) });
  assert.equal(Q.chainSeat(signer).mine, true);
  assert.doesNotMatch(account(signer) + card(signer), /chain seat/);
  // GET /chain/me names this computer's key: on the chain
  const named = seatState(OPEN, V, { me: { keys: [{ code: "9f3a2c71", pubkey: PUB, wallet: ME }], wallet: ME } });
  assert.equal(Q.chainSeat(named).mine, true);
  assert.doesNotMatch(card(named), /chain seat/);
  // no key named at all, an authorization not applied yet, or status not read: nothing to say
  assert.equal(Q.chainSeat(seatState(OPEN, view({ state: "in_roster", keys: [{ ...OTHER, status: "dropped" }] }))), null);
  assert.equal(Q.chainSeat(seatState(OPEN, view({ state: "sent", keys: [OTHER] }))), null);
  const unread = seatState(OPEN, V);
  unread.status = undefined;
  assert.equal(Q.chainSeat(unread), null);
  // the wallet's own chain signing on: as before
  Q.setChainSigning(true);
  try {
    assert.doesNotMatch(card(seatState(OPEN, V)), /chain seat/);
  } finally {
    Q.setChainSigning(false);
  }
});

test("rc.24: Send and Chain follow the seat: a watcher's account the chain seats sends; one it doesn't still waits", () => {
  const sendText = (S) => textOf(X.sendPage({ ...S, send: { wallet: null, account: ME, phase: "idle", to: "", amt: "", addr: {}, msg: null, req: 0, mostSeen: null, checked: null } }, { rerender() {}, go() {}, flash() {} }, null).main);
  // this computer's key named (GET /chain/me), GET /awards a watcher's view: the send flow
  const mine = seatState(OPEN, view({ state: "in_roster", auth_version: 3, keys: [MINE] }), { me: { keys: [{ code: "9f3a2c71", pubkey: PUB, wallet: ME }], wallet: ME } });
  assert.match(sendText(mine), /No wallet in this browser\.|Wallets in this browser/);
  assert.equal(C.validating(mine), true, "the chain names this computer's key");
  // the seat on another computer's key: the same flow for the account's balance
  const other = seatState(OPEN, view({ state: "in_roster", auth_version: 3, keys: [OTHER] }));
  assert.match(sendText(other), /No wallet in this browser\.|Wallets in this browser/);
  // the awards' account isn't the one the chain seats: nothing to send
  // from here, and Send says the seat as Account does (review, 18 Nov)
  const elsewhere = seatState(OPEN, view({ state: "in_roster", auth_version: 3, keys: [OTHER] }), { awards: seatedAwards({ account: "0x5eed0000000000000000000000000000000000ab" }) });
  const es = sendText(elsewhere);
  assert.match(es, new RegExp(`Nothing to send yet\\. ${SEAT} This computer takes it over by itself\\.`));
  assert.doesNotMatch(es, /joins the 6529 chain/);
  assert.match(account(elsewhere), /Your identity's chain seat is on another computer\. ?This computer takes it over by itself\./, "the hero says the seat, never joins");
  // this computer's key named, the awards' account another: on the chain, both
  const mineElse = seatState(OPEN, view({ state: "in_roster", auth_version: 3, keys: [MINE] }), { awards: seatedAwards({ account: "0x5eed0000000000000000000000000000000000ab" }) });
  assert.match(sendText(mineElse), /Nothing to send yet\. Your validator is on the chain\. Its awards show on Balance once this computer has read them\./);
  assert.match(account(mineElse), /Your validator is on the chain\./);
  // Keys' line for this computer's key named before the wallet's view says so: the green mark, no link to sign
  const early = seatState(OPEN, view(), { me: { keys: [{ code: "9f3a2c71", pubkey: PUB, wallet: ME }], wallet: ME } });
  const w = Q.chainStanding(early);
  assert.equal(w.words, "Your validator is on the chain.");
  assert.equal(w.link, null);
  assert.equal(w.elsewhere, false);
});

// ---------------------------------------------------------------- rc.24 review fixes (18 Nov)
const KID = "0x" + "9f".repeat(32);
const OTHER_ID = "0x" + "22".repeat(32);
const W2 = "0x5eed0000000000000000000000000000000000ab";
const SEATED_V = () => view({ state: "in_roster", auth_version: 3, keys: [OTHER], joins_day: 20770 });
// The day after a reinstall (state c0): the new daily grant names this
// computer's key and counts from the next day, so the key holds no grant
// today (granted_for null) and stands AUTHORIZED_LATER (node-api status.rs
// KeyView: standing, authorized_by, auth_version, counts_from_day).
function c0(o = {}, c = OPEN) {
  const S = seatState(c, SEATED_V(), { granted: null });
  Object.assign(S.status.keys[0], { key: { pubkey: PUB, label: "Mac mini", key_id: KID }, standing: "AUTHORIZED_LATER", authorized_by: ME, auth_version: 5, counts_from_day: D0 + 4 }, o);
  return S;
}

test("rc.24 review: the day after a reinstall, the new grant counting from tomorrow, the pages say the seat and its day", () => {
  const S = c0();
  // Account: the account's figures and the line with the grant's day, never "joins"
  const t = account(S);
  assert.match(t, new RegExp(`${SEAT} From Tue 24 Nov this computer takes it over by itself\\.`));
  assert.doesNotMatch(t, /joins the chain|joins with the next update/);
  assert.deepEqual(Q.chainSeat(S), { mine: false, wallet: ME, from: D0 + 4, joins: false });
  // Keys, the chain's page and Chain say the same
  assert.match(card(S), new RegExp(`${SEAT} From Tue 24 Nov this computer takes it over by itself\\.`));
  assert.doesNotMatch(card(S), /Validating since/);
  assert.match(page(S), /Your identity's chain seat is on another computer\. ?From Tue 24 Nov this computer takes it over by itself\./);
  assert.match(chainHero(S), /Not validating\./);
  // nothing earned yet: the hero
  const first = c0();
  first.awards = seatedAwards({ spendable: "0", vesting: "0" });
  first.awardsDays = { account: ME, days: [] };
  assert.match(account(first), /Your identity's chain seat is on another computer\. ?From Tue 24 Nov this computer takes it over by itself\./);
  // not following the chain here: once it does
  const off = c0();
  off.chain.state = "no_peers";
  assert.equal(Q.takesOver(off), "From Tue 24 Nov this computer takes it over by itself once it follows the chain.");
  // the join rules' day after the grant's: the later of the two
  assert.equal(Q.takesOver(c0({ counts_from_day: D0 + 4 }, { pending: [{ rule_version: 2, day: D0 + 5, date: "2026-11-25", slot: 9000, time: (D0 + 5) * 86400000 }] })), "From Wed 25 Nov this computer takes it over by itself.");
  // the grant's day come, the status not caught up yet: no day
  assert.equal(Q.takesOver(c0({ counts_from_day: D0 + 3 })), "This computer takes it over by itself.");
});

test("rc.24 review: the takeover is claimed only for a grant newer than the chain's record, of the same wallet", () => {
  // joiner.rs sends a grant whose authVersion is above the account's on the chain
  for (const v of [3, 2]) assert.equal(Q.chainSeat(c0({ auth_version: v })), null, `authVersion ${v} against the record's 3`);
  assert.notEqual(Q.chainSeat(c0({ auth_version: 4 })), null);
  // another wallet's grant, or a key with no grant at all
  assert.equal(Q.chainSeat(c0({ authorized_by: W2 })), null);
  assert.equal(Q.chainSeat(c0({ standing: "NONE", authorized_by: null, auth_version: null, counts_from_day: null })), null);
  assert.doesNotMatch(card(c0({ auth_version: 3 })), /chain seat/);
  // a key holding today's grant, no newer than the record: no claim either
  const S = seatState(OPEN, SEATED_V());
  S.status.keys[0].auth_version = 3;
  assert.equal(Q.chainSeat(S), null);
  S.status.keys[0].auth_version = 4;
  assert.deepEqual(Q.chainSeat(S), { mine: false, wallet: ME, from: null, joins: false });
});

test("rc.24 review: a second computer whose grant names both keys joins the seat beside the other's", () => {
  // its share in today's grant (KeyView.share) below the whole
  const S = seatState(OPEN, SEATED_V());
  S.status.keys[0].share = 5000;
  assert.equal(Q.chainSeat(S).joins, true);
  assert.equal(Q.seatLine(S), `${SEAT} This computer joins it by itself.`);
  assert.match(account(S), new RegExp(`${SEAT} This computer joins it by itself\\.`));
  assert.match(card(S), /This computer joins it by itself\./);
  assert.match(page(S), /This computer joins it by itself\./);
  assert.doesNotMatch(account(S) + card(S) + page(S), /takes it over/);
  // the day after: the new grant's own list (KeysView grants, by wallet and authVersion)
  const grant = (keys) => ({ keys: [], account_keys: [], grants: [{ account: ME, auth_version: 5, grant_hash: "0x" + "ab".repeat(32), ref_block_number: 1, state: "SUBMITTED", keys }] });
  const both = c0();
  both.keys = grant([[KID, 4000], [OTHER_ID, 6000]]);
  assert.equal(Q.takesOver(both), "From Tue 24 Nov this computer joins it by itself.");
  // a grant of this key alone takes it over, whatever an older share said
  const alone = c0({ share: 5000 });
  alone.keys = grant([[KID, 10000]]);
  assert.equal(Q.takesOver(alone), "From Tue 24 Nov this computer takes it over by itself.");
  // the switch's words and the next update keep the verb
  const sw = seatState({ ...OPEN, tdh: 0 }, SEATED_V());
  sw.status.keys[0].share = 5000;
  assert.equal(Q.takesOver(sw), "This computer joins it with the next update.");
});

test("rc.24 review: the chain's record of the wallet unknown (asked, or a 503): Account and Send read the chain, never \"joins\"", () => {
  const sendText = (S) => textOf(X.sendPage({ ...S, send: { wallet: null, account: ME, phase: "idle", to: "", amt: "", addr: {}, msg: null, req: 0, mostSeen: null, checked: null } }, { rerender() {}, go() {}, flash() {} }, null).main);
  // the read failed (app.js authFailed: chainAuthUnknown), GET /awards fine
  const failed = seatState(OPEN, undefined);
  failed.chainAuthUnknown = true;
  for (const t of [account(failed), sendText(failed)]) {
    assert.match(t, /Reading the 6529 chain…/);
    assert.doesNotMatch(t, /joins the (6529 )?chain/);
  }
  // asked and not answered yet
  const asked = seatState(OPEN, undefined);
  asked.chainAuthAsked = true;
  assert.match(account(asked), /Reading the 6529 chain…/);
  assert.match(sendText(asked), /Reading the 6529 chain…/);
  // no account on the chain's side yet (GET /awards 404): the same
  const none = seatState(OPEN, undefined, { awards: null });
  none.chainAuthUnknown = true;
  assert.match(account(none), /Reading the 6529 chain…/);
  // GET /chain/me names this computer's key: on the chain, read or not
  const named = seatState(OPEN, undefined, { me: { keys: [{ code: "9f3a2c71", pubkey: PUB, wallet: ME }], wallet: ME } });
  named.chainAuthUnknown = true;
  assert.match(account(named), /Earned so far/);
  // an older read of the record still names the seat: its words
  const older = seatState(OPEN, SEATED_V());
  older.chainAuthUnknown = true;
  assert.match(account(older), new RegExp(SEAT));
  // a 404 is no authorization: as before, it joins by itself
  const no = seatState(OPEN, null, { awards: seatedAwards({ roster: { on: false, since_day: null, last_vote_day: null, left_day: null, rejoined_day: null } }) });
  no.chainAuthAsked = true;
  assert.match(account(no), /Your validator joins the chain by itself\./);
  assert.match(sendText(no), /Nothing to send yet\. Your validator joins the 6529 chain by itself/);
});

test("rc.24 review: the seat's words only for the wallet the chain's record is of", () => {
  const V = SEATED_V();
  const S = seatState(OPEN, V);
  assert.equal(Q.seatElsewhere(S, V), true);
  // the chain's page showing another wallet's view (one just signed,
  // cauth.done): that wallet's own words, never this record's seat
  const D = view({ wallet: W2, state: "in_roster", auth_version: 4, keys: [OTHER] });
  assert.equal(Q.seatElsewhere(S, D), false);
  S.cauth = { ...S.cauth, done: D };
  const p = page(S);
  assert.doesNotMatch(p, /chain seat/);
  assert.match(p, /votes on the chain\./);
});
