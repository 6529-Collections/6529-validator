// rc.16: Awards and Send while the node hasn't read the chain yet. Since
// C2's fix the chain's routes answer 503 before the engine's first read
// (404 only on a node with no chain), and app.js clears the awards only on
// a 404, so an unread answer leaves S.awards undefined. Neither page may
// then guess at the holder's place ("joins with the next update") or say
// the release doesn't run the chain; Send names a chain that is off,
// stopped or catching up whatever the awards read gave.
//
//   node --test crates/node-ui/tools/wait16.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf } from "./dom.mjs";

installDom();
const W = await import("../assets/awards.js");
const X = await import("../assets/send.js");

const NET = "0x" + "4e".repeat(32);
const chain = (o = {}) => ({ state: "live", reason: null, proposes: true, proposes_why: null, start_day: 20770, network_id: NET, registry_domain: "0x" + "ab".repeat(32), head: null, finalized: null, catch_up: null, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true }, switch: null, rules: { vest_divisor: 91, vest_dust: "1000000000000000000" }, fees: { base: [], transfer_estimate: "284000000000000000", transfer_most: "568000000000000000" }, ...o });
// a seated, registered validator: its key counts on the daily side
const base = (c, awards) => ({ session: { admin: true, mode: "node", network: "devnet" }, status: { today: 20770, keys: [{ key: { pubkey: "0x" + "9f".repeat(48) }, granted_for: "0x7a3f00000000000000000000000000000000c91e" }] }, chain: c, awards });
const awardsText = (S) => textOf(W.awardsPage(S, null).main);
const sendText = (S) => textOf(X.sendPage(S, { rerender() {}, go() {}, flash() {} }, null).main);
const GUESSES = /joins (the 6529 chain )?with the next update|doesn't run the (6529 )?chain|Authorize your validator first/;

test("Awards before T0, unread: when the chain starts, never a guess at the holder's place", () => {
  // T0 from the genesis (ChainView.start_time), the time as the page writes every time
  const t = awardsText(base(chain({ state: "before_start", start_time: 20770 * 86400000 + 11 * 3600000 }), undefined));
  assert.match(t, /The 6529 chain starts Fri 13 Nov at 11:00 UTC\./);
  // a node before the field: the day alone
  assert.match(awardsText(base(chain({ state: "before_start" }), undefined)), /The 6529 chain starts \w{3} \d+ \w{3}\./);
  assert.match(t, /This page shows what your validator earns once the chain runs\./);
  assert.doesNotMatch(t, GUESSES);
  // no network announced yet keeps its own words (unchanged)
  assert.doesNotMatch(awardsText(base(chain({ state: "before_start", network_id: null }), null)), /joins with the next update/);
});

test("Awards live, no peers or stalled, unread: reading the chain, never a guess", () => {
  for (const state of ["live", "no_peers", "stalled"]) {
    const t = awardsText(base(chain({ state }), undefined));
    assert.match(t, /Reading the 6529 chain…/, state);
    assert.doesNotMatch(t, GUESSES, state);
  }
});

test("Send names a chain that is off, stopped or catching up, whatever the awards read gave", () => {
  for (const a of [undefined, null]) {
    for (const [o, re] of [
      [{ state: "off", reason: "error" }, /The chain isn't running here, so nothing can be sent from this computer now\./],
      [{ state: "off", reason: "config" }, /The chain isn't running here/],
      [{ state: "stopped", reason: "release_too_old" }, /The chain isn't running here/],
      [{ state: "catching_up" }, /This computer is catching up with the chain\. Send opens once it has the latest blocks\./],
    ]) {
      const t = sendText(base(chain(o), a));
      assert.match(t, re, `${o.state} ${a}`);
      assert.doesNotMatch(t, /Reading the 6529 chain…/, `${o.state} ${a}: never loading for ever`);
      assert.doesNotMatch(t, GUESSES, `${o.state} ${a}`);
    }
  }
});

test("Send before T0 says when sending opens; live and unread reads; no account of its own is nothing to send, never no chain", () => {
  const pre = sendText(base(chain({ state: "before_start", start_time: 20770 * 86400000 + 11 * 3600000 }), undefined));
  assert.match(pre, /Sending opens when the 6529 chain starts, on Fri 13 Nov at 11:00 UTC\./);
  assert.match(sendText(base(chain({ state: "before_start" }), undefined)), /Sending opens when the 6529 chain starts, on \w{3} \d+ \w{3}\./);
  assert.doesNotMatch(pre, GUESSES);
  assert.match(sendText(base(chain({ state: "live" }), undefined)), /Reading the 6529 chain…/);
  assert.match(sendText(base(chain({ state: "no_peers" }), undefined)), /Reading the 6529 chain…/);
  // a node with the chain but no account of its own (404): as a watcher, never "doesn't run the chain"
  const none = sendText(base(chain({ state: "live" }), null));
  assert.match(none, /Nothing to send yet\./);
  assert.doesNotMatch(none, /doesn't run the 6529 chain/);
  // a node with no chain at all keeps its own words
  assert.match(sendText(base(null, null)), /Send isn't here yet\. This release of the validator doesn't run the 6529 chain\./);
});

test("before T0, a validator the genesis seated (in_roster from the first day) validates from the first day, never earning yet", async () => {
  const Q = await import("../assets/chainauth.js");
  const start = Math.floor(Date.now() / 86400000);
  const seated = { wallet: "0x7a3f00000000000000000000000000000000c91e", state: "in_roster", auth_version: 1795000000000, tdh: { day: start - 1, date: "", wallet_tdh: null, counted: "1843211" }, other_wallets: [], keys: [{ code: "9f3a2c71", pubkey: "0x" + "9f".repeat(44) + "9f3a2c71", name: "Mac mini", share: 10000, status: "named" }], joins_day: start, full_weight_day: start, first_spendable_day: null, cut_time: null, id: null, height: 0, left_day: null, left_out: null };
  const aw = { account: seated.wallet, kind: "address", role: "signer", spendable: "0", vesting: "0", today: null, next_payout: null, roster: { on: true, since_day: start, last_vote_day: null, left_day: null, rejoined_day: null }, totals: { earned: "0", released: "0", fees_earned: "0", received: "0", sent: "0", fees_paid: "0", forfeited: "0" }, incident: null, as_of: { height: 0, time: Date.now(), final: true }, keys: [] };
  for (const [joins, re] of [[start, /Your key validates from today, \w{3} \d+ \w{3} at 11:00 UTC, the chain's first day\./], [start + 1, /Your key validates from tomorrow, \w{3} \d+ \w{3} at 11:00 UTC, the chain's first day\./]]) {
    const S = { ...base(chain({ state: "before_start", start_day: joins, start_time: joins * 86400000 + 11 * 3600000 }), aw), chainAuth: { ...seated, joins_day: joins }, awardsDays: { days: [] } };
    const t = awardsText(S);
    assert.match(t, re, String(joins - start));
    assert.match(t, /It earns from that day\./);
    assert.doesNotMatch(t, /earning today|joins the chain|Everyone who signed before it starts/, String(joins - start));
    // Keys' line and the chain page say the same
    assert.match(textOf(Q.chainKeysCard(S)), /Validating from the chain's first day, \w{3} \d+ \w{3} at 11:00 UTC\./);
    const page = textOf(Q.chainAuthPage({ ...S, cauth: undefined }, { rerender() {}, go() {}, flash() {} }).main);
    assert.match(page, /validates from the chain's first day\./);
    assert.match(page, /earns from \w{3} \d+ \w{3} at 11:00 UTC\./);
    assert.doesNotMatch(page, /been validating since|vote on the chain\.|roster/);
  }
  const live = { ...base(chain({ state: "live", start_day: start }), aw), chainAuth: { ...seated, joins_day: start }, awardsDays: { days: [] } };
  assert.match(awardsText(live), /Your validator can earn by voting without making a block\./);
  assert.match(awardsText(live), /The network’s daily award budget For votes 50% For blocks 50%/);
  assert.doesNotMatch(awardsText(live), /is earning today/);
  for (const state of ["no_peers", "stalled"]) {
    const stale = { ...live, chain: { ...live.chain, state } };
    assert.doesNotMatch(awardsText(stale), /is earning today|daily award budget|can earn by voting/);
  }
  const inactive = { ...live, awards: { ...aw, roster: { ...aw.roster, on: false } } };
  assert.doesNotMatch(awardsText(inactive), /is earning today|daily award budget|can earn by voting/);
  const early = { ...live, chainAuth: undefined, awards: { ...aw, today: { estimate: "25000000000000000000", settles_at: 0 } } };
  assert.match(awardsText(early), /Today so far · About 25/);
  assert.doesNotMatch(awardsText(early), /Earliest settlement|is earning today/);
});

test("the fake node's off-after-an-error story: Send and Awards say the chain isn't running, with the awards unread (503)", async () => {
  const { readFileSync } = await import("node:fs");
  const F = JSON.parse(readFileSync(new URL("./fakechain.json", import.meta.url), "utf8"));
  const s = F.stories.awardsofferror;
  assert.equal(s.chain.state, "off");
  assert.equal(s.chain.reason, "error");
  // the fake answers /awards with 503 here: app.js leaves the awards unread
  const S = base(s.chain, undefined);
  assert.match(sendText(S), /The chain isn't running here, so nothing can be sent from this computer now\./);
  assert.doesNotMatch(sendText(S), /Reading the 6529 chain…/);
  assert.match(awardsText(S), /The chain isn't running here\./);
});
