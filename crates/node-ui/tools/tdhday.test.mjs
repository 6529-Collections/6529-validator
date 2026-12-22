// rc.6, on the TDH card ("why saturdays figure and not
// mondays"): the newest day the computer knows, the network's newest
// agreed day once it has one, the figure built into the release before.
// The title and the line, word for word.
//
//   node --test crates/node-ui/tools/tdhday.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf } from "./dom.mjs";
import { DAY, rec, status, state } from "./fixtures.mjs";

installDom();
const V = await import("../assets/views.js");
// Mainnet's signed TDH starts Sun 8 Nov (cycle 20765): a total shows only
// from then on (one TDH, the burn addresses included; rc.13).
const FROM = 20765;

function night(network, o = {}) {
  const today = FROM + 1;
  const st = status({ today, now: today * DAY + 20 * 3600, history: "NONE", cycles: [rec(today, "OPEN")] });
  if (o.from !== null) st.network.signed_tdh_from = FROM;
  const S = state(st);
  if (network) Object.assign(S.network, network);
  return S;
}

test("before it reaches another validator: the release's own figure, a day from the switch on, with its day", () => {
  const S = night();
  assert.deepEqual(V.tdhFigure(S), { ...V.BUNDLED, agreed: false });
  assert.ok(V.BUNDLED.day >= FROM, "the release carries a total that counts the burn addresses");
  const t = textOf(V.checkingCard(S, V.machine(S)));
  assert.match(t, /^6529 Network's TDH for Sun 8 Nov 2,138,433,539 TDH TDH is spread across 10,272 identities\. Your validator will verify it\. How\? It comes with this version of the validator\./);
  assert.doesNotMatch(t, /2,113,960,865|burn/);
});

test("once the network's newest agreed day is checked: that day, its total and its accounts", () => {
  const S = night({ newest_agreed_header: { cycle_day: FROM + 1, total_tdh: 2117149471, identity_count: 10301 } });
  assert.deepEqual(V.tdhFigure(S), { day: FROM + 1, tdh: 2117149471, accounts: 10301, agreed: true });
  const t = textOf(V.checkingCard(S, V.machine(S)));
  assert.match(t, /^6529 Network's TDH for Mon 9 Nov 2,117,149,471 TDH TDH is spread across 10,301 identities\. Your validator will verify it\. How\? The network's validators agreed on this total\./);
  // an older day than the release's never replaces it
  assert.equal(V.tdhFigure(night({ newest_agreed_header: { cycle_day: V.BUNDLED.day - 1, total_tdh: 1, identity_count: 1 } })).agreed, false);
  // nor a header without its figures
  assert.equal(V.tdhFigure(night({ newest_agreed_header: { cycle_day: FROM + 1 } })).agreed, false);
});

test("a network with one chain: its totals leave the burn addresses out, so none shows", () => {
  const S = night({ newest_agreed_header: { cycle_day: FROM + 1, total_tdh: 2117149471, identity_count: 10301 } }, { from: null });
  assert.doesNotMatch(textOf(V.checkingCard(S, V.machine(S))), /2,117,149,471|burn/);
});

test("Today's getting-ready view shows the same card", () => {
  const S = night({ newest_agreed_header: { cycle_day: FROM + 1, total_tdh: 2117149471, identity_count: 10301 } });
  S.status.keys[0].granted_for = "0x7a3f00000000000000000000000000000000c91e";
  const v = V.today(S, { rerender() {}, control: async () => ({}) });
  const t = textOf(v.main);
  assert.match(t, /6529 Network's TDH for Mon 9 Nov 2,117,149,471 TDH TDH is spread across 10,301 identities\. Your validator will verify it\./);
  assert.doesNotMatch(t, /6529\.io's TDH for|You'll check it yourself/);
});
