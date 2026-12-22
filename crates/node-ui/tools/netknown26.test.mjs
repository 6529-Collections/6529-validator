// rc.26 (22 Nov): anything a page says about the network or an
// account comes from synced chain state or final certificates, never from
// what this computer happened to see while it was on. Where it doesn't
// know, it says so ("not known here"), and an unknown is never shown or
// counted as a miss. The audit's rows 1, 3, 4, 5 and 6
// (chain-sourced-pages.md): Network's days signed, "Last signed" and
// "Signing since"; its today mark after the close; where a validator runs
// and how many said; History's network column on a past day; Keys' line
// for a computer with no report here.
//
//   node --test crates/node-ui/tools/netknown26.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, KEY_ID, PUB, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const N = await import("../assets/network.js");
const L = await import("../assets/lib.js");

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const CLOUD = "0x5eed0000000000000000000000000000000000ab";

// A validator as node members.rs sends it; by default every day since the
// network's first is known here and it signed each.
function machine(o) {
  return {
    key_id: "0x" + o.code.repeat(8), code: o.code, weight: o.weight ?? 100, own: !!o.own, today: o.today || "SIGNED", signed_unix: null,
    first_signed_day: o.first === undefined ? D1 : o.first, first_signed_sure: o.sure ?? true,
    last_signed_day: o.last === undefined ? T : o.last, unknown_after_last: o.after === undefined ? 0 : o.after,
    signed_7: o.s7 ?? 7, signed_30: o.s30 ?? 13, known_7: o.k7 ?? 7, known_30: o.k30 ?? 13, unknown_7: o.u7 ?? 0, unknown_30: o.u30 ?? 0,
    link: null, report: o.report === null ? null : { cycle_day: T - 1, infrastructure: "rack", continent: "EUROPE", country: "DE", state: null, metro: null, software: "0.1.0-rc.26", source_class: "VERIFIED", ...(o.report || {}) },
    ...(o.listed != null ? { listed_from: o.listed } : {}),
  };
}

// A laptop, off from T - 4 to T - 2: it holds the signers of T - 7
// to T - 5 and of T - 1. The cloud computer signed every day; another
// validator stopped after T - 5 and isn't heard from today; one more, new,
// first heard of on T - 1.
function laptop(o = {}) {
  store.clear();
  const off = { k7: 4, u7: 3, k30: 10, u30: 3 };
  const members = {
    cycle_day: T, w: 1000, signers_from: D1,
    accounts: [
      { wallet: CLOUD, tdh: 500, weight: 500, own: false, machines: [machine({ code: "c10ad001", weight: 500, s7: 4, s30: 10, ...off })] },
      { wallet: "0xb07a00000000000000000000000000000000e4d2", tdh: 300, weight: 300, own: false, machines: [machine({ code: "0ff1e2e3", weight: 300, today: o.today || "NOT_YET", s7: 3, s30: 9, ...off, last: T - 5, after: 3 })] },
      { wallet: "0x1ace00000000000000000000000000000000beef", tdh: 200, weight: 200, own: false, machines: [machine({ code: "9e3b1c22", weight: 200, s7: 1, s30: 1, ...off, first: T - 1, sure: false, last: T - 1 })] },
    ],
  };
  const st = status({ today: T, now: T * DAY + (o.hour ?? 15) * 3600, grantedFor: ACCOUNT, peers: 3, cycles: [rec(T, "SIGNED", { computed: true, cert: cert(T, { acc: 2, keys: 3, signed: 2, sw: 70 }) })] });
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  S.network = { ...S.network, cycle_day: T, accounts: 3, keys: 3, w: 1000, members, connections: [], history_held: true, first_day: D1, first_day_exact: true };
  return S;
}
const rowOf = (S, code) => textOf(all(P.network(S, actions()).main, "li.mrow").find((r) => textOf(r).includes(code)));

test("days this computer doesn't know are counted neither way: '4 of 4 known', never '4 of 7'", () => {
  const S = laptop();
  const row = rowOf(S, "c10ad001");
  assert.match(row, /Last 7 days: 4 of 4 known ?, 3 not known here /);
  assert.doesNotMatch(row, /4 of 7|of the last 7/);
  // the full words on hover, as Keys says them
  const cell = all(all(P.network(S, actions()).main, "li.mrow").find((r) => textOf(r).includes("c10ad001")), "div.mdays")[0];
  assert.equal(all(cell, "span[title]")[0].getAttribute("title"), "4 of 4 known days signed, 3 not known here");
  // the counts themselves
  assert.deepEqual(N.daysOf({ signed_7: 6, known_7: 7, unknown_7: 0 }, 7), { text: "6 of 7", full: "6 of 7", known: 7, unknown: 0 });
  assert.equal(N.daysOf({ signed_7: 4, known_7: 4, unknown_7: 3 }, 7).text, "4 of 4 known");
  assert.equal(N.daysOf({ signed_7: 1, known_7: 1, unknown_7: 6 }, 7).full, "1 of 1 known day signed, 6 not known here");
  // none known: said so, never "0 of"
  assert.equal(N.daysOf({ signed_7: 0, known_7: 0, unknown_7: 7 }, 7).text, "Not known here");
  assert.equal(N.daysOf({ signed_7: 0, known_7: 0, unknown_7: 0 }, 7), null);
  const blind = laptop();
  Object.assign(blind.network.members.accounts[0].machines[0], { signed_7: 0, known_7: 0, unknown_7: 7 });
  assert.match(rowOf(blind, "c10ad001"), /Last 7 days: Not known here /);
  // a day known and not signed still counts against it
  const missed = laptop();
  Object.assign(missed.network.members.accounts[0].machines[0], { signed_7: 3, known_7: 7, unknown_7: 0 });
  assert.match(rowOf(missed, "c10ad001"), /Last 7 days: 3 of 7 /);
});

test("'Last signed' names no day as the newest while later days are not known here", () => {
  const S = laptop();
  S.netOpen = new Set(S.network.members.accounts.flatMap((a) => a.machines.map((k) => k.key_id)));
  const t = words(P.network(S, actions()));
  assert.match(t, new RegExp(`Last signed ${L.dayDate(T - 5)}; 3 later days not known here`));
  assert.match(t, new RegExp(`Last signed ${L.dayDate(T)} Where`), "every day after it known: the day alone");
  const k = (o) => N.lastSignedOf({ last_signed_day: T - 2, unknown_after_last: 0, ...o });
  assert.equal(k({ unknown_after_last: 1 }), `${L.dayDate(T - 2)}; 1 later day not known here`);
  assert.equal(k({}), L.dayDate(T - 2));
  // none signed here: "Not yet" only when every day it could sign is known
  assert.equal(k({ last_signed_day: null, unknown_after_last: 0 }), "Not yet");
  assert.equal(k({ last_signed_day: null, unknown_after_last: 2 }), "Not known here");
  assert.equal(k({ last_signed_day: null, unknown_after_last: null }), "Not known here");
});

test("'Signing since' a day that is only the first one known here says 'On or before'", () => {
  const S = laptop();
  const row = rowOf(S, "9e3b1c22");
  assert.match(row, new RegExp(`Signing since On or before ${L.dayDate(T - 1)} `));
  assert.match(rowOf(S, "c10ad001"), new RegExp(`Signing since ${L.dayDate(D1)} `), "its first signature: the day alone");
  S.netOpen = new Set(["0x" + "9e3b1c22".repeat(8)]);
  assert.match(textOf(all(P.network(S, actions()).main, "div.mmore")[0]), new RegExp(`Signing since On or before ${L.dayDate(T - 1)}`));
  assert.equal(N.sinceOf({ first_signed_day: null, unknown_after_last: 0 }), "Not yet");
  assert.equal(N.sinceOf({ first_signed_day: null, unknown_after_last: 4 }), "Not known here");
});

test("after the close, a validator whose signature hasn't reached this computer is not known here yet, never 'Didn't sign'", () => {
  const S = laptop({ today: "NOT_KNOWN", hour: 20 });
  const row = rowOf(S, "0ff1e2e3");
  assert.match(row, /Not known here yet$/);
  assert.doesNotMatch(row, /Didn't sign/);
  // the day's final certificate held, without it: it didn't sign
  assert.match(rowOf(laptop({ today: "MISSED", hour: 20 }), "0ff1e2e3"), /Didn't sign$/);
});

test("Tomorrow's days signed in 30 count only the days known here", () => {
  const S = laptop();
  S.network.next_members = [{ wallet: CLOUD, keys: 1, tdh: 500 }, { wallet: "0x1ace00000000000000000000000000000000beef", keys: 1, tdh: 200 }];
  S.validatorsDay = "tomorrow";
  const rows = all(P.network(S, { ...actions(), rerender() {} }).main, "li.nrow").map(textOf);
  assert.match(rows[0], /Signed 10 of 10 known days since .* ?, 3 not known here$/);
  assert.match(rows[1], /Signed 1 of 10 known days since/);
  const none = laptop();
  Object.assign(none.network.members.accounts[0].machines[0], { signed_30: 0, known_30: 0, unknown_30: 13 });
  none.network.next_members = [{ wallet: CLOUD, keys: 1, tdh: 500 }];
  none.validatorsDay = "tomorrow";
  assert.match(textOf(all(P.network(none, { ...actions(), rerender() {} }).main, "li.nrow")[0]), /Not known here$/);
});

test("where a validator runs: its report leaves it out, or no report of it has reached this computer", () => {
  const S = laptop();
  const ms = S.network.members.accounts.map((a) => a.machines[0]);
  ms[1].report = null;
  Object.assign(ms[2].report, { infrastructure: null, continent: null, country: null, source_class: null });
  S.netOpen = new Set(ms.map((k) => k.key_id));
  const v = P.network(S, actions());
  const t = words(v);
  assert.match(rowOf(S, "0ff1e2e3"), /No report here yet · 0ff1e2e3/);
  assert.match(rowOf(S, "9e3b1c22"), /Doesn't say where · rc\.26 · 9e3b1c22/);
  assert.doesNotMatch(t, /Place not known yet/);
  // its details say which
  assert.match(t, /Software Not known here Ethereum Not known here .* Where Not known here .* Newest report None has reached this computer yet/);
  assert.match(t, /Ethereum Its report doesn't say .* Where Its report doesn't say/);
  // Validators by location counts only the validators with a report here:
  // the one that left its place out is "Not reported", the one never heard
  // from isn't counted as one that didn't say
  assert.match(t, /Home, office or data center None of the 2 run at home or in an office\. Data center 1 Not reported 1/);
  assert.match(t, /Continent On 1 continent\. Europe 1 Not reported 1/);
  assert.match(t, /Each bar is out of the 2 validators whose report has reached this computer\. One more has none here yet\./);
  // none said which, of those that reported
  for (const k of ms) if (k.report) Object.assign(k.report, { infrastructure: null, continent: null, country: null });
  const none = words(P.network(S, actions()));
  assert.match(none, /Home, office or data center None of the 2 said which\./);
  // no report of any here: said so, nothing counted
  for (const k of ms) k.report = null;
  const blind = words(P.network(S, actions()));
  assert.match(blind, /Validators by location No validator's daily report has reached this computer yet\./);
  assert.doesNotMatch(blind, /said which|named a country|Not reported/);
});

test("Keys: another computer with no report here says so, apart from one whose report leaves its place out", () => {
  store.clear();
  const CLOUD_KEY = "0x" + "c1".repeat(32);
  const CLOUD_PUB = "0x" + "c2".repeat(44) + "b10f8947";
  const at = (place) => {
    const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600 });
    const g = grant({ version: 2, state: "EFFECTIVE", from: T - 20, keys: [[KEY_ID, 5000], [CLOUD_KEY, 5000]] });
    g.pubkeys = [PUB, CLOUD_PUB];
    const S = state(st, { grants: [g] });
    S.path = "/keys";
    S.keys.account_keys = [{ key_id: CLOUD_KEY, pubkey: CLOUD_PUB, standing: "AUTHORIZED", counts_from_day: T - 20, listed_since_day: T - 20, listed_since_settled: true, days_from: T - 20, signed_days: [T - 1, T], place }];
    return all(P.keys(S, actions()).main, "span.kplace").map(textOf);
  };
  assert.deepEqual(at(null), ["No report of it has reached this computer yet."]);
  assert.deepEqual(at({ cycle_day: T - 1, infrastructure: null, continent: null, country: null }), ["Its daily report doesn't say where it runs."]);
});

// History: a past day this computer holds no final certificate of.
function history(o = {}) {
  store.clear();
  const cycles = [
    rec(T, "OPEN"),
    // signed, then off before the final time: no final certificate here
    rec(T - 1, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", published: (T - 1) * DAY + 900 })] }),
    rec(T - 2, "CLOSED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "WINDOW_CLOSED" })] }),
    rec(T - 3, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: (T - 3) * DAY + 900 })], cert: cert(T - 3, { final: true, acc: 5 }) }),
  ];
  const st = status({ today: T, now: o.now ?? T * DAY + 3600, grantedFor: ACCOUNT, lastSigned: T - 1, cycles });
  st.keys[0].first_signed_day = D1 + 1;
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })], cycles });
  S.network = { ...S.network, unheld: o.unheld || [] };
  return S;
}
const dayRow = (v, d) => all(all(v.main, "#evdays")[0], "li").find((li) => textOf(all(li, ".ddate")[0]) === L.dayDate(d));

test("History: a past day with no final certificate here is 'Not held here', never 'Not final yet'", () => {
  const S = history({ unheld: [{ cycle_day: T - 2, why: "OFFLINE", heard_accounts: 29, heard_final: true, heard_strong: true }] });
  const v = P.history(S, actions());
  const t = words(v);
  assert.doesNotMatch(t, /Not final yet/);
  // signed, its result not held here; with what two validators said, where
  // they did
  assert.equal(textOf(all(dayRow(v, T - 1), ".dnet")[0]), "Network: Not held here");
  assert.equal(textOf(all(dayRow(v, T - 2), ".dnet")[0]), "Network: Not held here Agreed, 29 identities, as two validators say");
  assert.equal(textOf(all(dayRow(v, T - 3), ".dnet")[0]), "Network: Agreed, 5 identities");
  // its mark: signed, the result not held here, never "not final yet"
  assert.equal(all(dayRow(v, T - 1), ".dmark")[0].getAttribute("class"), "dmark unheld");
  const bar = all(v.main, "div.dbars")[0];
  assert.match(bar.getAttribute("aria-label"), /1 signed, result not held here/);
  assert.doesNotMatch(bar.getAttribute("aria-label"), /not final yet/);
  // two validators say fewer than 2/3 signed: how many, never "Not agreed"
  // in this computer's words (rc.26)
  const weak = P.history(history({ unheld: [{ cycle_day: T - 2, why: "OFFLINE", heard_accounts: 3, heard_final: true, heard_strong: false }] }), actions());
  assert.equal(textOf(all(dayRow(weak, T - 2), ".dnet")[0]), "Network: Not held here 3 identities signed, as two validators say");
  assert.equal(P.heardShort({ heard_accounts: 1, heard_strong: false }), "1 identity signed, as two validators say");
  assert.equal(P.heardShort({ heard_accounts: 29, heard_strong: true }), "Agreed, 29 identities, as two validators say");
  assert.equal(P.heardShort({ heard_accounts: null }), null);
  assert.equal(P.heardShort(null), null);
  // today, signed, before its final time: when it is final, as before
  const early = history();
  early.status.cycles[0] = rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", published: T * DAY + 900 })] });
  early.cycles = early.status.cycles;
  const e = P.history(early, actions());
  assert.match(textOf(all(dayRow(e, T), ".dnet")[0]), /^Network: Final at /);
  assert.equal(all(dayRow(e, T), ".dmark")[0].getAttribute("class"), "dmark pending");
});
