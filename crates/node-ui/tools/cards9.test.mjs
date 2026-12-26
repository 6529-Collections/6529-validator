// rc.9: "I think you should show visually that my 4 validators
// are linked to one account in a better visual way". Network's validators
// as one card per account: the address, its validators and TDH (short) and
// its share on the card's header; its validators under it, on a tree's
// line when it has two or more; the holder's card with the accent border.
// "Last 7 days" counts only the days a validator could have signed, and a
// validator's first day says so; only this computer's signature has a time.
//
//   node --test crates/node-ui/tools/cards9.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, KEY_ID, cert, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const L = await import("../assets/lib.js");
const N = await import("../assets/network.js");
const HERE = dirname(fileURLToPath(import.meta.url));

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;
const OPERATOR = "0x5eed0000000000000000000000000000000000ab";
const SOLO = "0xb07a00000000000000000000000000000000e4d2";

function machine(o) {
  return {
    key_id: o.key_id || "0x" + o.code.repeat(8), code: o.code, weight: o.weight, own: !!o.own, today: o.today || "NOT_YET",
    signed_unix: o.at != null ? T * DAY + o.at : null, first_signed_day: o.first === undefined ? D1 : o.first, first_signed_sure: true, last_signed_day: T - 1, unknown_after_last: 0,
    // rc.26: every day since the network's first known here
    signed_7: o.s7 ?? 7, signed_30: o.s30 ?? 13, known_7: o.s7 ?? 7, known_30: o.s30 ?? 13, unknown_7: 0, unknown_30: 0, link: null, report: { cycle_day: T, infrastructure: "home", continent: "EUROPE", country: null, state: null, metro: null, software: "0.1.0-rc.9", source_class: "VERIFIED" },
    ...(o.listed != null ? { listed_from: o.listed } : {}),
  };
}

// The holder's four computers, an operator's two, a holder with one.
function scene() {
  const w = 438_200_000;
  const members = {
    cycle_day: T, w, signers_from: D1,
    accounts: [
      { wallet: ACCOUNT, tdh: 87_634_092, weight: 87_634_092, own: true, machines: [
        machine({ code: "9f3a2c71", key_id: KEY_ID, weight: 40_000_000, own: true, today: "SIGNED", at: 17 * 60 }),
        machine({ code: "4c1b77e0", weight: 30_000_000, today: "SIGNED", at: 41 * 60 }),
        machine({ code: "e5d35c73", weight: 10_000_000, today: "NOT_YET", s7: 2, s30: 2, first: T - 2, listed: T - 2 }),
        machine({ code: "77aa1b02", weight: 7_634_092, today: "NOT_YET", s7: 0, s30: 0, first: null, listed: T }),
      ] },
      { wallet: OPERATOR, tdh: 300_000_000, weight: 300_000_000, own: false, machines: [
        machine({ code: "a81f03d2", weight: 150_000_000, today: "SIGNED", at: 1860 }),
        machine({ code: "5c0e9b47", weight: 150_000_000, today: "MISSED" }),
      ] },
      { wallet: SOLO, tdh: 611_402, weight: 611_402, own: false, machines: [machine({ code: "3f9d8e21", weight: 611_402, today: "SIGNED", at: 2 * 3600 })] },
    ],
  };
  const c = { ...cert(T, { acc: 2, keys: 7, signed: 4, sw: 48 }), w, signed_weight: Math.round(w * 0.48), roster_accounts: 3 };
  const st = status({ today: T, now: T * DAY + 15 * 3600, grantedFor: ACCOUNT, peers: 3, cycles: [rec(T, "SIGNED", { computed: true, cert: c })] });
  const S = state(st, { recent: [c], grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  S.network = { ...S.network, cycle_day: T, accounts: 3, keys: 7, w, members, connections: [], history_held: true };
  return S;
}

// rc.18: "the alignment, font and white space can improve". One
// table: the columns' names once, every figure in its column on the row's
// first line; an account of two or more validators a quiet row of its
// address and totals; an account of one a single row, nothing said twice.
// Each figure carries its column's name too (span.nunit): hidden on a wide
// screen, read by a screen reader and kept in copied text, in plain view
// on a phone. The counted TDH is exact in its column and short on a phone
// (span.tfull, span.tshort: the CSS shows one).
const seen = (el) => textOf(el).replace(/ \d[\d.,]*[KMB]\b/g, "");
test("one table, heaviest first: an account of two or more has a row of its address and totals over its validators", () => {
  store.clear();
  const v = P.network(scene(), actions());
  const cards = all(v.main, "li.acard");
  assert.equal(cards.length, 3);
  // only the accounts of two or more have a row of their own
  const heads = all(v.main, "div.acct").map(textOf);
  assert.deepEqual(heads, [
    "0x5eed…00ab 2 validators Weight: 68.5% Counted TDH: 300,000,000 300.0M",
    `${L.short(ACCOUNT)} Your identity 4 validators Weight: 20.0% Counted TDH: 87,634,092 87.6M`,
  ]);
  // its totals in the validators' columns: the share, then the TDH
  const head = all(cards[1], "div.acct")[0];
  assert.deepEqual([...head.childNodes].map((n) => n.getAttribute("class")), ["mwho", "num mw", "num mtdh"]);
  assert.deepEqual([...all(head, "div.mtdh")[0].childNodes].map((n) => n.getAttribute("class")), ["nunit", "tfull", "tshort"]);
  // each validator's own counted TDH in its row
  assert.match(seen(all(cards[1], "li.mrow")[0]), / Weight: 9\.1% Counted TDH: 40,000,000 /);
  // each account holds its own validators, in one list
  assert.deepEqual(cards.map((c) => all(c, "li.mrow").length), [2, 4, 1]);
  assert.equal(all(cards[1], "ul.mtree")[0].getAttribute("aria-label"), `Validators of ${L.short(ACCOUNT)}`);
});

test("an account of one validator is one row: its address, then where it runs, its release and key; no figure twice", () => {
  store.clear();
  const solo = all(P.network(scene(), actions()).main, "li.acard")[2];
  assert.equal(all(solo, "div.acct").length, 0, "no row of its own");
  const rows = all(solo, "li.mrow");
  assert.equal(rows.length, 1);
  assert.equal(seen(rows[0]), "0xb07a…e4d2 Home · Europe · rc.9 · 3f9d8e21 Weight: 0.1% Counted TDH: 611,402 Signing since Sun 1 Nov Last 7 days: 7 of 7 Signed");
  // the address leads, whole on hover; the share and the TDH once each
  assert.equal(all(all(rows[0], "div.vname")[0], "b")[0].getAttribute("title"), "0xb07a00000000000000000000000000000000e4d2");
  assert.equal(textOf(solo).split("0.1%").length, 2);
  assert.equal(textOf(solo).split("611,402").length, 2);
  // where it runs in the style of a validator's name in a group (rc.18:
  // grey on one row, bold in a group read as two things)
  assert.equal(textOf(all(rows[0], "span.vplace")[0]), "Home · Europe");
  const group = all(P.network(scene(), actions()).main, "li.acard")[0];
  assert.equal(textOf(all(all(all(group, "li.mrow")[0], "div.vname")[0], "span.vplace")[0]), "Home · Europe");
  assert.equal(all(group, "div.vname").flatMap((d) => all(d, "b")).filter((b) => !b.classList.contains("maddr")).length, 0, "no bold place");
  // the holder's own account of one says so on its row; this computer's
  // row says This computer, which is the holder's too
  const S = scene();
  S.network.members.accounts = [{ ...S.network.members.accounts[0], machines: [S.network.members.accounts[0].machines[1]] }, ...S.network.members.accounts.slice(1)];
  const mine = all(P.network(S, actions()).main, "li.acard").find((c) => /Your identity/.test(textOf(c)));
  assert.match(textOf(all(mine, "div.vname")[0]), /^0x7a3f…c91e Your identity$/);
  S.network.members.accounts[0].machines = [{ ...S.network.members.accounts[0].machines[0], own: true }];
  const me = all(P.network(S, actions()).main, "li.acard.own")[0];
  assert.match(textOf(all(me, "div.vname")[0]), /^0x7a3f…c91e This computer$/);
});

test("the columns' names once, over every row, and each row's figures in that order, each with its name", () => {
  store.clear();
  const v = P.network(scene(), actions());
  const cols = all(v.main, "div.vcols");
  assert.equal(cols.length, 1);
  // rc.18 review: the column is the TDH that counts, said so
  assert.equal(textOf(cols[0]), "Validator Weight Counted TDH Signing since Last 7 days Today Details");
  // the two figures right-aligned under their names
  assert.deepEqual([...cols[0].childNodes].map((n) => n.getAttribute("class")), [null, "num", "num", "csince", null, null, null]);
  const line = all(v.main, "div.mline").find((l) => !l.classList.contains("acct"));
  assert.deepEqual([...line.childNodes].map((n) => n.getAttribute("class")), ["mwho", "num mw", "num mtdh", "msince", "mstate", "mbtn"]);
  assert.deepEqual([...all(line, "div.mstate")[0].childNodes].map((n) => n.getAttribute("class")), ["mdays", "mtoday"]);
  // each figure with its column's name, for a screen reader, copied text
  // and a phone
  assert.deepEqual(["mw", "mtdh", "msince", "mdays"].map((c) => textOf(all(all(line, `div.${c}`)[0], "span.nunit")[0])), ["Weight:", "Counted TDH:", "Signing since", "Last 7 days:"]);
  // a sliver of the weight on one line in its column, never "under 0.1%"
  const S = scene();
  S.network.members.accounts.push({ wallet: "0x0dd0000000000000000000000000000000000001", tdh: 20_000, weight: 20_000, own: false, machines: [machine({ code: "0dd00001", weight: 20_000, today: "SIGNED", at: 600 })] });
  const tiny = all(P.network(S, actions()).main, "li.acard").find((c) => /0dd00001/.test(textOf(c)));
  assert.equal(textOf(all(all(tiny, "div.mw")[0], "b")[0]), "<0.1%");
});

// rc.18 review: the column shows the counted TDH, which understates an
// account the 19.99% limit cut, and a phone has no hover: its TDH before
// the limit is said under its name, in plain view.
test("an account over the 19.99% limit: its TDH before the limit under its name; the column, the counted TDH", () => {
  store.clear();
  const S = scene();
  S.network.members.accounts[1].tdh = 400_000_000;
  const op = all(P.network(S, actions()).main, "div.acct")[0];
  assert.equal(textOf(all(all(op, "div.mcap")[0], "span.tfull")[0]), "400,000,000");
  assert.match(textOf(all(op, "div.mcap")[0]), / TDH before the 19\.99% limit$/);
  assert.equal(textOf(all(all(op, "div.mtdh")[0], "span.tfull")[0]), "300,000,000");
  assert.equal(all(op, "[title]").filter((e) => !e.classList.contains("maddr")).length, 0, "nothing only on hover");
  // a capped account of one validator says it on its one row
  const one = scene();
  one.network.members.accounts[2].tdh = 900_000;
  const solo = all(P.network(one, actions()).main, "li.acard")[2];
  assert.match(textOf(all(solo, "div.mcap")[0]), /^900,000 900K TDH before the 19\.99% limit$/);
  // no line where the limit didn't cut
  assert.equal(all(P.network(scene(), actions()).main, "div.mcap").length, 0);
});

test("on a phone each row names its figures; the day it started signing is in its details where the column is gone", () => {
  store.clear();
  const css = readFileSync(join(HERE, "..", "assets", "app.css"), "utf8");
  // the column names in view, the short TDH, the place on its own line
  assert.match(css, /\.nunit \{ position: static; width: auto; height: auto; overflow: visible; clip: auto; \}/);
  assert.match(css, /\.mline \.tfull \{ display: none; \}\n\s*\.mline \.tshort \{ display: inline; \}/);
  assert.match(css, /\.acard\.one \.mline \.sub \.vplace \{ display: block; \}/);
  assert.match(css, /\.vcols \.csince, \.mline \.msince \{ display: none; \}/);
  assert.match(css, /\.mdrow\.mdsince \{ display: none; \}/);
  const S = scene();
  S.netOpen = new Set([KEY_ID]);
  const more = all(P.network(S, actions()).main, "div.mmore")[0];
  assert.match(textOf(more), /Signing since Sun 1 Nov/);
  assert.equal(all(more, "div.mdsince").length, 1);
  // the key is on the row, not again in the details; the report's day in
  // plain words
  assert.doesNotMatch(textOf(more), /Key 9f3a2c71/);
  assert.match(textOf(more), /Newest report [A-Z][a-z]{2} \d+ [A-Z][a-z]{2}$/);
  assert.doesNotMatch(textOf(more), /Its newest signed report is of/);
  // a smaller control, and no grey band over an account
  assert.match(css, /\.mopen \{ width: 28px; height: 28px;[^}]*border: 0;/);
  assert.doesNotMatch(css, /\.acct \{[^}]*background: var\(--raised\)/);
});

// rc.18 review: two full-width buttons on a phone read as main actions.
test("today's or tomorrow's list: one compact pair of choices, side by side", () => {
  store.clear();
  const S = scene();
  S.network.next_members = [{ wallet: ACCOUNT, keys: 4, tdh: 90_000_000 }];
  const pair = all(P.network(S, actions()).main, "div.vday")[0];
  assert.equal(pair.getAttribute("class"), "seg mt12 vday");
  assert.deepEqual(all(pair, "button").map((b) => [b.getAttribute("class"), textOf(b), b.getAttribute("aria-pressed")]), [["segbtn", "Today", "true"], ["segbtn", "Tomorrow", "false"]]);
  const css = readFileSync(join(HERE, "..", "assets", "app.css"), "utf8");
  assert.match(css, /\.seg \{ display: inline-flex;/);
});

test("a tree's line for two or more validators, none for one; the holder's account and this computer's row marked", () => {
  store.clear();
  const cards = all(P.network(scene(), actions()).main, "li.acard");
  assert.deepEqual(cards.map((c) => c.getAttribute("class")), ["acard many", "acard own many", "acard one"]);
  const own = all(cards[1], "li.mrow.own");
  assert.equal(own.length, 1, "this computer's row inside the holder's account");
  assert.match(textOf(own[0]), /^Home · Europe This computer rc\.9 · 9f3a2c71 /);
  assert.equal(all(cards[0], "li.mrow.own").length + all(cards[2], "li.mrow.own").length, 0);
});

test("Last 7 days: one line, only the days it could have signed, and a validator's first day", () => {
  store.clear();
  const rows = all(P.network(scene(), actions()).main, "li.acard")[1];
  const days = all(rows, "div.mdays").map(textOf);
  assert.deepEqual(days, ["Last 7 days: 7 of 7", "Last 7 days: 7 of 7", "Last 7 days: 2 of 2", "Last 7 days: First day"], "rc.9: never 0 of 3 for a validator that started today");
  assert.doesNotMatch(textOf(rows), /days since Sun 1 Nov|in 30 days/, "the second line is gone");
});

test("Today: only this computer's signature has a time; a clock until a validator signs", () => {
  store.clear();
  const S = scene();
  const v = P.network(S, actions());
  const marks = all(v.main, "div.mtoday").map(textOf);
  // (rc.10: its zone in the mark, UTC by default)
  assert.deepEqual(marks, ["Signed", "Didn't sign", `Signed ${L.hhmm(T * DAY + 17 * 60)} UTC`, "Signed", "Not yet", "Not yet", "Signed"]);
  const notYet = all(v.main, "div.mtoday").filter((d) => textOf(d) === "Not yet")[0];
  assert.ok(all(notYet, "svg").length === 1, "its clock");
  // (rc.10: UTC said in the mark; the caption's sentence only for this
  // computer's own time zone)
  assert.doesNotMatch(textOf(v.main), /time is when it signed/);
  // no own signature on the list: no sentence about times
  S.network.members.accounts[0].machines[0].today = "NOT_YET";
  assert.doesNotMatch(textOf(P.network(S, actions()).main), /time is when it signed/);
});

test("an account with many validators stays one block, its rows under its own row", () => {
  store.clear();
  const S = scene();
  const a = S.network.members.accounts[0];
  a.machines = Array.from({ length: 12 }, (_, i) => machine({ code: (0x10 + i).toString(16).padStart(8, "0"), weight: 1_000_000 * (12 - i), own: i === 0, today: "SIGNED", at: 600 + i }));
  const cards = all(P.network(S, actions()).main, "li.acard");
  const mine = cards.find((c) => /Your identity/.test(textOf(c)));
  assert.equal(all(mine, "li.mrow").length, 12);
  assert.match(textOf(all(mine, "div.acct")[0]), /Your identity 12 validators Weight: 20\.0% Counted TDH: 87,634,092 87\.6M$/);
  assert.equal(all(P.network(S, actions()).main, "span.vcount").map(textOf)[0], "3 identities · 15 validators known here");
});

test("TDH short: millions with one decimal, billions above 1,000M, thousands below a million", () => {
  assert.equal(L.tdhShort(87_634_092), "87.6M");
  assert.equal(L.tdhShort(282_000_000), "282.0M");
  assert.equal(L.tdhShort(2_117_149_471), "2.1B");
  assert.equal(L.tdhShort(611_402), "611K");
  assert.equal(L.tdhShort(300), "300");
  assert.equal(L.tdhShort(null), "–");
});

// ---------------------------------------------------------------- the day's TDH
// "Show much TDH is registered for tomorrow and how much voted
// ... because we are talking about the most important metric and what
// 2/3rds actually relates to".
function tdhScene(o = {}) {
  const S = scene();
  const w = 282_000_000;
  S.network.members.w = w;
  // seven accounts, so the limit applies
  for (let i = 0; i < 4; i++) S.network.members.accounts.push({ wallet: "0x" + String(i + 1).padStart(4, "0") + "ab".repeat(16) + "0001", tdh: 1_000_000, weight: 1_000_000, own: false, machines: [machine({ code: `c0de000${i}`, weight: 1_000_000, today: "SIGNED", at: 600 })] });
  const c = S.status.cycles[0].certificate;
  Object.assign(c, { w, signing_accounts: 7, roster_accounts: 7, signed_weight: o.signed ?? 215_300_000, network_tdh: 2_117_149_471, raw_registered_tdh: 380_000_000, level: o.signed && o.signed < 188e6 ? "MAJORITY" : "STRONG", strong_unix: o.strongAt === undefined ? T * DAY + 3 * 3600 + 12 * 60 : o.strongAt });
  S.network.recent = [c];
  // a day from signed TDH on, whose total counts the burn addresses
  S.status.network.signed_tdh_from = S.status.today;
  S.network.next_members = o.next ?? [{ wallet: ACCOUNT, keys: 5, tdh: 90_000_000 }, { wallet: OPERATOR, keys: 2, tdh: 300_000_000 }, { wallet: SOLO, keys: 1, tdh: 611_402 }];
  S.network.next_keys = 8;
  S.network.next_accounts = 3;
  return S;
}
const card = (S) => all(P.network(S, actions()).main, "section.tdhcard")[0];

test("the day's TDH: what validates, what signed, and the 2/3 line, in TDH", () => {
  store.clear();
  const S = tdhScene();
  const k = card(S);
  const stats = all(k, "div.nstat").map(textOf);
  assert.deepEqual(stats, [
    "Validating TDH your validator sees 282.0M TDH 7 validators from 7 identities. The network may have more. After the 19.99% limit per identity.",
    "Signed 215.3M TDH 76.3% 7 of the 7 identities your validator sees",
    `2/3 of what your validator sees 188.0M TDH Passed at ${L.here(T * DAY + 3 * 3600 + 12 * 60)}`,
  ]);
  // the bar from 0 to W, its line named for what it is of
  assert.match(textOf(all(k, "div.scaleline")[0]), /0 2\/3 of what your validator sees 282\.0M TDH$/);
  // kept: when signing closes, what agreed means, the certificate
  assert.match(textOf(k), /What agreed means/);
  assert.equal(all(k, "a.more").length, 1);
});

test("the day's TDH: tomorrow's so far and the day's total, no third figure to compare", () => {
  store.clear();
  const rows = all(card(tdhScene()), "div.tdhrow").map(textOf);
  assert.deepEqual(rows, [
    "Tomorrow, registered so far 390.6M TDH 3 identities · 8 validators known here · before the 19.99% limit",
    "All TDH 2.1B TDH 13% of it validates today",
  ]);
  // today's registered TDH beside tomorrow's set the wrong two
  // figures side by side
  assert.doesNotMatch(rows[0], /than today|today's/);
  // nothing reached yet: no tomorrow row, never "0 TDH"
  assert.equal(all(card(tdhScene({ next: [] })), "div.tdhrow").length, 1);
  // below six accounts the limit isn't named at all
  const few = scene();
  Object.assign(few.network, { next_members: [{ wallet: ACCOUNT, keys: 4, tdh: 90_000_000 }], next_accounts: 1, next_keys: 4 });
  assert.match(textOf(all(card(few), "div.tdhrow")[0]), /^Tomorrow, registered so far 90\.0M TDH 1 identity · 4 validators known here$/);
});

test("the day's TDH: not yet past 2/3, and no limit named below six accounts", () => {
  store.clear();
  const S = tdhScene({ signed: 150_000_000, strongAt: null });
  assert.match(textOf(all(card(S), "div.nstat")[2]), /^2\/3 of what your validator sees 188\.0M TDH Not yet$/);
  const few = scene();
  assert.doesNotMatch(textOf(card(few)), /19\.99%/, "three accounts: the limit doesn't apply");
});

// ---------------------------------------------------------------- versions
// Do validators send version numbers? Yes: each signed
// daily report names its release (MemberReport.software). This matters the
// day before a switch, to see how much TDH has moved to the new release.
test("each validator's release in grey under its name, before its key; the day's TDH by release", () => {
  store.clear();
  const S = tdhScene();
  const ms = S.network.members.accounts.flatMap((a) => a.machines);
  const by = (code) => ms.find((k) => k.code === code);
  by("a81f03d2").report.software = "0.1.0-rc.8";
  by("5c0e9b47").report.software = "development";
  by("3f9d8e21").report = null;
  by("4c1b77e0").report.software = null;
  const v = P.network(S, actions());
  const chips = Object.fromEntries(all(v.main, "li.mrow").map((r) => [textOf(all(r, "span.kcode")[0]), all(r, "span.vtag").map(textOf)[0] || null]));
  assert.equal(chips["a81f03d2"], "rc.8");
  assert.equal(chips["5c0e9b47"], "development");
  assert.equal(chips["9f3a2c71"], "rc.9");
  assert.equal(chips["3f9d8e21"], null, "no report: nothing");
  assert.equal(chips["4c1b77e0"], null, "a release no list names: nothing");
  // weights: rc.8 150M, development 150M, rc.9 40M + 10M + 7.6M + 4M, none
  // 30M + 0.6M; Validators by version's rows, newest first (rc.15). The
  // two whose release this computer doesn't know: one with no report here,
  // one naming a release its list doesn't (rc.26: never "Not reported").
  const rows = all(all(v.main, "section.runs")[0], "li").map(textOf);
  assert.deepEqual(rows, ["rc.9 16% of the TDH 7 validators", "rc.8 38% of the TDH 1 validator", "development 38% of the TDH 1 validator", "Not known here 8% of the TDH 2 validators"]);
  assert.equal(N.versionShort("0.1.0-rc.10"), "rc.10");
  assert.equal(N.versionShort("0.1.0"), "0.1.0");
  assert.equal(N.versionShort(null), null);
});

// rc.10 (a tester took a chip that hadn't changed right after
// an update for a refresh bug): each chip says which report it comes from,
// and a line under the list says when an update shows.
test("a release chip names its report's day; the line under the list says when an update shows", () => {
  store.clear();
  const S = tdhScene();
  const ms = S.network.members.accounts.flatMap((a) => a.machines);
  const k = ms.find((m) => m.code === "9f3a2c71");
  k.report.software = "0.1.0-rc.9";
  k.report.cycle_day = 20763; // Fri 6 Nov 2026
  const v = P.network(S, actions());
  const row = all(v.main, "li.mrow").find((r) => textOf(all(r, "span.kcode")[0]) === "9f3a2c71");
  assert.equal(all(row, "span.vtag")[0].getAttribute("title"), "rc.9 in its report of Fri 6 Nov");
  assert.equal(N.vtagTitle({ software: "0.1.0-rc.10", cycle_day: 0 }), "rc.10 in its newest report");
  assert.equal(N.vtagTitle({ software: null, cycle_day: 20763 }), null);
  assert.equal(N.vtagTitle({ software: "0.1.0-rc.9", cycle_day: 20763 }), "rc.9 in its report of Fri 6 Nov");
});

test("distinct prereleases with the same rc number remain distinguishable", () => {
  const old = "0.30.0-rc.1", current = "0.31.0-rc.1", other = "0.31.0-rc.2";
  const machine = (sw, own, weight) => ({ own, weight, report: { software: sw } });
  const accounts = [{ machines: [machine(old, true, 100), machine(current, false, 200), machine(other, false, 100)] }];
  const S = { status: { release: current } };
  const rows = N.versionShares({ accounts }, current);
  assert.deepEqual(rows.map(r => [r.v, r.sw, r.pct, r.below]), [
    ["rc.2", other, "25%", false],
    [current, current, "50%", false],
    [old, old, "25%", true],
  ]);
  // A lagging own report and two distinct reported releases each suffice,
  // even when their compact labels are identical.
  assert.equal(N.releaseLineDue(S, [{ machines: [machine(old, true, 100)] }]), true);
  assert.equal(N.releaseLineDue(S, [{ machines: [machine(current, true, 100), machine(old, false, 100)] }]), true);
  assert.equal(N.releaseLineDue(S, [{ machines: [machine(current, true, 100), machine(current, false, 100)] }]), false);
  assert.equal(N.versionShares({ accounts: [{ machines: [machine(current, true, 100)] }] })[0].v, "rc.1");
});

// The line under the list, only while a chip may lag (rc.10),
// and counted apart from the page's words while it shows. While Validators
// by version shows, its lead line says it instead (rc.15, rc.18), so the
// line waits for a page without it: while this computer downloads the
// history.
test("the release line: after this computer updates, or with more than one release on the list; else none", () => {
  store.clear();
  const S = tdhScene();
  S.status.data.history_held = false;
  const ms = S.network.members.accounts.flatMap((a) => a.machines);
  const own = ms.find((m) => m.own);
  assert.ok(own, "the scene has this computer's row");
  const lines = () => all(P.network(S, actions()).main, "p.relline");
  const every = (sw) => { for (const m of ms) if (m.report) m.report.software = sw; };
  const runs = (sw) => { S.status.release = sw; if (S.status.update) S.status.update.current = sw; };
  // one release everywhere, the one this computer runs: no line
  every("0.1.0-rc.9"); runs("0.1.0-rc.9");
  assert.equal(lines().length, 0);
  // this computer updated since its last report: the line
  runs("0.1.0-rc.10");
  let l = lines();
  assert.equal(l.length, 1);
  assert.equal(textOf(l[0]), "Releases come from each validator’s daily report, so an update shows after its next signature.");
  assert.equal(l[0].getAttribute("data-words-exempt"), "release-line");
  assert.ok(Number(l[0].getAttribute("data-today")) < Number(l[0].getAttribute("data-until")), "counted apart while it shows");
  // more than one release on the list, this computer's report current: the line
  runs("0.1.0-rc.9");
  ms.find((m) => !m.own && m.report).report.software = "0.1.0-rc.10";
  assert.equal(lines().length, 1);
  // no report names a release: no line, no chips
  every(null);
  assert.equal(lines().length, 0);
  assert.equal(N.releaseLineDue(S, []), false);
  // with the history, Validators by version's lead line says it: no second line
  S.status.data.history_held = true;
  every("0.1.0-rc.9"); runs("0.1.0-rc.10");
  assert.ok(N.releaseLineDue(S, S.network.members.accounts));
  assert.equal(lines().length, 0);
  assert.equal(all(P.network(S, actions()).main, "section.runs").length, 1);
});
