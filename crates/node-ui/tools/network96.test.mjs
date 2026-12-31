// B96, "Network page shows everything except the network": the page's
// size, who takes part (each account and its validators), where they run,
// and this computer's peers, from NetworkView.members and .connections.
//
//   node --test crates/node-ui/tools/network96.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, KEY_ID, cert, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const N = await import("../assets/network.js");
const L = await import("../assets/lib.js");

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const OPERATOR = "0x5eed0000000000000000000000000000000000ab";
const THIRD = "0xb07a00000000000000000000000000000000e4d2";

// One validator of the members, as node members.rs sends it.
function machine(o) {
  return {
    key_id: o.key_id || "0x" + o.code.repeat(8), code: o.code, weight: o.weight, own: !!o.own, today: o.today || "NOT_YET",
    signed_unix: o.at != null ? T * DAY + o.at : null, first_signed_day: o.first ?? D1, first_signed_sure: true, last_signed_day: o.last ?? (o.today === "SIGNED" ? T : T - 1), unknown_after_last: 0,
    // rc.26: every day since the network's first known here
    signed_7: o.s7 ?? 7, signed_30: o.s30 ?? 13, known_7: 7, known_30: 13, unknown_7: 0, unknown_30: 0, link: o.link || null,
    report: o.report === null ? null : { cycle_day: T, infrastructure: o.kind, continent: o.continent, country: o.country || null, state: null, metro: null, software: o.software === undefined ? "0.1.0-rc.6" : o.software, source_class: o.source || "VERIFIED" },
  };
}

// Three accounts and six validators, W = 1,000: the operator's two data
// centers, the holder's three computers, a third holder at home.
function members(day = T) {
  return {
    cycle_day: day, w: 1000, signers_from: D1,
    accounts: [
      { wallet: ACCOUNT, tdh: 300, weight: 300, own: true, machines: [
        machine({ code: "9f3a2c71", key_id: KEY_ID, weight: 180, own: true, today: "SIGNED", at: 960, kind: "home", continent: "EUROPE" }),
        machine({ code: "4c1b77e0", weight: 90, today: "SIGNED", at: 2460, kind: "office", continent: "EUROPE", link: "TOR" }),
        machine({ code: "e5d35c73", weight: 30, today: "MISSED", kind: "home", continent: "EUROPE", s7: 5, software: "development" }),
      ] },
      { wallet: OPERATOR, tdh: 600, weight: 600, own: false, machines: [
        machine({ code: "a81f03d2", weight: 300, today: "SIGNED", at: 1860, kind: "rack", continent: "EUROPE", country: "DE", source: "OWN_NODE", link: "TOR" }),
        machine({ code: "5c0e9b47", weight: 300, today: "OTHER", at: 2000, kind: "rack", continent: "NORTH_AMERICA", country: "US", software: null }),
      ] },
      { wallet: THIRD, tdh: 100, weight: 100, own: false, machines: [
        machine({ code: "3f9d8e21", weight: 100, first: T - 5, s7: 4, s30: 4, report: null }),
      ] },
    ],
  };
}

const CONNS = [
  { peer_id: "12D3KooWExamp1eFakeNodeOnlyPeerAAAAAAAAAAAAAAAAAAAAAAA", link: "TOR", role: "BOOTSTRAP", built_in: true, accounts: [], keys: [] },
  { peer_id: "12D3KooWExamp1eFakeNodeOnlyPeerOfficePC333333333333333", link: "TOR", role: "VALIDATOR", built_in: false, accounts: [ACCOUNT], keys: ["0x" + "4c1b77e0".repeat(8)] },
  { peer_id: "12D3KooWExamp1eFakeNodeOnlyPeerDataCenterDE11111111111", link: "DIRECT", role: "VALIDATOR", built_in: false, accounts: [OPERATOR], keys: [] },
  { peer_id: "12D3KooWExamp1eFakeNodeOnlyPeerWatcher44444444444444444", link: "TOR", role: "UNKNOWN", built_in: false, accounts: [], keys: [] },
];

// Today being signed: 48% of W on the leading result, 30% on another.
function scene(o = {}) {
  const day = o.day ?? T;
  const c = { ...cert(day, { acc: 2, keys: 6, signed: 3, sw: 48, final: !!o.final }), w: 1000, signed_weight: 480, roster_accounts: 3, signer_weights: [300], unsigned_weights: [300, 100], own_weight: 300, own_signed: 180 };
  const st = status({ today: o.today ?? T, now: (o.today ?? T) * DAY + (o.hour ?? 15) * 3600, grantedFor: ACCOUNT, peers: CONNS.length, history: o.history, cycles: [rec(day, o.final ? "CERTIFIED" : "SIGNED", { computed: true, cert: c })] });
  const S = state(st, { recent: [c], grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  S.network = { ...S.network, cycle_day: o.today ?? T, accounts: 3, keys: 6, w: 1000, members: o.members === undefined ? members(day) : o.members, connections: o.connections ?? CONNS, history_held: o.history !== "NONE" };
  return S;
}

test("the headline is what this computer's own list knows; the lede, the day's signed share against 2/3", () => {
  store.clear();
  const v = P.network(scene(), actions());
  const t = words(v);
  // rc.18: the health tiles under it carry the day's figures, so the lede
  // says only whether the day is agreed
  assert.match(t, new RegExp(`The network · ${L.dayDate(T)} This computer knows 6 validators from 3 identities ?\\. Not agreed yet\\. A day is agreed above 2/3\\.`));
  // three figures and the bar with its 2/3 line, never the ring
  assert.match(t, /Validating TDH your validator sees 1,000 TDH 6 validators from 3 identities\. The network may have more\. Signed so far 480 TDH 48\.0% 2 of the 3 identities your validator sees 2\/3 of what your validator sees 667 TDH Not yet 48\.0% of the counted TDH signed\. 0 2\/3 of what your validator sees 1,000 TDH/);
  assert.equal(all(v.main, "svg.shield").length, 0);
  assert.ok(all(all(v.main, ".sizecard")[0], "svg").length >= 1, "the bar with its 2/3 line");
  // agreed: said as agreed, with the day named
  const agreed = scene();
  const c = agreed.status.cycles[0].certificate;
  Object.assign(c, { signed_weight: 800, level: "STRONG" });
  assert.match(words(P.network(agreed, actions())), /This computer knows 6 validators from 3 identities ?\. Today is agreed\./);
  // without the tiles (no figure of the day held), the lede keeps its figures
  const bare = scene();
  bare.status.cycles = [rec(T, "OPEN")];
  bare.network.recent = [];
  assert.doesNotMatch(words(P.network(bare, actions())), /Not agreed yet\. A day is agreed above 2\/3\./);
});

// A validator whose lease holds one day of the week lists fewer validators
// than the network has. Without the chain's roster the headline is its own
// list's, said as what this computer knows (rc.26); a larger size on a
// certificate it checked on another validator's roster
// (NetworkView.peer_roster), or on another result's certificate, counts
// only the keys this computer's grants place (status.rs PeerRosterView), so
// the lede says it as known here, never as the network's.
test("the headline is the own list's; a larger size other validators' certificates show goes in the lede, said by its source", () => {
  store.clear();
  const S = scene();
  S.network.peer_roster = { cycle_day: T, roster_root: "0x" + "ab".repeat(32), keys: 9, accounts: 5, signed_keys: 3 };
  let v = P.network(S, actions());
  let t = words(v);
  assert.match(t, new RegExp(`The network · ${L.dayDate(T)} This computer knows 6 validators from 3 identities ?\\. Other validators' certificates list 9 validators whose authorization this computer holds\\.`));
  // the headline in 8 words
  assert.equal(textOf(all(v.main, "h1")[0]).replace(/ \.$/, "."), "This computer knows 6 validators from 3 identities.");
  // the size card's figures stay this validator's own, with its own W
  assert.match(t, /Validating TDH your validator sees 1,000 TDH 6 validators from 3 identities\./);
  // the link still leads to the list
  assert.equal(all(v.main, "a.netcount")[0].getAttribute("href"), "/network#who");
  // a smaller or equal roster elsewhere, or another day's: its own
  for (const p of [{ keys: 6, accounts: 3 }, { keys: 4, accounts: 2 }, { keys: 9, accounts: 5, cycle_day: T - 1 }]) {
    S.network.peer_roster = { cycle_day: T, roster_root: "0x" + "ab".repeat(32), signed_keys: 3, ...p };
    t = words(P.network(S, actions()));
    assert.match(t, /This computer knows 6 validators from 3 identities ?\. Not agreed yet\./, JSON.stringify(p));
    assert.doesNotMatch(t, /certificates list/, JSON.stringify(p));
  }
  // the day's certificate on a larger roster than the list: its own result
  // (made before the list changed) stays its own; another result's, one it
  // took whole from the network, is reported
  S.network.peer_roster = null;
  const c = S.status.cycles[0].certificate;
  Object.assign(c, { key_count: 8, roster_accounts: 4 });
  assert.match(words(P.network(S, actions())), /This computer knows 6 validators from 3 identities ?\. Not agreed yet\./);
  Object.assign(c, { ours: false, cycle_root: "0x" + "cd".repeat(32) });
  // from a certificate, its roster's keys: no word of whose authorization
  const cv = words(P.network(S, actions()));
  assert.match(cv, /This computer knows 6 validators from 3 identities ?\. Other validators' certificates list 8 validators\./);
  assert.doesNotMatch(cv, /whose authorization/);
  // a past day's members: the same 8 words, the eyebrow names the day
  const past = scene({ day: T - 1, final: true });
  past.network.peer_roster = { cycle_day: T - 1, roster_root: "0x" + "ab".repeat(32), keys: 9, accounts: 5, signed_keys: 3 };
  const pv = P.network(past, actions());
  assert.equal(textOf(all(pv.main, "h1")[0]).replace(/ \.$/, ".").split(/\s+/).length, 8);
  assert.match(words(pv), /This computer knows 6 validators from 3 identities ?\. Other validators' certificates list 9 validators whose authorization this computer holds\./);
  assert.doesNotMatch(words(pv), /took part on|take part today/);
  // headSize itself
  const z = { validators: 6, accounts: 3, c: null };
  S.network.peer_roster = { cycle_day: T, roster_root: "0x" + "ab".repeat(32), keys: 9, accounts: 5, signed_keys: 3 };
  assert.deepEqual(N.headSize(S, S.network.members, z), { validators: 9, accounts: 5, reported: true, peer: true, own: 6 });
  S.network.peer_roster.accounts = 0;
  assert.deepEqual(N.headSize(S, S.network.members, z), { validators: 6, accounts: 3, reported: false, own: 6 }, "a roster with no account placed says nothing");
});

test("who takes part: accounts heaviest first, each validator's place, weight, days and today", () => {
  store.clear();
  const S = scene();
  const v = P.network(S, actions());
  const heads = all(v.main, "li.acard").map(textOf);
  assert.deepEqual(heads.map((x) => x.slice(0, 11)), ["0x5eed…00ab", "0x7a3f…c91e", "0xb07a…e4d2"], "heaviest first");
  // each figure with its column's name (hidden on a wide screen, in view
  // on a phone), the counted TDH exact and short (the CSS shows one)
  assert.equal(textOf(all(v.main, "div.acct")[1]), "0x7a3f…c91e Your identity 3 validators Weight: 30.0% Counted TDH: 300 300");
  const rows = all(v.main, "li.mrow").map(textOf);
  assert.equal(rows.length, 6);
  // the place from the newest signed report: the country where it is
  // published, else the continent; another's signature without a time
  // (rc.9: it was when it arrived here)
  assert.match(rows[0], /^Data center · Germany rc\.6 · a81f03d2 Weight: 30\.0% Counted TDH: 300 300 Signing since Sun 1 Nov Last 7 days: 7 of 7 Signed$/, "rc.9: one line of days, and its release");
  assert.match(rows[1], /^Data center · United States 5c0e9b47 Weight: 30\.0% .* Signed another result/);
  assert.match(rows[2], /^Home · Europe This computer rc\.6 · 9f3a2c71 Weight: 18\.0% Counted TDH: 180 /);
  assert.match(rows[2], new RegExp(`Signed ${L.hhmm(T * DAY + 960)}`));
  assert.match(rows[3], /^Office · Europe rc\.6 · 4c1b77e0 Weight: 9\.0%/);
  assert.match(rows[4], /Didn't sign/);
  // no report reached this validator: said, never guessed (its account's
  // only validator: the address, then the place, on one row); rc.26: said
  // as no report here, never as a place it left out
  assert.match(rows[5], /^0xb07a…e4d2 No report here yet · 3f9d8e21 Weight: 10\.0% Counted TDH: 100 .* Not yet$/);
  assert.ok(all(v.main, "li.mrow.own").length === 1, "this computer's row marked");
  // B134: UTC by default, said in the mark itself (rc.10: the caption's
  // sentence only for this computer's own time zone)
  assert.match(rows[2], new RegExp(`Signed ${L.hhmm(T * DAY + 960)} UTC`), "B134: UTC by default");
  assert.doesNotMatch(words(v), /time is when it signed/);
  // (this computer's own zone: the caption says so; testers8.test.mjs)
  // fewer days known than seven: counted over what this node holds, and
  // rc.26: the others said as not known here, never counted
  const young = scene();
  young.network.members.signers_from = T - 3;
  Object.assign(young.network.members.accounts[1].machines[0], { signed_7: 3, signed_30: 3, known_7: 3, known_30: 3, unknown_7: 4, unknown_30: 10 });
  assert.match(textOf(all(P.network(young, actions()).main, "li.mrow")[0]), /Sun 1 Nov Last 7 days: 3 of 3 known ?, 4 not known here Signed$/);
});

test("the weight column sorts, and each validator's rest is one tap away", () => {
  store.clear();
  const S = scene();
  const A = { ...actions(), rerender() {} };
  let v = P.network(S, A);
  all(v.main, "button.thsort")[0].click();
  assert.equal(S.netSort, "asc");
  v = P.network(S, A);
  assert.match(textOf(all(v.main, "li.acard")[0]), /^0xb07a…e4d2/, "lightest first");
  assert.equal(all(v.main, "div.mmore").length, 0);
  const btn = all(v.main, "button.mopen").find((b) => /9f3a2c71/.test(b.getAttribute("aria-label")));
  assert.equal(btn.getAttribute("aria-expanded"), "false");
  btn.click();
  v = P.network(S, A);
  const more = all(v.main, "div.mmore").map(textOf);
  assert.equal(more.length, 1);
  assert.match(more[0], /Software 0\.1\.0-rc\.6 Ethereum Public servers, checked Signing since Sun 1 Nov Last signed .* Connection This is this computer/);
  // the key is on the row; the details don't say it again
  assert.doesNotMatch(more[0], /Key 9f3a2c71/);
  S.netOpen = new Set(S.network.members.accounts.flatMap((a) => a.machines.map((k) => k.key_id)));
  const t = words(P.network(S, A));
  assert.match(t, /Software A release this validator's list doesn't name/);
  assert.match(t, /Software A development build/);
  assert.match(t, /Ethereum Its own Ethereum node/);
  assert.match(t, /Connection Connected to this computer, through Tor/);
  assert.match(t, /Connection Not connected to this computer/);
  // rc.26: no report of it here, said so, never that it left a field out
  assert.match(t, /Software Not known here Ethereum Not known here Signing since .* Where Not known here Connection Not connected to this computer Newest report None has reached this computer yet/);
});

test("a Space report overrides the gateway for the member, details and connections", () => {
  store.clear();
  const S = scene();
  const k = S.network.members.accounts[1].machines[0];
  k.place = "Frankfurt";
  k.report.country = "XS";
  k.report.continent = null;
  S.network.connections = [{ ...CONNS[2], keys: [k.key_id] }];
  S.netOpen = new Set([k.key_id]);
  const v = P.network(S, actions());
  const cols = all(all(v.main, "div.where3")[0], "div.wcol");
  assert.match(textOf(cols[1]), /Europe 3 North America 1 Space 1/);
  assert.match(textOf(cols[2]), /1 of 5 named a country/);
  assert.doesNotMatch(textOf(cols[2]), /Space/);
  assert.match(words(v), /Data center · Space, as its report says/);
  assert.doesNotMatch(words(v), /Frankfurt/);
  k.report.country = "DE";
  k.report.continent = "EUROPE";
  assert.match(words(P.network(S, actions())), /Frankfurt, from its address/);
});

test("validators by location: plain counts by home, office or data center, by continent and by country, one scale", () => {
  store.clear();
  const v = P.network(scene(), actions());
  const t = words(v);
  // rc.10: the counts' source is the help link's, said once; rc.18: plain
  // names, a line over each column's rows, every bar out of all the
  // validators, said once under the card. rc.26: out of the 5 whose report
  // reached this computer; the sixth, of which none has, is not counted as
  // one that didn't say (its own test: netknown26.test.mjs)
  assert.match(t, /Validators by location Home, office or data center 3 of 5 run at home or in an office\. Home 2 Office 1 Data center 2 Continent/);
  assert.match(t, /Continent On 2 continents\. Europe 4 North America 1 Country/);
  assert.match(t, /Country 2 of 5 named a country\. Germany 1 United States 1 Each bar is out of the 5 validators whose report has reached this computer\. One more has none here yet\. What a validator's reports show/);
  assert.doesNotMatch(t, /Not reported/);
  assert.doesNotMatch(t, /Where they run|Kind of place|Countries named|Each square is one key|Others \d/);
  // one card, three columns, each its name, its line, its rows and room
  // for a control
  const card = all(v.main, "div.where3")[0];
  const cols = all(card, "div.wcol");
  assert.deepEqual(cols.map((c) => textOf(all(c, "span.label")[0])), ["Home, office or data center", "Continent", "Country"]);
  for (const c of cols) assert.deepEqual([...c.childNodes].map((n) => n.getAttribute("class")), ["label", "small wline", "wrows", "wfoot"]);
  // one scale: a bar's length is its count out of the 5, in every column
  const width = (c, name) => all(all(all(cols[c], "li").find((li) => textOf(all(li, "span.cn")[0]) === name), "svg.rbar")[0], "rect.rbar-v")[0].getAttribute("width");
  assert.equal(width(0, "Office"), `${((1 / 5) * 100).toFixed(2)}%`);
  assert.equal(width(1, "North America"), `${((1 / 5) * 100).toFixed(2)}%`);
  assert.equal(width(2, "Germany"), `${((1 / 5) * 100).toFixed(2)}%`);
});

// rc.18: a real chart of the countries in place of a line of names: one
// row each, ranked, with its count and its bar; as many rows as the
// longer column beside it (5 to 10), then all of them in place; how many
// named a country said once. Countries are optional; each bar is still
// out of all the validators, as in the columns beside it (rc.18 review:
// one validator filled half a bar, longer than a continent's 21).
test("validators by location: the countries ranked with their counts, the first ones then all in place", () => {
  store.clear();
  const S = scene();
  const codes = ["BR", "BR", "BR", "BR", "BR", "DE", "DE", "DE", "DE", "US", "US", "GB", "FR", "NL", "PT", "JP", "AU", "CA", "SE", "AR", "ZA"];
  S.network.members.accounts.push({ wallet: "0x1ace00000000000000000000000000000000beef", tdh: 21, weight: 21, own: false,
    machines: codes.map((c, i) => machine({ code: (0xd000 + i).toString(16).padStart(8, "0"), weight: 1, kind: "home", continent: "EUROPE", country: c })) });
  const A = { ...actions(), rerender() {} };
  const col = () => all(all(P.network(S, A).main, "div.where3")[0], "div.wcol")[2];
  // 2 from the scene (Germany, United States) and 21 more: 23 of the 26
  // whose report reached this computer (rc.26)
  assert.equal(textOf(all(col(), "p.wline")[0]), "23 of 26 named a country.");
  const rows = () => all(col(), "li").map(textOf);
  // the columns beside it hold 3 and 2 rows: the first 5
  assert.deepEqual(rows(), ["Brazil 5", "Germany 5", "United States 3", "Argentina 1", "Australia 1"]);
  const bar = all(all(col(), "li")[0], "svg.rbar")[0];
  assert.equal(all(bar, "rect.rbar-v")[0].getAttribute("width"), `${((5 / 26) * 100).toFixed(2)}%`);
  const btn = all(col(), "button.showall")[0];
  assert.equal(textOf(btn), "Show all 13 countries");
  assert.equal(btn.getAttribute("aria-expanded"), "false");
  btn.click();
  assert.equal(rows().length, 13);
  assert.deepEqual(rows().slice(10), ["South Africa 1", "Sweden 1", "United Kingdom 1"], "the rest, in place");
  assert.equal(textOf(all(col(), "button.showall")[0]), "Show the first 5");
  all(col(), "button.showall")[0].click();
  assert.equal(rows().length, 5);
  // none named, or all of them: said so, never "0 of"
  const none = scene();
  for (const k of none.network.members.accounts.flatMap((a) => a.machines)) if (k.report) k.report.country = null;
  const ncol = all(all(P.network(none, A).main, "div.where3")[0], "div.wcol")[2];
  assert.equal(textOf(all(ncol, "p.wline")[0]), "None of the 5 named a country.");
  assert.equal(all(ncol, "li").length, 0);
});

test("this computer's peers: what each is where known, through Tor or direct", () => {
  store.clear();
  const t = words(P.network(scene(), actions()));
  // "validators", as every page says it; each one's role is its row's
  assert.match(t, /How this computer is connected Connected to 4 validators\./);
  assert.match(t, /6529 Bootstrap In this release's list Through Tor/);
  assert.match(t, /Validator Another computer of your identity Through Tor/);
  assert.match(t, /Validator Identity 0x5eed…00ab Direct/);
  assert.match(t, /Not known It hasn't named an identity Through Tor/);
  // no peer listed: the count alone, as before
  const none = words(P.network(scene({ connections: [] }), actions()));
  assert.match(none, /Connected to 4 validators\./);
  assert.doesNotMatch(none, /named no key/);
});

test("a joiner shows the newest day it has checked, said as such", () => {
  store.clear();
  const S = scene({ day: D1, today: T, final: true, history: "NONE", members: members(D1) });
  const t = words(P.network(S, actions()));
  assert.match(t, /^The network · Sun 1 Nov Newest checked day/);
  // its own list's count, said as what this computer knows (rc.26); the
  // eyebrow and the line under the tiles name the day
  assert.match(t, /This computer knows 6 validators from 3 identities ?\. /);
  assert.match(t, /This computer is still downloading the network's history, so it shows Sun 1 Nov, the newest day it has checked\./);
  assert.match(t, /Sun 1 Nov, the newest day this computer has checked/);
  // before any checked day: what peers report, and nothing invented
  const blind = scene({ members: null, history: "NONE" });
  blind.status.cycles = [rec(T, "CLOSED", { waiting: "WAITING_HISTORY" })];
  blind.network.recent = [];
  blind.network.reported = [{ ...cert(T - 1, { final: true, acc: 3, keys: 6, signed: 6, sw: 90 }), verified_here: false, reported_by: 2, roster_accounts: 0 }];
  const b = words(P.network(blind, actions()));
  assert.match(b, /3 identities Signed .*, as 2 validators report\. This computer lists each identity and validator once it has checked a day\./);
  assert.doesNotMatch(b, /Validators by location/);
});

test("a key that counts from tomorrow is said under its account, never a row", () => {
  store.clear();
  const S = scene();
  S.network.members.accounts[0].machines = S.network.members.accounts[0].machines.filter((k) => !k.own);
  S.status.keys[0].standing = "AUTHORIZED_LATER";
  S.status.keys[0].counts_from_day = T + 1;
  const t = words(P.network(S, actions()));
  assert.match(t, new RegExp(`This computer's key is authorized from ${L.dayDate(T + 1)}, so it isn't on this day's list yet\\.`));
  assert.doesNotMatch(t, /Home · Europe This computer/);
});

test("the place words and the Help agree: each validator's published place (D159)", () => {
  assert.equal(N.placeOf({ infrastructure: "rack", continent: "EUROPE", country: "DE" }), "Data center · Germany");
  assert.equal(N.placeOf({ infrastructure: "home", continent: "ASIA" }), "Home · Asia");
  assert.equal(N.placeOf({ infrastructure: null, continent: null }), null);
  assert.equal(N.placeOf(null), null);
});
