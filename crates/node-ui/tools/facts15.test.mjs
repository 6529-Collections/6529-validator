// rc.15, from the Network page: which release the validators
// run as a card of its own, in the row-bar style of the cards of where
// they run: one row per release, newest first, each with its
// share of validating TDH and its validators; a release below the list's
// min_supported marked in a word; Not reported last (rc.26: "Not known
// here", as none of them may have left it out). rc.18: its heading
// "Validators by version" ("What they run" read as filler), the
// share and the count in two labelled columns, every figure on one line,
// and a lead line that says where the figures come from instead of how
// little runs a release out that day. And the facts card above it in one
// pattern: every row a bold value with its unit, then grey detail, and its
// foot on one line.
//
//   node --test crates/node-ui/tools/facts15.test.mjs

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
const N = await import("../assets/network.js");
const L = await import("../assets/lib.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const css = readFileSync(join(HERE, "..", "assets", "app.css"), "utf8");
const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;

function machine(code, weight, software, o = {}) {
  return {
    key_id: o.key_id || "0x" + code.repeat(8), code, weight, own: !!o.own, today: "SIGNED", signed_unix: T * DAY + 600,
    first_signed_day: D1, first_signed_sure: true, last_signed_day: T - 1, unknown_after_last: 0,
    signed_7: 7, signed_30: 13, known_7: 7, known_30: 13, unknown_7: 0, unknown_30: 0, link: null,
    report: software === undefined ? null : { cycle_day: T, infrastructure: "home", continent: "EUROPE", country: null, state: null, metro: null, software, source_class: "VERIFIED" },
  };
}

// Five validators on four releases' worth of reports, 100M TDH in all:
// rc.14 30M on two, rc.13 50M, rc.9 15M (below the list's rc.10), and one
// with no report, 5M.
function scene(o = {}) {
  const w = 100_000_000;
  const members = {
    cycle_day: T, w, signers_from: D1,
    accounts: [
      { wallet: ACCOUNT, tdh: 30_000_000, weight: 30_000_000, own: true, machines: [machine("9f3a2c71", 20_000_000, "0.1.0-rc.14", { own: true, key_id: KEY_ID }), machine("4c1b77e0", 10_000_000, "0.1.0-rc.14")] },
      { wallet: "0x5eed0000000000000000000000000000000000ab", tdh: 50_000_000, weight: 50_000_000, own: false, machines: [machine("a81f03d2", 50_000_000, "0.1.0-rc.13")] },
      { wallet: "0xb07a00000000000000000000000000000000e4d2", tdh: 15_000_000, weight: 15_000_000, own: false, machines: [machine("3f9d8e21", 15_000_000, "0.1.0-rc.9")] },
      { wallet: "0xc0de00000000000000000000000000000000beef", tdh: 5_000_000, weight: 5_000_000, own: false, machines: [machine("77aa1b02", 5_000_000, undefined)] },
    ],
  };
  const c = { ...cert(T, { acc: 4, keys: 5, signed: 5, sw: 100 }), w, signed_weight: w, roster_accounts: 4, network_tdh: 2_117_149_471, strong_unix: T * DAY + 3 * 3600 };
  const st = status({ today: T, now: T * DAY + 15 * 3600, grantedFor: ACCOUNT, peers: 3, cycles: [rec(T, "SIGNED", { computed: true, cert: c })] });
  st.update = o.update === null ? null : { state: "CURRENT", current: "0.1.0-rc.14", latest: o.latest ?? "0.1.0-rc.14", newer: false, min_supported: o.min === undefined ? "0.1.0-rc.10" : o.min, ...(o.update || {}) };
  st.network.signed_tdh_from = T;
  const S = state(st, { recent: [c], grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  S.network = { ...S.network, cycle_day: T, accounts: 4, keys: 5, w, members, connections: [], history_held: true };
  return S;
}

const page = (S) => P.network(S, actions()).main;
const runCard = (S) => all(page(S), "section.runs")[0];
// What a cell shows, without the words only a screen reader and copied
// text have (span.vh).
const seen = (el) => [...el.childNodes].filter((n) => typeof n.data === "string").map((n) => n.data).join("");

test("Validators by version is its own section, before Validators by location, and the facts card has no Versions row", () => {
  store.clear();
  const main = page(scene());
  const heads = all(main, "h2.sechead").map(textOf);
  assert.ok(heads.includes("Validators by version"), heads.join(" | "));
  assert.ok(!heads.includes("What they run"), "rc.18: the old heading is gone");
  assert.ok(heads.indexOf("Validators by version") < heads.indexOf("Validators by location"), heads.join(" | "));
  assert.equal(all(main, "div.versions").length, 0);
  assert.doesNotMatch(textOf(all(main, "section.tdhcard")[0]), /Versions/);
});

test("Validators by version: one row per release, newest first, its share of validating TDH and its validators in two columns; Not known here last and dim", () => {
  store.clear();
  const k = runCard(scene());
  const rows = all(k, "li");
  // rc.26: the validator with no report here is not known here, never
  // "Not reported"
  assert.deepEqual(rows.map(textOf), ["rc.14 30% of the TDH 2 validators", "rc.13 50% of the TDH 1 validator", "rc.9 below minimum 15% of the TDH 1 validator", "Not known here 5% of the TDH 1 validator"]);
  // the bar, the share in bold, the count, each column named once above
  assert.deepEqual(rows.map((r) => all(r, "svg.rbar").length), [1, 1, 1, 1]);
  assert.deepEqual(rows.map((r) => seen(all(r, "b")[0])), ["30%", "50%", "15%", "5%"]);
  assert.deepEqual(rows.map((r) => seen(all(r, "span.vn")[0])), ["2", "1", "1", "1"]);
  assert.deepEqual(rows.map((r) => r.getAttribute("class")), [null, null, null, "dimrow"]);
  const head = all(k, "div.vrhead")[0];
  assert.equal(textOf(head), "TDH Validators");
  assert.deepEqual([...head.childNodes].map((n) => n.getAttribute("class")), [null, null, "num", "num"]);
  // both columns right-aligned, on one line, under their names
  assert.match(css, /\.vrhead \.num \{ text-align: right; \}/);
  assert.match(css, /\.counts\.vcounts b \{ white-space: nowrap;/);
  assert.match(css, /\.counts\.vcounts \.vn \{ text-align: right;[^}]*white-space: nowrap; \}/);
  assert.match(css, /\.vrhead, \.counts\.vcounts li \{ display: grid; grid-template-columns: 200px minmax\(0, 1fr\) 64px 88px;/);
  // a figure row of data, as the other cards' rows are
  assert.equal(all(k, "ul.counts")[0].parentNode.getAttribute("data-words"), "data");
  assert.equal(all(k, "ul.counts").length, 1);
  // an older release with more TDH still comes after a newer one; a
  // development build after the releases, before Not known here
  const S = scene();
  S.network.members.accounts[2].machines[0].report.software = "development";
  S.network.members.accounts[0].machines[1].report.software = "0.1.0";
  const names = all(runCard(S), "li").map((r) => textOf(all(r, "span.cn")[0]));
  assert.deepEqual(names, ["0.1.0", "rc.14", "rc.13", "development", "Not known here"]);
});

// rc.18: "Under 1% of validating TDH runs the newest release" read as
// alarming the day a release came out, from reports a day old. The lead
// names the newest and says why an update shows the next day, whatever
// share runs it.
test("Validators by version: the lead line names the newest release and says where the figures come from", () => {
  store.clear();
  const lead = (S) => textOf(all(runCard(S), "p.runlead")[0]);
  // rc.24: each validator's last daily report, and the newest one's day
  const FROM = `From each validator's last daily report, the newest from ${L.dayDate(T)}, so updates show the next day. The counts are of the validators known here.`;
  assert.equal(lead(scene()), `Newest: rc.14. ${FROM}`);
  // out today, on no report yet: the same words, nothing about how little
  assert.equal(lead(scene({ latest: "0.1.0-rc.15" })), `Newest: rc.15. ${FROM}`);
  const all14 = scene();
  for (const a of all14.network.members.accounts) for (const m of a.machines) m.report = { ...(m.report || machine("x", 0, "0.1.0-rc.14").report), software: "0.1.0-rc.14" };
  assert.equal(lead(all14), `Newest: rc.14. ${FROM}`);
  // no list held: the newest release the validators report, named as such
  assert.equal(lead(scene({ update: null })), `Newest reported: rc.14. ${FROM}`);
  // no figure in the lead line: the rows have them
  for (const S of [scene(), scene({ latest: "0.1.0-rc.15" }), scene({ update: null })]) assert.doesNotMatch(lead(S), /%|[Uu]nder|None|Nearly|All /);
});

// rc.24 (the wave, 17 Nov: "only 5 validators on rc.21" while ~96% of
// connected peers ran it): the counts come from each validator's last daily
// report, so the lead names the newest report's day (its UTC day alone: a
// time in this computer's zone can fall on another day); and beside it the
// live count of the validators connected now that say their release in
// their agent (GET /status net.peer_agents).
test("Validators by version: the newest daily report's day, and the validators connected now on the newest release", () => {
  store.clear();
  const card = (S) => runCard(S);
  const lead = (S) => textOf(all(card(S), "p.runlead")[0]);
  const live = (S) => all(card(S), "p.runlive").map(textOf)[0] || null;
  // the reports' day: the newest report that names a release
  assert.equal(N.reportDay(scene().network.members), T);
  const older = scene();
  for (const a of older.network.members.accounts) for (const m of a.machines) if (m.report) m.report.cycle_day = T - 1;
  assert.equal(lead(older), `Newest: rc.14. From each validator's last daily report, the newest from ${L.dayDate(T - 1)}, so updates show the next day. The counts are of the validators known here.`);
  // no report names a release: the words alone, no day
  const none = scene();
  for (const a of none.network.members.accounts) for (const m of a.machines) if (m.report) m.report.software = null;
  assert.equal(N.reportsAsOf(none.network.members), "From each validator's last daily report, so updates show the next day.");
  // no time of day, in UTC or this computer's time (review, 18 Nov: "Wed 18
  // Nov, about 19:15 your time" is Tue in New York)
  L.setLocalTime(true);
  try {
    assert.doesNotMatch(lead(scene()), /\d\d:\d\d|UTC|your time/);
  } finally {
    L.setLocalTime(false);
  }
  assert.doesNotMatch(lead(scene()), /\d\d:\d\d|UTC/);
  // no peer agents (an older node, or none identified): no live line
  assert.equal(live(scene()), null);
  // the validators connected now that say their release: 6529-validator/
  // <release> counts; other software, and a validator before rc.9 (no
  // release in its agent), don't
  const S = scene({ latest: "0.1.0-rc.15" });
  S.status.net.peer_agents = [
    { agent: "6529-validator/0.1.0-rc.15", peers: 41 }, { agent: "6529-validator/0.1.0-rc.14", peers: 3 },
    { agent: "6529-validator", peers: 1 }, { agent: "rust-libp2p/0.53.0", peers: 7 },
  ];
  assert.deepEqual(N.liveRuns(S, "0.1.0-rc.15"), { all: 44, on: 41 });
  assert.equal(live(S), "Of the 44 validators connected now that say their release, 41 run rc.15.");
  // with no list held, the newest release reported
  const R = scene({ update: null });
  R.status.net.peer_agents = [{ agent: "6529-validator/0.1.0-rc.14", peers: 2 }, { agent: "6529-validator/0.1.0-rc.13", peers: 1 }];
  assert.equal(live(R), "Of the 3 validators connected now that say their release, 2 run rc.14.");
  // none on it: "none", never "0 run"
  R.status.net.peer_agents = [{ agent: "6529-validator/0.1.0-rc.13", peers: 5 }];
  assert.equal(live(R), "Of the 5 validators connected now that say their release, none run rc.14.");
  R.status.net.peer_agents = [{ agent: "6529-validator/0.1.0-rc.14", peers: 1 }, { agent: "6529-validator/0.1.0-rc.13", peers: 1 }];
  assert.equal(live(R), "Of the 2 validators connected now that say their release, 1 runs rc.14.");
  R.status.net.peer_agents = [{ agent: "6529-validator/0.1.0-rc.13", peers: 1 }];
  assert.equal(live(R), "The one validator connected now that says its release doesn't run rc.14.");
  R.status.net.peer_agents = [{ agent: "other/1.0", peers: 9 }, { agent: "6529-validator", peers: 2 }];
  assert.equal(live(R), null, "no validator that says its release");
  // under the lead, before the rows
  const kids = [...card(S).childNodes].map((n) => n.getAttribute && n.getAttribute("class"));
  assert.ok(kids.indexOf("small runlive mt8") === kids.indexOf("small runlead") + 1, kids.join(" | "));
});

test("Validators by version: a release below the list's min_supported is marked in a word, and only then", () => {
  store.clear();
  const marks = (S) => all(runCard(S), "li").map((r) => all(r, "span.below").map(textOf)[0] || null);
  assert.deepEqual(marks(scene()), [null, null, "below minimum", null]);
  const mark = all(runCard(scene()), "span.below")[0];
  assert.equal(mark.getAttribute("title"), "Older than rc.10, the oldest release 6529's list still supports");
  assert.deepEqual(marks(scene({ min: null })), [null, null, null, null]);
  assert.deepEqual(marks(scene({ min: "0.1.0-rc.14" })), [null, "below minimum", "below minimum", null]);
});

test("Validators by version: no line at the card's foot; where the figures come from is said once, in the lead", () => {
  store.clear();
  const k = runCard(scene());
  assert.equal(all(k, "p.cap").length, 0);
  assert.equal(all(k, "p").length, 1, "the lead line only, with no peer agents (rc.24's live line comes with them)");
  assert.doesNotMatch(textOf(k), /latest daily report|Updates show from the next day/);
  assert.equal(textOf(page(scene())).split("daily report").length, 2, "once on the page");
  // the table is the card's last part
  assert.equal(all(k.lastChild, "ul.counts").length, 1);
});

test("Validators by version: a sliver still draws a dot, and the track is a hairline", () => {
  store.clear();
  const S = scene();
  const ms = S.network.members.accounts.flatMap((a) => a.machines);
  ms[0].weight = 99_600_000;
  ms[1].weight = 0;
  [ms[2], ms[3]].forEach((m) => { m.weight = 0; });
  ms[4].weight = 400_000;
  ms[4].report = { ...machine("x", 0, "0.1.0-rc.15").report, software: "0.1.0-rc.15" };
  const rows = all(runCard(S), "li");
  const sliver = rows.find((r) => textOf(all(r, "span.cn")[0]) === "rc.15");
  assert.equal(seen(all(sliver, "b")[0]), "<1%");
  const bar = all(sliver, "svg.rbar")[0];
  // its share, and a dot of 6 px that keeps its size at any width
  const v = all(bar, "rect.rbar-v");
  assert.equal(v.length, 2);
  assert.equal(v[1].getAttribute("width"), "6");
  assert.equal(bar.getAttribute("viewBox"), null);
  // a release at 0% draws no share at all
  const none = rows.find((r) => textOf(all(r, "span.cn")[0]) === "rc.13");
  assert.equal(all(all(none, "svg.rbar")[0], "rect.rbar-v").length, 0);
  assert.match(css, /\.rbar-t \{ fill: var\(--line-2\); \}/);
  assert.equal(all(bar, "rect.rbar-t")[0].getAttribute("height"), "1");
});

test("the facts card: every row a bold value with its unit, then grey detail", () => {
  store.clear();
  const k = all(page(scene()), "section.tdhcard")[0];
  // the three figures at the top too
  assert.deepEqual(all(k, "div.tdhnum").map((n) => textOf(n).split(" ").slice(0, 2).join(" ")), ["100.0M TDH", "100.0M TDH", "66.7M TDH"]);
  const rows = all(k, "div.tdhrow");
  assert.ok(rows.length >= 1);
  for (const r of rows) {
    const kids = [...r.childNodes].map((n) => n.getAttribute && n.getAttribute("class"));
    assert.deepEqual(kids.slice(0, 2), ["label", "tdhfig"], textOf(r));
    assert.match(textOf(all(r, "span.tdhfig")[0]), / TDH$/, textOf(r));
  }
  assert.match(textOf(rows.find((r) => /All TDH/.test(textOf(r)))), /^All TDH 2\.1B TDH 5% of it validates today$/);
});

test("the facts card's foot: when signing closes, then What agreed means as a link and See the certificate on one line", () => {
  store.clear();
  const k = all(page(scene()), "section.tdhcard")[0];
  const foot = all(k, "div.factfoot")[0];
  assert.ok(foot, "one line for the two");
  assert.deepEqual([...foot.childNodes].map((n) => n.tagName.toLowerCase()), ["details", "a"]);
  // the card's How?: what agreed means, or who signed it where few accounts did
  assert.match(textOf(all(foot, "summary")[0]), /^(What agreed means|Who signed it)$/);
  assert.match(textOf(all(foot, "a.more")[0]), /^See the certificate/);
  // the time on its own line just above, and nothing else between
  const kids = [...k.childNodes], above = kids[kids.indexOf(foot) - 1];
  assert.match(textOf(above), /^(Signing closes at|Final at|Final since) /);
  assert.equal(all(above, "details").length, 0);
  assert.equal(kids.indexOf(foot), kids.length - 1, "the card's last line");
  // one line, the summary as a link, no big gap
  assert.match(css, /\.factfoot \{ display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 20px; margin-top: 6px; \}/);
  // every fold's summary in the link colour and weight (2 Dec: one disclosure style)
  assert.match(css, /\ndetails\.how summary \{[^}]*font-weight: 600;[^}]*color: var\(--you-ink\);[^}]*\}/);
  assert.match(css, /\.factfoot a\.more \{ margin-top: 0; \}/);
});

test("the facts card: Tomorrow's label keeps \"so far\" together, so a phone never leaves \"far\" alone", () => {
  store.clear();
  const S = scene();
  S.network.next_members = [{ wallet: ACCOUNT, keys: 2, tdh: 30_000_000 }];
  Object.assign(S.network, { next_accounts: 1, next_keys: 2 });
  const row = all(all(page(S), "section.tdhcard")[0], "div.tdhrow")[0];
  const label = all(row, "span.label")[0];
  assert.equal(textOf(label), "Tomorrow, registered so far");
  assert.equal(textOf(all(label, "span.nw")[0]), "so far");
});

// rc.15: 73% + 16% + 10% + 2% made 101%. Whole percents by the
// largest remainder add up to 100.
test("Validators by version: the shares add up to 100%, by the largest remainder", () => {
  assert.deepEqual(N.wholePcts([0.725, 0.164, 0.096, 0.015]), [73, 16, 10, 1]);
  assert.deepEqual(N.wholePcts([0.3, 0.5, 0.15, 0.05]), [30, 50, 15, 5]);
  assert.deepEqual(N.wholePcts([1 / 3, 1 / 3, 1 / 3]), [34, 33, 33]);
  assert.deepEqual(N.wholePcts([1]), [100]);
  for (const v of [[0.725, 0.164, 0.096, 0.015], [0.996, 0.004], [0.2, 0.2, 0.2, 0.2, 0.2], [0.123, 0.456, 0.421]]) {
    assert.equal(N.wholePcts(v).reduce((a, b) => a + b, 0), 100, v.join());
  }
  // on the card: 72.5M, 16.4M, 9.6M and 1.5M of 100M
  const S = scene();
  const ms = S.network.members.accounts.flatMap((a) => a.machines);
  [[72_500_000, "0.1.0-rc.14"], [16_400_000, "0.1.0-rc.13"], [9_600_000, "0.1.0-rc.9"], [1_500_000, undefined]].forEach(([w, sw], i) => {
    ms[i].weight = w;
    ms[i].report = sw === undefined ? null : { ...(ms[i].report || machine("x", 0, sw).report), software: sw };
  });
  ms[4].weight = 0;
  ms[4].report = null;
  const k = runCard(S);
  const pcts = all(k, "li").map((r) => seen(all(r, "b")[0]));
  assert.deepEqual(pcts, ["73%", "16%", "10%", "1%"]);
  // a sliver is "<1%", on one line in its column (rc.18: "under 1%" took
  // two), and its neighbour never says 100% beside it
  const near = scene();
  const nm = near.network.members.accounts.flatMap((a) => a.machines);
  nm.forEach((m, i) => { m.weight = i === 4 ? 400_000 : 24_900_000; m.report = i === 4 ? null : { ...(m.report || machine("x", 0, "0.1.0-rc.14").report), software: "0.1.0-rc.14" }; });
  const nk = runCard(near);
  assert.deepEqual(all(nk, "li").map((r) => seen(all(r, "b")[0])), [">99%", "<1%"]);
  assert.deepEqual(N.versionShares(near.network.members).map((r) => r.pct), [">99%", "<1%"]);
  // all of it is 100%
  const whole = scene();
  for (const m of whole.network.members.accounts.flatMap((a) => a.machines)) m.report = { ...(m.report || machine("x", 0, "0.1.0-rc.14").report), software: "0.1.0-rc.14" };
  assert.deepEqual(N.versionShares(whole.network.members).map((r) => r.pct), ["100%"]);
});
