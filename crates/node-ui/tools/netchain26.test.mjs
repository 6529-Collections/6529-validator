// rc.26, on the testers' Network pages (69 to 79
// validators from 56 to 75 identities, where the network has about 292 from
// about 271): the page's own list holds only the accounts whose
// authorization this computer could check. From rule version 5 consensus,
// attestations and awards read the chain's roster, so the Network page's
// validator and account counts, and its list, come from it
// (GET /api/v1/chain/roster), each key's facts from the own list joined by
// keyId, a key the own list lacks "not known here". Without the chain's
// roster of today, the counts are the own list's, said as known to this
// computer, and a chain catching up says so.
//
//   node --test crates/node-ui/tools/netchain26.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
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
const CLOUD = "0x5eed0000000000000000000000000000000000ab";
const OFFICE = "0xb07a00000000000000000000000000000000e4d2";
const NEW = "0x1ace00000000000000000000000000000000beef";
// Two accounts only the chain's roster holds here: an address with two
// validators, and an identity's 32-byte account.
const FAR = "0xfa0000000000000000000000000000000000f001";
const IDENT = "0x" + "3f".repeat(32);
const idOf = (code) => "0x" + code.repeat(8);

// A validator as node members.rs sends it, every day since the network's
// first known here and signed.
function machine(o) {
  return {
    key_id: idOf(o.code), code: o.code, weight: o.weight, own: false, today: o.today || "SIGNED", signed_unix: null,
    first_signed_day: D1, first_signed_sure: true, last_signed_day: T, unknown_after_last: 0,
    signed_7: 7, signed_30: 13, known_7: 7, known_30: 13, unknown_7: 0, unknown_30: 0, link: o.link || null,
    report: { cycle_day: T - 1, infrastructure: "home", continent: "EUROPE", country: "DE", state: null, metro: null, software: "0.1.0-rc.26", source_class: "VERIFIED" },
  };
}

// The node's own list: the three accounts whose grants it checked, W 1,000.
function scene(o = {}) {
  store.clear();
  const members = {
    cycle_day: T, w: 1000, signers_from: D1,
    accounts: [
      { wallet: CLOUD, tdh: 500, weight: 500, own: false, machines: [machine({ code: "c10ad001", weight: 500, link: "TOR" })] },
      { wallet: OFFICE, tdh: 300, weight: 300, own: false, machines: [machine({ code: "0ff1e2e3", weight: 300 })] },
      { wallet: NEW, tdh: 200, weight: 200, own: false, machines: [machine({ code: "9e3b1c22", weight: 200 })] },
    ],
  };
  const st = status({ today: T, now: T * DAY + 15 * 3600, grantedFor: ACCOUNT, peers: 3, cycles: [rec(T, "SIGNED", { computed: true, cert: cert(T, { acc: 2, keys: 3, signed: 2, sw: 70 }) })] });
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  S.network = { ...S.network, cycle_day: T, accounts: 3, keys: 3, w: 1000, members, connections: [], history_held: true, first_day: D1, first_day_exact: true };
  if (o.chain !== undefined) S.chainRoster = o.chain;
  return S;
}

// The chain's roster of today: the own list's three accounts, with the
// chain's weights, and three keys of two accounts it lacks; this
// computer's own key among them, under its account.
function chain(o = {}) {
  const k = (code, account, weight, x = {}) => ({ key_id: x.id || idOf(code), key_code: code, account, weight: String(weight), active: true, first: false });
  const keys = [
    k("c10ad001", CLOUD, 480), k("fa000001", FAR, 400), k("0ff1e2e3", OFFICE, 300), k("fa000002", FAR, 250),
    k("9e3b1c22", NEW, 200), k("3f3f0003", IDENT, 120), k("9f3a2c71", ACCOUNT, 50, { id: KEY_ID }),
  ];
  return { day: T, date: "2026-11-14", state: "live", held: true, accounts: 6, validators: 7, w: "1800", active: 7, active_accounts: 6, keys, as_of: { height: 9, time: 9, final: false }, ...o };
}
const rowOf = (v, code) => textOf(all(v.main, "li.mrow").find((r) => textOf(r).includes(code)));
// The headline as a browser shows it: the test DOM puts a space between
// the linked counts and the period after them.
const head = (v) => textOf(all(v.main, "h1")[0]).replace(/ \.$/, ".");

test("the headline and the list count the chain's validators and accounts, not this computer's own list", () => {
  const S = scene({ chain: chain() });
  const v = P.network(S, actions());
  assert.equal(textOf(all(v.main, "h1")[0]), "7 validators from 6 identities take part today.");
  assert.equal(textOf(all(v.main, "span.vcount")[0]), "6 identities · 7 validators");
  assert.doesNotMatch(textOf(all(v.main, "h1")[0]), /known to/);
  // every key on the chain's list is listed, its own list's three and the four it lacks
  S.validatorsAll = true;
  const rows = all(P.network(S, actions()).main, "li.mrow").map(textOf);
  assert.equal(rows.length, 7);
  for (const c of ["c10ad001", "fa000001", "0ff1e2e3", "fa000002", "9e3b1c22", "3f3f0003", "9f3a2c71"]) assert.ok(rows.some((r) => r.includes(c)), c);
  // grouped by the chain's accounts, heaviest first: the two-key account in one block
  const cards = all(P.network(S, actions()).main, "li.acard");
  assert.equal(cards.length, 6);
  assert.match(textOf(cards[0]), /^0xfa00…f001 2 validators Weight: 36\.1%/);
  // the day's TDH card, one source for each figure: the
  // certificate's W (100) with the certificate's own keys, as what this
  // validator sees of the network's 7 (0.31.0: never as the day's), and
  // its 2/3 of that same W; the chain's own W and counts in a row of
  // their own, never beside the certificate's W
  const sec = all(v.main, "section.tdhcard")[0], card = textOf(sec);
  assert.equal(textOf(all(sec, "div.nstat")[0]), "Validating TDH your validator sees 100 TDH 3 of the network's 7 validators. After the 19.99% limit per identity.");
  assert.match(card, /2\/3 of what your validator sees 67 TDH Passed .* 0 2\/3 of what your validator sees 100 TDH/);
  assert.doesNotMatch(textOf(all(sec, "div.nstats")[0]), /6 identities|7 validators ·|Validating TDH today/);
  assert.equal(textOf(all(sec, "div.tdhrow").find((r) => /On the 6529 chain/.test(textOf(r)))), "On the 6529 chain today 1,800 TDH 6 identities · 7 validators");
  // the tiles: no "of 3" under the chain roster's 7 (the certificate's
  // roster isn't the day's); "signed" alone
  const tiles = textOf(all(v.main, "section.health")[0]);
  assert.match(tiles, /Validators 2 signed so far /);
  assert.doesNotMatch(tiles, /of 3 signed/);
});

// Each figure with its source: a certificate whose keys are
// the chain roster's size is the network's, said plainly, "of N" in the
// tiles; this computer's own list's W with its own counts, known here.
test("the TDH card and the tiles keep each figure with its source", () => {
  // the day's certificate on the chain roster's 7 keys and 6 identities
  const S = scene({ chain: chain() });
  Object.assign(S.status.cycles[0].certificate, { key_count: 7, roster_accounts: 6 });
  const v = P.network(S, actions());
  const card = textOf(all(v.main, "section.tdhcard")[0]);
  assert.match(card, /^Validating TDH today 100 TDH 6 identities · 7 validators After the 19\.99% limit per identity\. Signed/);
  assert.doesNotMatch(card, /known here/);
  assert.match(textOf(all(v.main, "section.health")[0]), /Validators 2 of 7 signed so far /);
  // another result's certificate on the same keys: plain as well
  const same = scene({ chain: chain() });
  Object.assign(same.status.cycles[0].certificate, { key_count: 7, roster_accounts: 6, ours: false });
  assert.match(textOf(all(P.network(same, actions()).main, "section.tdhcard")[0]), /^Validating TDH today 100 TDH 6 identities · 7 validators After the 19\.99% limit per identity\. Signed/);
  // no certificate: the own list's W (1,000) with the own list's counts
  const own = scene({ chain: null });
  own.status.cycles = [rec(T, "OPEN")];
  own.network.recent = [];
  const oc = textOf(all(P.network(own, actions()).main, "section.tdhcard")[0] || { childNodes: [] });
  assert.match(oc, /^Validating TDH your validator sees 1,000 TDH 3 validators from 3 identities\. The network may have more\. /);
  assert.match(oc, /3 of the 3 identities your validator sees/);
});

// Another result's certificate beside the chain
// roster's headline keeps its counts as the certificate's where they
// differ from the roster's, never plainly as the network's.
test("another result's certificate keeps its counts as the certificate's where they differ from the chain's roster", () => {
  const S = scene({ chain: chain() });
  Object.assign(S.status.cycles[0].certificate, { ours: false, roster_accounts: 4 });
  const v = P.network(S, actions());
  assert.equal(textOf(all(v.main, "h1")[0]), "7 validators from 6 identities take part today.");
  const card = textOf(all(v.main, "section.tdhcard")[0]);
  assert.match(card, /^Validating TDH today 100 TDH 4 identities · 3 validators on the certificate Signed/);
  assert.match(card, /2 of 4 identities on the certificate/);
  assert.doesNotMatch(card, /known here/);
  // without the chain's roster the headline counts this computer's own
  // list (3 identities, 3 validators): the same rule against those
  const own = scene({ chain: null });
  Object.assign(own.status.cycles[0].certificate, { ours: false, roster_accounts: 4 });
  const oc = textOf(all(P.network(own, actions()).main, "section.tdhcard")[0]);
  assert.match(oc, /^Validating TDH today 100 TDH 4 identities · 3 validators on the certificate Signed/);
  // the same counts as the own list: plain
  const plain = scene({ chain: null });
  Object.assign(plain.status.cycles[0].certificate, { ours: false, roster_accounts: 3 });
  const pc = textOf(all(P.network(plain, actions()).main, "section.tdhcard")[0]);
  assert.match(pc, /^Validating TDH today 100 TDH 3 identities · 3 validators Signed/);
  assert.doesNotMatch(pc, /on the certificate|known here/);
});

// A certificate from a build before roster_accounts names
// no count of accounts; the limit's line, from six accounts (P53 §6.3),
// stands on the chain's roster's count, else the own list's.
test("the limit's line stands for a certificate that names no accounts, by the chain's roster", () => {
  const S = scene({ chain: chain() });
  assert.equal(S.status.cycles[0].certificate.roster_accounts, undefined);
  assert.match(textOf(all(P.network(S, actions()).main, "section.tdhcard")[0]), /After the 19\.99% limit per identity\./);
  // the own list alone, three accounts: under six, no line
  assert.doesNotMatch(textOf(all(P.network(scene({ chain: null }), actions()).main, "section.tdhcard")[0]), /19\.99% limit/);
  // the own list of six: the line, without the chain's roster
  const six = scene({ chain: null });
  for (const i of [1, 2, 3]) six.network.members.accounts.push({ wallet: "0x" + String(i).repeat(40), tdh: 10, weight: 10, own: false, machines: [machine({ code: `aa0000a${i}`, weight: 10 })] });
  assert.match(textOf(all(P.network(six, actions()).main, "section.tdhcard")[0]), /After the 19\.99% limit per identity\./);
  // a certificate that names five: its count rules, no line
  const five = scene({ chain: chain() });
  five.status.cycles[0].certificate.roster_accounts = 5;
  assert.doesNotMatch(textOf(all(P.network(five, actions()).main, "section.tdhcard")[0]), /19\.99% limit/);
});

test("a key on the chain's list keeps what this computer knows of it, joined by keyId, with the chain's weight", () => {
  const S = scene({ chain: chain() });
  const v = P.network(S, actions());
  // its days, today's signature and its place from the own list
  assert.match(rowOf(v, "c10ad001"), /Germany/);
  assert.match(rowOf(v, "c10ad001"), /Last 7 days: 7 of 7 /);
  assert.match(rowOf(v, "c10ad001"), /Signed$/);
  // its weight and counted TDH from the chain: 480 of 1,800
  assert.match(rowOf(v, "c10ad001"), /Weight: 26\.7% Counted TDH: 480 /);
  // the connection the own list knows
  S.netOpen = new Set([idOf("c10ad001")]);
  assert.match(textOf(all(P.network(S, actions()).main, "div.mmore")[0]), /Connection Connected to this computer, through Tor/);
});

test("a key the own list lacks is listed with each fact not known here, never as a miss", () => {
  const S = scene({ chain: chain() });
  const v = P.network(S, actions());
  const far = rowOf(v, "fa000001");
  assert.match(far, /^No report here yet fa000001 /);
  assert.match(far, /Signing since Not known here /);
  assert.match(far, /Last 7 days: Not known here /);
  assert.match(far, /Not known here$/);
  assert.doesNotMatch(far, /Didn't sign|Not yet|0 of/);
  // its details say so too
  S.netOpen = new Set([idOf("fa000001")]);
  const more = textOf(all(P.network(S, actions()).main, "div.mmore")[0]);
  assert.match(more, /Software Not known here Ethereum Not known here Signing since Not known here Last signed Not known here Where Not known here Connection Not known here Newest report None has reached this computer yet/);
  // the line under the list says why: the three keys of accounts the own
  // list lacks, never this computer's own key, whose days its status holds
  assert.equal(textOf(all(v.main, "p.chainonly")[0]), "The list is the 6529 chain's. This computer has no record of 3 of them.");
  // none lacking: no line
  const whole = scene({ chain: chain({ keys: chain().keys.filter((k) => ["c10ad001", "0ff1e2e3", "9e3b1c22"].includes(k.key_code)), validators: 3, accounts: 3 }) });
  assert.equal(all(P.network(whole, actions()).main, "p.chainonly").length, 0);
  assert.equal(textOf(all(P.network(whole, actions()).main, "h1")[0]), "3 validators from 3 identities take part today.");
  // an identity's account shows its 32-byte ID; this computer's own key is marked
  S.validatorsAll = true;
  const all7 = P.network(S, actions());
  assert.match(rowOf(all7, "3f3f0003"), /^0x3f3f…3f3f/);
  assert.match(rowOf(all7, "9f3a2c71"), /This computer/);
  // the location card counts the reports held, the rest said as having none here
  assert.match(words(all7), /Each bar is out of the 3 validators whose report has reached this computer\. 4 more have none here yet\./);
});

test("the chain's roster is taken only when it is today's and whole; a chain catching up says so", () => {
  // the route not there (an older node, no chain): the own list, said so, no line
  for (const c of [undefined, null]) {
    const v = P.network(scene({ chain: c }), actions());
    assert.equal(head(v), "This computer knows 3 validators from 3 identities.");
    assert.equal(all(v.main, "p.netchainline").length, 0);
  }
  // catching up, with an older day's roster: never its counts
  const behind = P.network(scene({ chain: chain({ day: T - 2, state: "catching_up" }) }), actions());
  assert.equal(head(behind), "This computer knows 3 validators from 3 identities.");
  assert.equal(textOf(all(behind.main, "p.netchainline")[0]), "The 6529 chain on this computer is catching up. Until then, the counts are of the validators known here.");
  assert.equal(textOf(all(behind.main, "span.vcount")[0]), "3 identities · 3 validators known here");
  // live, its head still on yesterday: no word of catching up
  const quiet = P.network(scene({ chain: chain({ day: T - 1 }) }), actions());
  assert.equal(textOf(all(quiet.main, "p.netchainline")[0]), "The 6529 chain here has no block of today yet. Until then, the counts are of the validators known here.");
  // catching up is the chain view's word (GET /chain), the roster's answer aside
  const cu = scene({ chain: chain({ day: T - 1 }) });
  cu.chain = { state: "catching_up" };
  assert.match(textOf(all(P.network(cu, actions()).main, "p.netchainline")[0]), /^The 6529 chain on this computer is catching up\./);
  const live = scene({ chain: chain({ day: T - 2, state: "catching_up" }) });
  live.chain = { state: "live" };
  assert.match(textOf(all(P.network(live, actions()).main, "p.netchainline")[0]), /^The 6529 chain here has no block of today yet\./);
  // the route not answering in time (503) leaves it unset: the own list's
  // words, no line, nothing said of an error
  const slow = scene({ chain: undefined });
  slow.chain = { state: "live" };
  const sv = P.network(slow, actions());
  assert.equal(head(sv), "This computer knows 3 validators from 3 identities.");
  assert.equal(all(sv.main, "p.netchainline").length, 0);
  assert.doesNotMatch(words(sv), /error|couldn't|failed/i);
  // today's record not fixed yet, or a list the store no longer holds whole: not taken
  for (const c of [chain({ held: false, accounts: 0, validators: 0, keys: [] }), chain({ keys: chain().keys.slice(0, 3) })]) {
    const v = P.network(scene({ chain: c }), actions());
    assert.match(textOf(all(v.main, "h1")[0]), /^This computer knows /);
  }
  // the helpers on their own
  const S = scene({ chain: chain() });
  assert.equal(N.chainRosterOf(S).validators, 7);
  assert.equal(N.chainBehind(S, S.network.members), null);
  const m = N.chainMembers(S, S.network.members, chain());
  assert.equal(m.w, 1800);
  assert.deepEqual(m.accounts.map((a) => a.machines.length), [2, 1, 1, 1, 1, 1]);
  assert.equal(m.accounts.find((a) => a.wallet === CLOUD).machines[0].signed_7, 7, "joined by keyId");
});

// rc.26: at 390 px "240 identities · 240 validators known
// to this computer" ran past its 350 px column, on a no-wrap line. The
// page's own phrase, "known here", and the count wraps on a phone.
test("the own list's counts say known here: beside the list, under the location card, in Tomorrow's row and on Today", async () => {
  const own = scene({ chain: null });
  own.network.next_members = [{ wallet: CLOUD, keys: 2, tdh: 500 }];
  own.network.next_accounts = 1;
  own.network.next_keys = 2;
  const t = words(P.network(own, actions()));
  assert.equal(textOf(all(P.network(own, actions()).main, "span.vcount")[0]), "3 identities · 3 validators known here");
  assert.match(t, /Each bar is out of all 3 validators known here\. /);
  assert.match(t, /Tomorrow, registered so far \S+ TDH 1 identity · 2 validators known here/);
  // Validators by version says it in its lead, as the location card does
  assert.match(textOf(all(P.network(own, actions()).main, "p.runlead")[0]), / The counts are of the validators known here\.$/);
  // from the chain's roster, every key reported: the network's, said plainly
  const whole = scene({ chain: chain({ keys: chain().keys.filter((k) => ["c10ad001", "0ff1e2e3", "9e3b1c22"].includes(k.key_code)), validators: 3, accounts: 3 }) });
  const tw = words(P.network(whole, actions()));
  assert.match(tw, /Each bar is out of all 3 validators\. /);
  assert.doesNotMatch(textOf(all(P.network(whole, actions()).main, "p.runlead")[0]), /known here/);
  assert.equal(textOf(all(P.network(whole, actions()).main, "span.vcount")[0]), "3 identities · 3 validators");
  // tomorrow's counts are never the chain's: known here on its list too
  whole.network.next_members = [{ wallet: CLOUD, keys: 2, tdh: 500 }];
  whole.network.next_accounts = 1;
  whole.network.next_keys = 2;
  whole.validatorsDay = "tomorrow";
  assert.equal(textOf(all(P.network(whole, { ...actions(), rerender() {} }).main, "span.vcount")[0]), "1 identity · 2 validators known here");
  // Today's line from the same own roster
  const U = await import("../assets/setup.js");
  const line = U.foundingLine({ ...own, status: { ...own.status, net: { ...own.status.net, peers: 3 } } }, { later: true }, V.machine(own), null);
  assert.match(line, /^3 identities known here signed in the past week\./);
  // tomorrow's growth, for a key that counts from tomorrow, said as known
  // here; never beside today's share, nor for a key from a later day (the
  // setup answer's 70 words)
  own.network.next_accounts = 5;
  const S1 = { ...own, status: { ...own.status, net: { ...own.status.net, peers: 3 } } };
  const L = await import("../assets/lib.js");
  assert.equal(U.foundingLine(S1, { later: true, from: T + 1, ready: true }, V.machine(own), null), `3 identities known here signed in the past week. Yours is one of 5 identities known here for ${L.dayDate(T + 1)}.`);
  assert.equal(U.foundingLine(S1, { later: true, from: T + 1, ready: false }, V.machine(own), null), "3 identities known here signed in the past week.");
  assert.equal(U.foundingLine(S1, { later: true, from: T + 1, ready: true }, V.machine(own), "48.0%"), "3 identities known here signed in the past week. So far 48.0% of their TDH has signed today.");
  assert.equal(U.foundingLine(S1, { later: true, from: T + 2, ready: true }, V.machine(own), null), "3 identities known here signed in the past week.");
});

test("on a phone the list's count wraps in its column", () => {
  const css = readFileSync(new URL("../assets/app.css", import.meta.url), "utf8");
  const at = css.indexOf(".vtools .vcount { white-space: normal;");
  assert.ok(at > 0, "the phone rule");
  const open = css.lastIndexOf("@media (max-width: 760px) {", at);
  assert.ok(open > 0 && !/\n\}/.test(css.slice(open, at)), "inside the phone block");
  // the wide screen keeps it on one line
  assert.match(css, /\n\.vtools \.vcount \{ white-space: nowrap; \}/);
});

// rc.26: the chain's roster counts whatever day the
// own list is of, or with none; joined facts only from an own list of the
// same day.
test("today's chain roster is taken with no own list, or one of another day, every row then the chain's alone", () => {
  // no own list here: the chain's size and list, the day's state under it
  const none = scene({ chain: chain() });
  none.network.members = null;
  const v = P.network(none, { ...actions(), rerender() {} });
  assert.equal(textOf(all(v.main, "h1")[0]), "7 validators from 6 identities take part today.");
  assert.equal(textOf(all(v.main, "span.vcount")[0]), "6 identities · 7 validators");
  assert.match(rowOf(v, "c10ad001"), /Last 7 days: Not known here Not known here$/);
  // an own list of yesterday (a joiner): the chain's today, no facts joined
  const old = scene({ chain: chain() });
  old.network.members.cycle_day = T - 1;
  const ov = P.network(old, actions());
  assert.equal(textOf(all(ov.main, "h1")[0]), "7 validators from 6 identities take part today.");
  assert.match(rowOf(ov, "c10ad001"), /Last 7 days: Not known here /);
  assert.doesNotMatch(rowOf(ov, "c10ad001"), /7 of 7/);
  assert.equal(N.chainMembers(old, old.network.members, chain()).accounts.flatMap((a) => a.machines).filter((k) => !k.chain_only).length, 0);
  // the head says one day: the eyebrow today's, as the
  // headline and the list, no "Newest checked day" tag; the line under the
  // tiles says only the day's figures are the older day's
  const ot = words(ov);
  assert.match(ot, new RegExp(`^The network · ${L.dayDate(T)} 7 validators from 6 identities take part today\\.`));
  assert.doesNotMatch(ot, /Newest checked day/);
  assert.equal(textOf(all(ov.main, "p.joinline")[0]), `This computer is still downloading the network's history, so the day's figures are of ${L.dayDate(T - 1)}, the newest day it has checked.`);
  assert.doesNotMatch(ot, /so it shows/);
  // no own list at all: the eyebrow today's too
  assert.match(words(v), new RegExp(`^The network · ${L.dayDate(T)} 7 validators from 6 identities take part today\\.`));
  // without the chain's roster the joiner's page is as before
  const plain = scene({ chain: null });
  plain.network.members.cycle_day = T - 1;
  const pt = words(P.network(plain, actions()));
  assert.match(pt, new RegExp(`^The network · ${L.dayDate(T - 1)} Newest checked day`));
  assert.match(pt, new RegExp(`so it shows ${L.dayDate(T - 1)}, the newest day it has checked\\.`));
});

// Tomorrow's tab on the late starter's path: its days signed
// come from the own list, whatever day it is of; an account with no record
// here is "Not known here", never "Not signed yet".
test("Tomorrow's list takes each account's days from the own list; one with no record here is not known here", () => {
  const next_members = [{ wallet: CLOUD, keys: 1, tdh: 480 }, { wallet: FAR, keys: 2, tdh: 650 }, { wallet: "0x7e57000000000000000000000000000000000001", keys: 1, tdh: 90 }];
  const tmr = (S) => {
    S.network.next_members = next_members;
    S.network.next_accounts = 3;
    S.network.next_keys = 4;
    S.validatorsDay = "tomorrow";
    return all(P.network(S, { ...actions(), rerender() {} }).main, "li.nrow").map(textOf);
  };
  // an own list of yesterday, today's chain roster taken
  const old = scene({ chain: chain() });
  old.network.members.cycle_day = T - 1;
  const rows = tmr(old);
  assert.match(rows.find((r) => r.startsWith("0x5eed")), /Signed 13 of 13 days since /);
  assert.match(rows.find((r) => r.startsWith("0x7e57")), /Not known here$/, "on no list here: not known");
  // the same without the chain's roster: the same days
  const plain = scene({ chain: null });
  plain.network.members.cycle_day = T - 1;
  assert.match(tmr(plain).find((r) => r.startsWith("0x5eed")), /Signed 13 of 13 days since /);
  // no own list: an account on the chain's list has no record here
  const none = scene({ chain: chain() });
  none.network.members = null;
  const nr = tmr(none);
  assert.match(nr.find((r) => r.startsWith("0xfa00")), /Not known here$/);
  assert.doesNotMatch(nr.find((r) => r.startsWith("0xfa00")), /Not signed yet/);
});

test("this computer's own key on the chain's list, missing from its own list, says what it knows of its signatures", () => {
  const S = scene({ chain: chain() });
  S.status.keys[0].last_signed_day = T - 1;
  S.status.cycles[0].keys = [{ key_id: KEY_ID, outcome: "SIGNED", reason: null, signed_unix: T * DAY + 900, published_unix: null, grant_hash: null, in_certificate: false }];
  S.validatorsAll = true;
  S.netOpen = new Set([KEY_ID]);
  const v = P.network(S, actions());
  assert.match(rowOf(v, "9f3a2c71"), /This computer .*Signed/);
  assert.doesNotMatch(rowOf(v, "9f3a2c71"), /Not known here$/);
  assert.match(textOf(all(v.main, "div.mmore")[0]), new RegExp(`Last signed ${L.dayDate(T - 1)}`));
  // not signed yet today: "Not yet", never "Not known here"
  const N2 = scene({ chain: chain() });
  N2.status.cycles[0].keys = [];
  assert.match(rowOf(P.network(N2, { ...actions(), rerender() {} }), "9f3a2c71"), /Not yet$/);
  // Its "Signing since" and "Last 7 days" from its
  // status too. It counts from T - 5; the days T - 5 to T - 1 have final
  // certificates here, its signature in all but T - 3's: 4 of 5.
  const own = scene({ chain: chain() });
  Object.assign(own.status.keys[0], { first_signed_day: T - 5, first_signed_sure: true, counts_from_day: T - 5, last_signed_day: T - 1 });
  for (let d = T - 5; d < T; d++) {
    const keys = [{ key_id: KEY_ID, outcome: "SIGNED", reason: null, signed_unix: d * DAY + 900, published_unix: null, grant_hash: null, in_certificate: d !== T - 3 }];
    own.status.cycles.push(rec(d, "CERTIFIED", { computed: true, cert: cert(d, { final: true }), keys }));
  }
  own.validatorsAll = true;
  const row = rowOf(P.network(own, { ...actions(), rerender() {} }), "9f3a2c71");
  assert.match(row, new RegExp(`Signing since ${L.dayDate(T - 5)} `));
  assert.match(row, /Last 7 days: 4 of 5 /);
  // a day with no final certificate here is not known here, never a miss
  own.status.cycles = own.status.cycles.filter((r) => r.day !== T - 2);
  assert.match(rowOf(P.network(own, { ...actions(), rerender() {} }), "9f3a2c71"), /Last 7 days: 3 of 4 known /);
  // a final certificate that isn't Strong (T - 4's, 60 of 100) is no
  // record of who signed, as for every other row (members.rs strong_final):
  // not known here, never a miss
  own.status.cycles.find((r) => r.day === T - 4).certificate = cert(T - 4, { final: true, sw: 60 });
  assert.equal(own.status.cycles.find((r) => r.day === T - 4).certificate.level, "MAJORITY");
  assert.match(rowOf(P.network(own, { ...actions(), rerender() {} }), "9f3a2c71"), /Last 7 days: 2 of 3 known /);
  // "On or before" where its first signature isn't sure
  own.status.keys[0].first_signed_sure = false;
  assert.match(rowOf(P.network(own, { ...actions(), rerender() {} }), "9f3a2c71"), new RegExp(`Signing since On or before ${L.dayDate(T - 5)} `));
});

// When the page asks GET /chain/roster (network.js rosterDue, app.js's
// only gate): until it holds today's whole roster of the chain GET /chain
// names; again the next day, or for a relaunched chain (a new genesis
// within the day, as the fakenet's); never while the chain catches up.
test("the page asks for the chain's roster until it holds today's whole of the chain it runs, again for a relaunch", () => {
  const S = scene({ chain: undefined });
  S.chain = { state: "live", network_id: "0x" + "aa".repeat(32), start_time: 1_000 };
  assert.equal(N.rosterDue(S), true, "none held");
  // the answer as app.js keeps it, with the chain it was read of
  S.chainRoster = chain();
  S.chainRosterOf = N.chainOf(S);
  assert.equal(N.rosterDue(S), false, "today's whole, of this chain");
  assert.equal(N.chainRosterOf(S).validators, 7);
  // the next day: asked again, and yesterday's not taken
  S.status = { ...S.status, today: T + 1 };
  assert.equal(N.rosterDue(S), true);
  assert.equal(N.chainRosterOf(S), null);
  S.status = { ...S.status, today: T };
  // a relaunch: another genesis, the same day: asked again, the old one
  // not taken meanwhile
  S.chain = { ...S.chain, network_id: "0x" + "bb".repeat(32), start_time: 2_000 };
  assert.equal(N.rosterDue(S), true);
  assert.equal(N.chainRosterOf(S), null);
  // part of the list, or no record yet: asked again
  S.chain = { ...S.chain, network_id: "0x" + "aa".repeat(32), start_time: 1_000 };
  S.chainRoster = chain({ keys: chain().keys.slice(0, 3) });
  assert.equal(N.rosterDue(S), true);
  assert.equal(N.rosterEvery(S), 15000);
});

// A chain catching up is asked too, each minute:
// a head that lags into the day before already holds today's roster
// (chain-api roster::served), and the page takes none of another day.
test("a chain catching up is asked for its roster each minute, and today's is taken", () => {
  const S = scene({ chain: undefined });
  S.chain = { state: "catching_up", network_id: "0x" + "aa".repeat(32), start_time: 1_000 };
  assert.equal(N.rosterDue(S), true, "none held");
  assert.equal(N.rosterEvery(S), 60000);
  // yesterday's, from a head two days behind: not taken, asked again
  S.chainRoster = chain({ day: T - 1, date: "2026-11-13", state: "catching_up" });
  S.chainRosterOf = N.chainOf(S);
  assert.equal(N.chainRosterOf(S), null);
  assert.equal(N.rosterDue(S), true);
  // today's, from a head in the day before: taken, and the page counts it
  S.chainRoster = chain({ state: "catching_up" });
  assert.equal(N.chainRosterOf(S).validators, 7);
  assert.equal(N.rosterDue(S), false);
  assert.equal(N.chainBehind(S, S.network.members), null, "no catching-up line over today's counts");
  assert.equal(textOf(all(P.network(S, actions()).main, "h1")[0]), "7 validators from 6 identities take part today.");
});

// On first load GET /chain/roster can answer before
// GET /chain. That roster names no chain: it is taken, and asked once
// more when GET /chain has answered, to name it.
test("a roster read before GET /chain answered is taken, and asked once more to name its chain", () => {
  const S = scene({ chain: undefined });
  delete S.chain;
  S.chainRoster = chain();
  S.chainRosterOf = N.chainOf(S);
  assert.equal(S.chainRosterOf, null);
  assert.equal(N.chainRosterOf(S).validators, 7, "taken before GET /chain");
  assert.equal(N.rosterDue(S), false, "nothing to name it by yet");
  S.chain = { state: "live", network_id: "0x" + "aa".repeat(32), start_time: 1_000 };
  assert.equal(N.chainRosterOf(S).validators, 7, "still taken");
  assert.equal(N.rosterDue(S), true, "asked once more");
  S.chainRosterOf = N.chainOf(S);
  assert.equal(N.rosterDue(S), false);
  // a later relaunch still drops it
  S.chain = { ...S.chain, network_id: "0x" + "bb".repeat(32) };
  assert.equal(N.chainRosterOf(S), null);
});

test("the limit's line only where the own list cut an account to the chain's very weight", () => {
  const S = scene({ chain: chain() });
  Object.assign(S.network.members.accounts[0], { tdh: 600, weight: 500 });
  // the chain weighs it 480: the two lists weigh apart, no line
  assert.doesNotMatch(rowOf(P.network(S, actions()), "c10ad001"), /before the 19\.99% limit/);
  // the chain weighs it 500, as the own list cut it: the line
  const keys = chain().keys.map((k) => (k.key_code === "c10ad001" ? { ...k, weight: "500" } : k));
  const same = scene({ chain: chain({ keys }) });
  Object.assign(same.network.members.accounts[0], { tdh: 600, weight: 500 });
  assert.match(rowOf(P.network(same, actions()), "c10ad001"), /600 TDH before the 19\.99% limit/);
});

test("a chain-only key on its account's first day says First day; the columns' How? covers a validator with no record here", () => {
  const keys = chain().keys.map((k) => (k.key_code === "fa000001" ? { ...k, first: true } : k));
  const S = scene({ chain: chain({ keys }) });
  const v = P.network(S, actions());
  assert.match(rowOf(v, "fa000001"), /Last 7 days: First day /);
  assert.match(rowOf(v, "fa000002"), /Last 7 days: Not known here /);
  assert.match(words(v), /Not known here: this computer has no record of that day or validator\./);
  // its own list alone: the How? as before
  assert.match(words(P.network(scene({ chain: null }), actions())), /Not known here: this computer has no final certificate of the day\./);
});

test("on a phone the chain's line comes after the headline, beside its icon", () => {
  const css = readFileSync(new URL("../assets/app.css", import.meta.url), "utf8");
  const at = css.indexOf(".nethead .netchainline { order: 7; }");
  assert.ok(at > 0, "its place in the phone's column");
  const open = css.lastIndexOf("@media (max-width: 760px) {", at);
  assert.ok(open > 0 && !/\n\}/.test(css.slice(open, at)), "inside the phone block");
  assert.ok(css.slice(open, at).includes(".nethead h1 { order: 2; }"), "after the headline");
  assert.match(css, /\.joinline, \.laterline, \.switchnote, \.netchainline \{ display: flex;/);
  assert.match(css, /\.joinline \.g, \.laterline \.g, \.switchnote \.g, \.netchainline \.g \{ width: 16px;/);
  // the Chain page's own .chaincard .chainline is left alone: no rule of
  // Network's reaches it
  for (const line of css.split("\n")) if (/\.chainline\b/.test(line)) assert.match(line, /\.chaincard \.chainline\b/, line);
});

// An account on today's chain roster and on
// tomorrow's list but missing from the own list (an old validator that
// re-authorized lately) is not known here, with an own list of today or of
// yesterday, never "Not signed yet".
test("Tomorrow's list: an account on today's chain roster the own list lacks is not known here", () => {
  const next_members = [{ wallet: CLOUD, keys: 1, tdh: 480 }, { wallet: FAR, keys: 2, tdh: 650 }, { wallet: "0x7e57000000000000000000000000000000000001", keys: 1, tdh: 90 }];
  const rowsOf = (S) => {
    S.network.next_members = next_members;
    S.network.next_accounts = 3;
    S.network.next_keys = 4;
    S.validatorsDay = "tomorrow";
    return all(P.network(S, { ...actions(), rerender() {} }).main, "li.nrow").map(textOf);
  };
  for (const day of [T, T - 1]) {
    const S = scene({ chain: chain() });
    S.network.members.cycle_day = day;
    const rows = rowsOf(S);
    assert.match(rows.find((r) => r.startsWith("0xfa00")), /Not known here$/, `own list of ${day === T ? "today" : "yesterday"}`);
    assert.match(rows.find((r) => r.startsWith("0x5eed")), /Signed 13 of 13 days since /);
    assert.match(rows.find((r) => r.startsWith("0x7e57")), /Not known here$/, "on no list here: not known");
  }
});

// One rule on every path to Tomorrow's list.
// "Not signed yet" only where the own list holds the account and no
// signature of it; any other account, an identity's included, is "Not
// known here": with today's chain roster, after an older node's 404, with
// no answer yet (a 503), while the chain catches up, and with no own list.
test("Tomorrow's list on every path: not signed yet only for an own-list account with no signature", () => {
  const next_members = [{ wallet: CLOUD, keys: 1, tdh: 480 }, { wallet: NEW, keys: 1, tdh: 200 }, { wallet: FAR, keys: 2, tdh: 650 }, { wallet: IDENT, keys: 1, tdh: 120 }];
  const rowsOf = (S) => {
    S.network.next_members = next_members;
    S.network.next_accounts = 4;
    S.network.next_keys = 5;
    S.validatorsDay = "tomorrow";
    S.validatorsAll = true;
    const rows = all(P.network(S, { ...actions(), rerender() {} }).main, "li.nrow").map(textOf);
    const of = (w) => rows.find((r) => r.startsWith(w.slice(0, 6)));
    return { cloud: of(CLOUD), fresh: of(NEW), far: of(FAR), ident: of(IDENT) };
  };
  // NEW on the own list since today, no signature yet
  const fresh = (S) => {
    if (S.network.members) Object.assign(S.network.members.accounts[2].machines[0], { signed_7: 0, signed_30: 0, known_7: 0, known_30: 0, first_signed_day: null, last_signed_day: null });
    return S;
  };
  const taken = fresh(scene({ chain: chain() }));
  const gone = fresh(scene({ chain: null }));
  const none = fresh(scene());
  const behind = fresh(scene({ chain: chain({ day: T - 1, date: "2026-11-13" }) }));
  behind.chain = { state: "catching_up" };
  const paths = { "today's chain roster": taken, "an older node's 404": gone, "no answer yet": none, "the chain catching up": behind };
  assert.equal(N.chainBehind(behind, behind.network.members), "catching_up");
  for (const [path, S] of Object.entries(paths)) {
    const r = rowsOf(S);
    assert.match(r.cloud, /Signed 13 of 13 days since /, path);
    assert.match(r.fresh, /Not signed yet$/, `${path}: on the own list, no signature`);
    assert.match(r.far, /Not known here$/, `${path}: an address the own list lacks`);
    assert.match(r.ident, /^0x3f3f…3f3f 1 validator 120 TDH Not known here$/, `${path}: an identity's account the own list lacks`);
  }
  // no own list, with the chain's roster or without: nothing is known here
  for (const c of [chain(), null]) {
    const S = scene({ chain: c });
    S.network.members = null;
    const r = rowsOf(S);
    for (const row of [r.cloud, r.fresh, r.far, r.ident]) {
      assert.match(row, /Not known here$/, c ? "with the chain's roster" : "without it");
      assert.doesNotMatch(row, /Not signed yet/);
    }
  }
});

test("one validator from one account takes part today", () => {
  const one = chain({ keys: chain().keys.filter((k) => k.key_code === "c10ad001"), validators: 1, accounts: 1 });
  const v = P.network(scene({ chain: one }), actions());
  assert.equal(textOf(all(v.main, "h1")[0]), "1 validator from 1 identity takes part today.");
  const none = scene({ chain: one });
  none.network.members = null;
  assert.equal(textOf(all(P.network(none, { ...actions(), rerender() {} }).main, "h1")[0]), "1 validator from 1 identity takes part today.");
});

// 0.31.0 (a tester: "~131M TDH voted, 85 identities and 97 validators" for
// three days, where the chain agreed 487.2M for the day): this computer's
// own view is never shown as the day's. Its W and counts are what your
// validator sees, beside the network's count on the chain; the chain's own
// W and the day's tally (GET /chain/days, now read on /network too) in rows
// of their own.
test("the TDH card says what your validator sees, and the chain's figures for the day beside it", () => {
  const tally = (o) => ({ day: T, date: "", own: { state: "computed", root: "0xaa" }, attest: { state: "included", round: T, block: 5, keys: 1 }, tally: { round: T, root: "0xaa", weight: "1500", needed: "1200", by_class: [], passed: true, ...o }, applied: o.passed === false ? null : { height: 9, slot: 9, time: 9 }, final: false, disagreeing: "0", abstaining: "0", withholding: [], withholding_weight: "0" });
  const S = scene({ chain: chain() });
  S.chainDays = { active: true, agree_from_day: D1, agree_from_date: null, next_day: T + 1, days: [tally({})], catching_up: false };
  const sec = all(P.network(S, actions()).main, "section.tdhcard")[0];
  const card = textOf(sec);
  assert.equal(textOf(all(sec, "div.nstat")[0]), "Validating TDH your validator sees 100 TDH 3 of the network's 7 validators. After the 19.99% limit per identity.");
  const rows = all(sec, "div.tdhrow").map(textOf);
  assert.ok(rows.includes("On the 6529 chain today 1,800 TDH 6 identities · 7 validators"), rows.join(" | "));
  assert.ok(rows.includes("Signed on the 6529 chain 1,500 TDH Agreed"), rows.join(" | "));
  // must fail before 0.31.0: the own view said as the day's
  assert.doesNotMatch(card, /Validating TDH today|known here/);
  // still being signed on the chain: what signed so far and what it needs
  S.chainDays.days = [tally({ weight: "900", passed: false })];
  const open = all(all(P.network(S, actions()).main, "section.tdhcard")[0], "div.tdhrow").map(textOf);
  assert.ok(open.includes("Signed on the 6529 chain 900 TDH so far · 1,200 TDH needed"), open.join(" | "));
  // the certificate on the chain roster's size: the day's, plainly, and no
  // chain rows beside it
  const same = scene({ chain: chain() });
  same.chainDays = S.chainDays;
  Object.assign(same.status.cycles[0].certificate, { key_count: 7, roster_accounts: 6 });
  const plain = textOf(all(P.network(same, actions()).main, "section.tdhcard")[0]);
  assert.match(plain, /^Validating TDH today 100 TDH 6 identities · 7 validators /);
  assert.doesNotMatch(plain, /your validator sees|On the 6529 chain/);
  // the page reads the chain's days on /network
  const APP = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
  assert.match(APP, /if \(node && \(S\.path === "\/" \|\| S\.path === "\/network" \|\| [^\n]*\) get\("chainDays", "\/api\/v1\/chain\/days"/);
  assert.equal((APP.match(/get\("chainDays"/g) || []).length, 1, "one read of the chain's days");
});

// 0.31.0: the 2/3 figure and the bar's tick are 2/3 of this
// computer's own W, so they say so, never "2/3 needed" beside the chain's
// own figure; and every state of the chain's answer.
const dayOf = (o = {}) => ({ day: T, date: "", own: { state: "computed", root: "0xaa" }, attest: { state: "included", round: T, block: 5, keys: 1 }, tally: { round: T, root: "0xaa", weight: "1500", needed: "1200", by_class: [], passed: true }, applied: { height: 9, slot: 9, time: 9 }, final: false, disagreeing: "0", abstaining: "0", withholding: [], withholding_weight: "0", ...o });
const days = (list, o = {}) => ({ active: true, agree_from_day: D1, agree_from_date: null, next_day: T + 1, days: list, catching_up: false, ...o });
const tdhCard = (S) => all(P.network(S, actions()).main, "section.tdhcard")[0];
const chainRows = (sec) => all(sec, "div.tdhrow").map(textOf).filter((r) => /6529 chain/.test(r));

test("the chain roster held, this computer's own certificate, the chain's tally still open: 2/3 of what your validator sees", () => {
  const S = scene({ chain: chain() });
  S.chainDays = days([dayOf({ tally: { round: T, root: "0xaa", weight: "900", needed: "1200", by_class: [], passed: false }, applied: null })]);
  const sec = tdhCard(S);
  assert.equal(textOf(all(sec, "div.nstat")[2]), "2/3 of what your validator sees 67 TDH Passed");
  assert.equal(textOf(all(sec, "span.tick23")[0]), "2/3 of what your validator sees");
  assert.doesNotMatch(textOf(sec), /2\/3 needed|2\/3 of validating TDH/);
  assert.deepEqual(chainRows(sec), ["On the 6529 chain today 1,800 TDH 6 identities · 7 validators", "Signed on the 6529 chain 900 TDH so far · 1,200 TDH needed"]);
  // the day's own: the plain words
  const same = scene({ chain: chain() });
  same.chainDays = S.chainDays;
  Object.assign(same.status.cycles[0].certificate, { key_count: 7, roster_accounts: 6 });
  const plain = tdhCard(same);
  assert.equal(textOf(all(plain, "div.nstat")[2]), "2/3 needed 67 TDH Passed");
  assert.equal(textOf(all(plain, "span.tick23")[0]), "2/3 of validating TDH");
});

test("the chain's answer in each state: no roster with a tally, none (404), catching up, the day not listed yet", () => {
  // no chain roster of today, the day's tally held: this computer's own
  // counts, said as such, and the chain's tally alone
  const noRoster = scene({ chain: null });
  noRoster.chainDays = days([dayOf()]);
  const a = tdhCard(noRoster);
  assert.match(textOf(all(a, "div.nstat")[0]), /^Validating TDH your validator sees 100 TDH 3 validators\. The network may have more\./);
  assert.deepEqual(chainRows(a), ["Signed on the 6529 chain 1,500 TDH Agreed"]);
  // the route answered 404 (app.js keeps null): no chain rows, the own view still said so
  const none = scene({ chain: chain() });
  none.chainDays = null;
  const b = tdhCard(none);
  assert.deepEqual(chainRows(b), ["On the 6529 chain today 1,800 TDH 6 identities · 7 validators"]);
  assert.match(textOf(b), /^Validating TDH your validator sees /);
  const APP = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
  assert.match(APP, /get\("chainDays", "\/api\/v1\/chain\/days", 15000, \(v\) => \{ S\.chainDays = v; S\.chainDaysStale = false; \}, \(e\) => \{ S\.chainDaysStale = true; if \(e && e\.status === 404\) S\.chainDays = null; \}\)/);
  // catching up, with nothing of the day on this node's copy yet: no tally said
  const behind = scene({ chain: chain() });
  behind.chainDays = days([dayOf({ day: T - 1 })], { catching_up: true });
  assert.deepEqual(chainRows(tdhCard(behind)), ["On the 6529 chain today 1,800 TDH 6 identities · 7 validators"]);
  // the day not listed yet: none either
  const later = scene({ chain: chain() });
  later.chainDays = days([dayOf({ day: T - 1 })]);
  assert.deepEqual(chainRows(tdhCard(later)), ["On the 6529 chain today 1,800 TDH 6 identities · 7 validators"]);
  // before the rule version: nothing listed, nothing said
  const off = scene({ chain: chain() });
  off.chainDays = { active: false, agree_from_day: T + 5, agree_from_date: null, next_day: null, days: [], catching_up: false };
  assert.deepEqual(chainRows(tdhCard(off)), ["On the 6529 chain today 1,800 TDH 6 identities · 7 validators"]);
});

test("more validators seen here than the chain's roster lists: the own count alone, the chain's in its row", () => {
  const two = chain({ accounts: 2, validators: 2, active: 2, active_accounts: 2, w: "880" });
  two.keys = two.keys.slice(0, 2);
  const S = scene({ chain: two });
  const sec = tdhCard(S);
  assert.equal(textOf(all(sec, "div.nstat")[0]), "Validating TDH your validator sees 100 TDH 3 validators.");
  assert.doesNotMatch(textOf(sec), /3 of the network's 2/);
  assert.deepEqual(chainRows(sec), ["On the 6529 chain today 880 TDH 2 identities · 2 validators"]);
});

test("a day before today, seen here: Validating TDH your validator saw", () => {
  const S = scene({ chain: null });
  S.status.today = T + 1;
  const sec = tdhCard(S);
  assert.ok(sec, "the card shows the day");
  assert.match(textOf(all(sec, "div.nstat")[0]), /^Validating TDH your validator saw 100 TDH /);
});
