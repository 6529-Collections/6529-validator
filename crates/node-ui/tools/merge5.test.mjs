// Merge round 5: what the node gave the page, as tests of what the
// holder reads (tools/fixtures.mjs, tools/dom.mjs): the node's update date
// (update_by_unix), the folder the CLI needs (cli_data_dir), the counts kept
// with a grant (keys_when_held, accounts_when_held), a certificate's own
// roster's accounts (roster_accounts), and what a node without weights can't
// count.
//
//   node --test crates/node-ui/tools/merge5.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");

const D1 = V.MAINNET_FIRST_DAY;
const R0 = D1 - 1;
const T = D1 + 5;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const signedIn = (day, o = {}) => rec(day, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 900 })], cert: { ...cert(day, { final: true, acc: 5, signed: 5 }), ...o } });
const cmds = (v) => all(v.main, "code.cmd").map((c) => c.getAttribute("data-cmd"));

// -------------------------------------------------------------- the update date
// rc.25: the release's horizon is no strip and no line of the
// page's own; only the node's alert says it, from 48 hours before it with a
// newer release listed. The page still reads the node's date: past it this
// release makes no daily signatures.
test("the node's update date is no strip or line, past it this release makes no daily signatures, and a test network has none", () => {
  store.clear();
  // the node says the date: the page follows it, not the compiled one
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "OPEN"), signedIn(T - 1)] });
  st.update_by_unix = (T + 6) * DAY;
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  assert.equal(V.updateDay(S), T + 6);
  assert.deepEqual(V.deadline(S), { show: false, rose: false, days: null });
  assert.equal(V.signsNoMore(S), false);
  const t = words(V.today(S, actions()));
  assert.doesNotMatch(t, new RegExp(`signs until|${L.dayDate(T + 6)}`), t);
  assert.doesNotMatch(words(P.update(S, actions())), new RegExp(`signs until|${L.dayDate(T + 6)}`));
  assert.doesNotMatch(words(P.settings(S, actions(), "")), /Signs until/);
  // past it: no daily signatures, still with no line of its own
  st.update_by_unix = (T - 1) * DAY;
  const P1 = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  assert.equal(V.signsNoMore(P1), true);
  assert.doesNotMatch(words(V.today(P1, actions())), /signs nothing|can't read Ethereum/);
  // a node that doesn't say: the release's compiled date, Fri 15 Jan 2027
  const old = status({ today: V.FORK_DAY - 2, cycles: [rec(V.FORK_DAY - 2, "OPEN")] });
  const So = state(old);
  assert.equal(V.updateDay(So), V.FORK_DAY);
  assert.equal(L.dayDate(V.FORK_DAY), "Fri 15 Jan");
  assert.equal(V.deadline(So).show, false);
  // a test network reads no Ethereum: no date at all
  const dev = status({ today: V.FORK_DAY - 2, devnet: true, cycles: [rec(V.FORK_DAY - 2, "OPEN")] });
  dev.update_by_unix = null;
  const Sd = state(dev);
  assert.equal(V.deadline(Sd).show, false);
  assert.equal(V.signsNoMore(Sd), false);
  assert.doesNotMatch(words(V.today(Sd, actions())), /Install the next release/);
});

// -------------------------------------------------------------- Check it yourself
// Settings › Advanced: using a terminal, sent from day's certificate page.
const adv = (S, day) => { S.certDay = day; return { main: P.advancedCard(S, V.machine(S), "6529") }; };
const certCmds = (v) => all(v.main, "code.cmd").map((c) => c.getAttribute("data-cmd")).filter((c) => / cert /.test(c));

test("Check it yourself names the folder the node says the CLI needs, and only then", () => {
  store.clear();
  // mainnet with a data folder of its own: the node says it
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [signedIn(T)] });
  st.cli_data_dir = "D:/validator data";
  const v = adv(state(st), T);
  assert.deepEqual([certCmds(v)[0], certCmds(v)[2]], [
    `validator cert export ${L.isoDate(T)} --data-dir "D:/validator data"`,
    `validator verify cert certificate-${L.isoDate(T)}.ce --full --data-dir "D:/validator data"`,
  ]);
  // the default folder: no flag
  const plain = adv(state(status({ today: T, grantedFor: ACCOUNT, cycles: [signedIn(T)] })), T);
  assert.ok(certCmds(plain).every((c) => !/--data-dir/.test(c)));
  // a test network: the node's word first, the session's next, else DIR
  const dev = status({ today: T, devnet: true, grantedFor: ACCOUNT, cycles: [signedIn(T)] });
  dev.cli_data_dir = "D:/v/dn/node-3";
  const Sd = state(dev);
  Sd.session.data_dir = "D:/somewhere/else";
  assert.equal(certCmds(adv(Sd, T))[0], `validator cert export ${L.isoDate(T)} --data-dir D:/v/dn/node-3`);
  dev.cli_data_dir = null;
  Sd.session.data_dir = null;
  const look = adv(Sd, T);
  assert.equal(certCmds(look)[0], `validator cert export ${L.isoDate(T)} --data-dir DIR`);
  assert.match(words(look), /DIR: the data folder this test validator runs with/);
});

// -------------------------------------------------------------- the certificate's own roster
test("a past day's certificate says how many accounts were on its roster", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 3, cycles: [rec(T, "OPEN"), signedIn(T - 3, { roster_accounts: 7 })] });
  const v = V.certificate(state(st), actions(), T - 3, 1);
  // "5 of 7" for the day itself, though the network's figures are today's
  // round 6: the count once, "5 of 7", the sublabel says what the row is
  // language round 5: "which list?"
  // 1 Dec: the record's one count, by what it counts
  assert.match(words(v), /Identities that signed of the identities your validator sees 5 of 7/);
  assert.match(words(v), /Identities 5 of 7 signed\. Only identities that signed in the past week count\./);
  // from an older build (0): the network's own count, for its day only
  const old = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 3, cycles: [rec(T, "OPEN"), signedIn(T - 3, { roster_accounts: 0 })] });
  assert.doesNotMatch(words(V.certificate(state(old), actions(), T - 3, 1)), /of \d+ on the roster/);
});

// -------------------------------------------------------------- a node that can't weigh the day
test("a day final on the network, before this node can weigh it, gives two validators' count, not its own list", () => {
  store.clear();
  const st = status({ today: T, now: T * DAY + 20 * 3600, history: "NONE", cycles: [rec(T, "CLOSED", { keys: [outcome({ outcome: "NOT_SIGNED", reason: "BEFORE_HISTORY" })] })] });
  const S = state(st, { grants: [grant({ from: T + 1, state: "EFFECTIVE" })], nextKeys: 6 });
  S.network.unheld = [{ cycle_day: T, why: "WAITING", heard_accounts: 5, heard_final: true, heard_strong: true }];
  assert.equal(V.hasWeights(S), false);
  const t = words(V.certificate(S, actions(), T));
  assert.match(t, /This day's certificate is final on the network\./);
  // one count, identities, as a day's own certificate (1 Dec)
  assert.match(t, /Identities that signed[\s\S]{0,40}as two validators report/);
  assert.doesNotMatch(t, /6 keys|on its list so far/);
});

test("the Network page lists tomorrow's keys only from a node with weights", () => {
  store.clear();
  // the first days, listed as rows with tomorrow's under them
  const D3 = D1 + 2;
  const finals = [signedIn(D3 - 1), signedIn(D3 - 2)];
  const recent = finals.map((r) => r.certificate);
  const blind = status({ today: D3, history: "NONE", cycles: [rec(D3, "OPEN"), ...finals.map((r) => ({ ...r, header: null, cycle_root: null }))] });
  const Sb = state(blind, { recent, nextKeys: 6 });
  assert.equal(V.hasWeights(Sb), false);
  assert.doesNotMatch(words(P.network(Sb, actions())), /Tomorrow/);
  const sees = status({ today: D3, cycles: [rec(D3, "OPEN"), ...finals] });
  const Sw = state(sees, { recent, nextKeys: 6 });
  assert.equal(V.hasWeights(Sw), true);
  // language round 3: what list, and whether this key is on it
  // rc.8: at the top, under today's count ("number of validators
  // will be in RC 8"), and what reached this computer, never a count of
  // the network's (a home node's 33 beside the Bootstraps' 72)
  const top = (v) => textOf(all(v.main, "p.tomorrowline")[0]);
  assert.equal(top(P.network(Sw, actions())), "Tomorrow: 6 keys from 4 identities have reached this computer.");
  const Sg = state(sees, { recent, nextKeys: 6, grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  assert.equal(top(P.network(Sg, actions())), "Tomorrow: 6 keys from 4 identities have reached this computer.");
  // before weights, the keys sent here stay in the fold, never "authorized"
  assert.equal(all(P.network(Sb, actions()).main, "p.tomorrowline").length, 0);
  assert.match(words(P.network(Sb, actions())), /So far this validator has received authorizations for 6 keys for tomorrow\./);
  // at the top, under the headline and the health tiles (rc.18: they
  // carry the day's figures, so the lede that counted them goes), before
  // the validators, the figures and the fold
  assert.match(words(P.network(Sg, actions())), /is agreed\. Identities .* The dashed line is 2\/3 of the counted TDH\. Tomorrow: 6 keys from 4 identities have reached this computer\. The validators/);
  assert.doesNotMatch(words(P.network(Sg, actions())), /are authorized for tomorrow so far|authorized for tomorrow have reached/);
});

// -------------------------------------------------------------- the peak, as the node kept it
test("the peak reads the counts the node kept with the grant, on any browser", () => {
  store.clear();
  const g = { ...grant({ from: D1 }), keys_when_held: 5, accounts_when_held: null };
  const S = state(status({ today: R0, history: "NONE", peers: 4, cycles: [rec(R0, "OPEN")] }), { grants: [g], nextKeys: 9 });
  assert.deepEqual(U.peakHeld(S), { keys: 5, accounts: null, resolved: false });
  // language round 4: computers that sent an authorization, never "day one's list"
  assert.match(words(U.peak(S, actions())), /So far 5 computers, yours among them, are set up for the network's first day\./);
  // nothing of it in this browser: the node is the record
  assert.equal(L.store("validator.peak." + "ab".repeat(8)), null);
  // with weights then, the accounts
  store.clear();
  const ga = { ...grant({ from: D1 }), keys_when_held: 6, accounts_when_held: 4 };
  const Sa = state(status({ today: R0, history: "NONE", peers: 4, cycles: [rec(R0, "OPEN")] }), { grants: [ga], nextKeys: 9, nextAccounts: 8 });
  assert.match(words(U.peak(Sa, actions())), /Your identity is one of the first 4 identities to authorize a key for the network's first day\./);
  // held alone (its own key only): the live count, as before
  store.clear();
  const g1 = { ...grant({ from: D1 }), keys_when_held: 1, accounts_when_held: null };
  const S1 = state(status({ today: R0, history: "NONE", peers: 4, cycles: [rec(R0, "OPEN")] }), { grants: [g1], nextKeys: 3 });
  assert.equal(U.peakHeld(S1), null);
  assert.match(words(U.peak(S1, actions())), /So far 3 computers, yours among them, are set up for the network's first day\./);
});
