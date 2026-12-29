// Language round 3 (B49): Keys, History, Settings, Update,
// Leave, Network, This computer, the top bar and the alerts, each sentence
// true of the code and in the holder's words.
//
//   node --test crates/node-ui/tools/lang3.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, KEY_ID, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const N = await import("../assets/network.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const CRATES = join(HERE, "..", "..");
const read = (...p) => readFileSync(join(CRATES, ...p), "utf8");
const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const signedIn = (day, o = {}) => rec(day, "CERTIFIED", { computed: true, cert: cert(day, { final: true, ...o }), keys: [outcome({ outcome: "SIGNED", inCert: true })] });
const authorized = (st, from = D1) => state(st, { grants: [grant({ from, state: "EFFECTIVE" })] });

test("Keys › Stop every key: the account leaves the daily list the day it counts, never 7 days later", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), signedIn(T - 1)] });
  const t = words(P.keys(authorized(st), actions(), "stop"));
  // P53 §6.2: an account counts only while its authorization lists a key
  // language round 4: the NFTs said once, on the next line
  // language round 5: "TDH counts" read as the TDH on 6529.io stopping
  assert.match(t, new RegExp(`From ${L.dayDate(T + 1)} no key signs for your identity, so it stops counting toward each day's agreement\\. Your TDH, NFTs, funds and wallets don't change\\.`));
  assert.doesNotMatch(t, /daily list of identities whose TDH counts|Do this first if a computer is lost/);
  assert.doesNotMatch(t, /Your TDH and NFTs don't change|stops validating/);
  assert.doesNotMatch(t, /Until \w{3} \d+ \w{3} your identity stays on the daily list|7 days after its last signature/);
});

test("Leave › Uninstall: a stopped key can't sign a new day, never 'can never sign'", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), signedIn(T - 1)] });
  const S = authorized(st);
  const t = words(P.leave(S, actions(), "uninstall"));
  // language round 4: most holders have no copy
  // language round 5: no "most likely"
  // language round 6: why the keys go first, and that nothing breaks if
  // they don't, behind its How?
  // the steps give the order; why the keys go first is step 1's fold
  // (14 Nov: the lede repeated the steps)
  assert.match(t, /1\. Your wallet signs once to stop your keys Every validator is told\. Signing it costs no gas\. ?Why stop your keys first If you only remove the app, nothing breaks\. Your identity stops counting after 7 days without a signature\. Stopping your keys ends them tomorrow, so no old copy can sign a new day\./);
  assert.doesNotMatch(t, /can never sign|most likely/);
  // when, said as what step 1's page shows (language round 6: fewer words)
  assert.match(t, /Do this after step 1 shows “Received by” and a number of validators\./);
  // the button inside step 1 (language round 5)
  const v = P.leave(S, actions(), "uninstall");
  const step1 = all(v.main, "ol.checks")[0].children[0];
  assert.match(textOf(step1), /Sign with your wallet/);
  // language round 6: the move as a link above the steps, its
  // choice on Keys › Add a computer
  assert.ok(all(v.main, "a").some((a) => a.getAttribute("href") === "/keys/add" && /Move to a new computer instead/.test(textOf(a))));
  // no side box repeating step 2 word for word
  assert.equal(all(P.leave(S, actions(), "uninstall").main, "aside").length, 0);
  assert.equal((t.match(/drag the app (from Applications )?to the Trash/gi) || []).length, 1);
});

test("Settings on a page that can only look: no 'after a restart' it can't see, the country hidden", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] });
  st.location = { continent: "EUROPE", infrastructure: "home", country: null, country_source: null, country_published: false };
  const setup = { detected_mode: "home", os: "macos", device: "Mac mini", configurable: ["country", "publish_country"], settings: { country: null, publish_country: false }, settings_saved: { country: null, publish_country: false } };
  const S = state(st, { setup, grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  S.session.admin = false;
  const t = words(P.settings(S, actions(), ""));
  assert.doesNotMatch(t, /after the validator restarts|next time the validator service starts/);
  assert.match(t, /Your country Hidden on this page/);
  assert.match(t, /Show my country When on, daily reports name your country too\./);
  // signed in, on a node that takes config.toml at its next start: what
  // the reports show then, said once
  S.session.admin = true;
  st.location.country = "GR";
  S.setup.settings_saved = { country: "US", publish_country: false };
  assert.match(words(P.settings(S, actions(), "")), /Daily reports show now North America · home from the next start\. Europe · home/);
});

test("Settings › Peers: the status's count, the mesh, one address to copy, no operators", () => {
  store.clear();
  const st = status({ today: T, peers: 19, cycles: [rec(T, "OPEN")] });
  st.net.mesh_peers = 6;
  const S = state(st);
  S.session.reads = true;
  S.peers = { peers: [], connected: 6, editable: true, tor: true, running: true, devnet: false, bootstrap: { available: false } };
  S.peersAt = Date.now();
  const P2 = P.settings(S, actions(), "");
  const t = words(P2);
  // language round 4: the count alone, the CLI keeps the mesh
  assert.match(t, /Connected to 19 validators Add a peer/);
  assert.doesNotMatch(t, /pass signatures to this validator directly|connects to more than the list shows/);
  // rc.18: the label alone, who it's for said once under it
  assert.match(t, /This validator's address Copy Send it to someone whose validator should connect to this one\./);
  assert.doesNotMatch(t, /for someone who wants to add it/);
  // language round 5: no Peer ID row
  assert.doesNotMatch(t, /Peer ID |Technical details/);
  const peers = read("node-ui", "assets", "peers.js");
  assert.doesNotMatch(peers, /\boperators_needed\b|history check\b/);
});

test("Settings: bridges defined, the restart said for the validator, servers folded under one line", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN")] });
  const setup = { detected_mode: "home", os: "windows", device: "PC", configurable: ["tor_enabled", "bridges"], settings: { tor_enabled: true, server_list: [{ name: "publicnode", role: "execution", url: "https://ethereum-rpc.publicnode.com", chosen: true }, { name: "mevblocker", role: "archive", url: "https://rpc.mevblocker.io", chosen: true }] } };
  const S = state(st, { setup });
  const t = words(P.settings(S, actions(), ""));
  // rc.18: no How? in Settings; Welcome's definition and which
  // bridges it uses in the row's two lines
  assert.match(t, /Bridges A bridge is a way into Tor that isn't on public lists, so networks that block Tor often miss it\. The validator tries Tor's built-in bridges by itself\. Bridges you add here replace them\. Add bridges/);
  // 14 Nov: the count and state on the Servers row's status line
  assert.match(t, /Servers 2 public servers · (all answering|1 answering, 1 not asked yet|not asked yet) Each request/);
  assert.equal(all(P.settings(S, actions(), "").main, "button.srvtoggle").length, 1, "folded under it");
  assert.doesNotMatch(t, /These are public Ethereum servers/, "closed");
  // language round 5: the names said above the list, read through Tor
  // language round 6: what they are, once
  S.srvOpen = true;
  assert.match(words(P.settings(S, actions(), "")), /These are public Ethereum servers anyone can use\. This computer only reads from them, through Tor, and sends no transactions\./);
  // nothing waits for a restart, so no note about one
  assert.doesNotMatch(t, /Changes marked “after a restart”/);
  assert.equal(P.restartWords(S, { os: "win", this: "this computer" }), "To use it now, open the Services app, right-click 6529 Validator service and choose Restart.");
  assert.doesNotMatch(P.restartWords(S, { os: "mac", this: "this computer" }), /restart this computer/);
  // A Mac's app restarts by its own menu: Stop and Start write and clear
  // the holder's Stop, where a background switch in System Settings
  // doesn't.
  assert.equal(P.restartWords(S, { os: "mac", this: "this computer" }), "To use it now, click the 6529 Validator logo in the menu bar, choose Stop the validator service, then choose Start the validator service.");
  assert.match(t, /the network numbers its days|Advanced/);
});

test("History: day one in two words, the caption under the grid, a held-back mark in the legend", () => {
  store.clear();
  const first = D1 + 1;
  const cycles = [rec(T, "OPEN")];
  for (let d = T - 1; d >= first; d--) cycles.push(d === T - 2 ? rec(d, "NOT_SIGNED", { computed: true, cert: cert(d, { final: true }), keys: [outcome({ outcome: "NOT_SIGNED", reason: "DUAL_RUN_MISMATCH" })] }) : signedIn(d));
  const st = status({ today: T, grantedFor: ACCOUNT, cycles });
  st.keys[0].first_signed_day = first;
  const v = P.history(authorized(st), actions());
  const marks = all(v.main, ".mg-mark").map(textOf);
  assert.ok(marks.includes("Network began"), "the network's first day, never a bare Day one (rc.8)");
  assert.ok(!marks.some((m) => m.length > 14), `a mark fits its cell: ${marks}`);
  assert.match(words(v), new RegExp(`This computer first signed on ${L.dayDate(first)}, once it had the network's history\\.`));
  // language round 5: the days named beside the counts
  assert.match(words(v), new RegExp(`1 held back \\(${L.dayDate(T - 2)}\\)`));
  assert.ok(all(v.main, ".legdot.held").length === 1, "held back has its mark");
  assert.doesNotMatch(words(v), /Nothing is minted/);
  const css = read("node-ui", "assets", "app.css");
  assert.match(css, /\.mg-day\.held \.quilt \.d\.miss \{/);
});

test("History after a key signed twice: that day and after not counted, and said why", () => {
  store.clear();
  const cycles = [rec(T, "OPEN")];
  for (let d = T - 1; d >= D1 + 1; d--) cycles.push(signedIn(d));
  const st = status({ today: T, grantedFor: ACCOUNT, cycles, alerts: [{ id: "KEY_EXCLUDED:x", level: "AL1", code: "KEY_EXCLUDED", cycle_day: T - 1, message: "x", raised_unix: T * DAY, acknowledged: false }] });
  st.keys[0].excluded_until = T + 29;
  st.keys[0].first_signed_day = D1 + 1;
  const v = P.history(authorized(st), actions());
  const t = words(v);
  // language round 5: "Agreed" in place of "Strong"; no blame; rc.18: the
  // row in its columns, why on its second line
  assert.match(t, new RegExp(`${L.dayDate(T - 1)} Signed, not counted One of your identity's keys signed a second result this day\\. Network: Agreed, 4 identities`));
  assert.ok(all(all(v.main, ".dbars")[0], ".dmark.void").length === 1, "the day's bar too");
  // review, rc.18: dated by the day it was found, what it is said first
  assert.match(t, new RegExp(`What needs you ${L.dayDate(T)} The network doesn't count your identity`));
  assert.doesNotMatch(t, /found it on/);
  assert.match(t, new RegExp(`\\d+ signed \\(${L.dayDate(T - 1)} not counted\\)`));
  assert.ok(all(v.main, ".mg-day.void").length === 1);
  assert.ok(all(v.main, ".legdot.void").length === 1);
});

test("History: being offline is never a fault, and the next release is 6529's to publish", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), signedIn(T - 1)] });
  const t = words(P.history(authorized(st), actions()));
  // B56's words and what a week without a signature does (language round 4)
  // language round 5: "the daily list", and "does it hurt my TDH?"
  // language round 6: which day it counts again, and the validator never
  // changes the TDH; nothing lost said first
  assert.match(t, /If no key of yours signs for 7 days in a row, your identity stops counting toward agreement\. It counts again from the day it next signs\. The validator never changes your TDH\. A missed or held-back day needs nothing from you\./);
  assert.match(t, /This release sends no notifications, so look here or at Today about once a week\. A day it doesn't sign is never a fault\./);
  assert.doesNotMatch(t, /which counts the same day|never changes\./);
  assert.doesNotMatch(t, /leaves the daily list/);
  assert.doesNotMatch(t, /costs nothing/);
  assert.doesNotMatch(t, /never emails or DMs/);
});

test("Network: the legend's own swatches, the base, the kinds of computer, tomorrow's keys", () => {
  store.clear();
  const NET = read("node-ui", "assets", "network.js");
  assert.doesNotMatch(NET, /span\.sw\b/, "the switch class draws a knob");
  assert.match(NET, /span\.lg-sw\.s-a/);
  const c = { ...cert(T - 1, { final: true, acc: 6, sw: 76 }), weight_own_node: 20, weight_verified: 56 };
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), { ...signedIn(T - 1), certificate: c }] });
  const S = state(st, { recent: [c], grants: [grant({ from: D1, state: "EFFECTIVE" })], nextKeys: 7 });
  const t = words(P.network(S, actions()));
  assert.doesNotMatch(t, /of the TDH that voted(?! the day before)/);
  // language round 6: "should I have one?": the bar's own words, and that
  // nobody needs their own, the rest behind its How?
  assert.match(t, /Public servers 74% Their own Ethereum software 26% You don't need your own\./);
  // language round 4: one sentence for the computers without a key, the rest behind a link
  // language round 5: what a keyless computer passes on
  // language round 6: the day's result, never "nothing" (a key not yet
  // authorized still signs its daily report), and why passing them on is
  // safe; no new capitalised word
  // B96: what a keyless computer passes on is the connections' How?, said
  // once in the page's source
  assert.match(NET, /They pass on what validators send, such as signatures and the history\. Signatures are public, so passing them on is safe\./);
  assert.match(NET, /Each validator is one computer with its own key, authorized by a wallet of its identity\./);
  assert.doesNotMatch(t, /Sentries, which shield|computer, a Signer\./);
  // (rc.10: in fewer words; Today asks when one is needed)
  assert.match(t, /Add another validator's address ?only if Today asks for one\./);
  assert.doesNotMatch(t, /Tomorrow's list|Who's in it|Own node \d/);
});

test("before the history: the getting-ready card with the bar and the step, every step on Today; none on Network", () => {
  store.clear();
  const st = status({ today: D1 + 3, history: "NONE", note: "waiting for a peer to serve the history of a STRONG cycle (0 connected)", peers: 0, cycles: [rec(D1 + 3, "OPEN")] });
  const S = state(st, { grants: [grant({ from: D1 + 3, state: "EFFECTIVE" })] });
  // rc.10: Network leaves it to Today, as its line says
  const v = P.network(S, actions());
  assert.equal(all(v.main, ".readycard").length, 0, "not on Network");
  const card = N.readyBrief(S);
  assert.ok(card, "the card (Keys)");
  assert.equal(all(card, "ul.checks li").length, 0, "no eight rows here");
  assert.ok(all(card, "a").some((a) => a.getAttribute("href") === "/"), "the steps are on Today");
  // rc.6: the steps counted beside the label, and one bar, the
  // step's own (a bar for the whole beside the step's read as a contradiction)
  assert.match(textOf(card), /Getting ready to sign \d of \d steps done/);
  assert.equal(all(card, "svg.readybar").length, 0, "no bar for the whole");
  assert.match(textOf(card), /See every step on Today/);
  assert.equal(typeof N.readyBrief, "function");
});

test("This computer: a Signer before its history says when it signs; the record; the version once", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, history: "NONE", cycles: [rec(T, "OPEN")] });
  st.role = "SIGNER";
  st.keys[0].standing = "AUTHORIZED";
  st.keys[0].counts_from_day = T;
  st.release = "0.1.0-rc.5";
  const t = words(P.thisMachine(state(st, { grants: [grant({ from: T, state: "EFFECTIVE" })] }), actions()));
  // language round 5: one date, said once, in the role's line
  // language round 6: the headline the state, one line for the role
  // whatever the node calls it
  assert.match(t, /Getting ready to sign\. This computer runs the validator\. Today shows each step\./);
  assert.match(t, /Role Getting ready to sign First signature (once it has the history|\w{3} \d+ \w{3}, about )/);
  assert.doesNotMatch(t, /counts from|Signer, getting ready/);
  // language round 6: a test release on the main network, said once
  assert.match(t, /Version 0\.1\.0-rc\.5, a test release on the main network Where it runs/);
  assert.doesNotMatch(t, /separate test network/);
  assert.doesNotMatch(t, /It computes TDH by the v1\.4 rules|It signs each day by itself/);
  // with a record
  const st2 = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), signedIn(T - 1), signedIn(T - 2)] });
  st2.keys[0].first_signed_day = T - 2;
  const t2 = words(P.thisMachine(authorized(st2), actions()));
  assert.match(t2, new RegExp(`Record 2 of 2 days signed since ${L.dayDate(T - 2)}`));
  // a path breaks after a separator, never inside a word
  const pl = { program: "/Applications/6529 Validator.app/Contents/Resources/validator", data_dir: "/Users/you/Library/Application Support/6529-validator" };
  const S3 = authorized(st2);
  S3.setup = { ...S3.setup, places: pl };
  const codes = all(P.thisMachine(S3, actions()).main, "code");
  assert.ok(codes.length >= 2 && codes.every((c) => all(c, "wbr").length >= 3));
});

test("This computer: where a machine that served the history is, without fear, and Tor said only when on", () => {
  // Language round 4: the fact as the value, no x's, why it stays hidden under it.
  // Language round 5: "public and Tor at once?"
  // Language round 6: "whose address, mine?".
  // rc.8: in the row's place words, the Tor note once under the list
  assert.equal(P.sourcePlace("192.0.0.0/16"), "at a public address");
  assert.equal(P.sourceLine({ location: "192.0.0.0/16", accounts: [] }), "A computer · at a public address");
});

test("Update: unsafe says what to do; the reminder without a passed date; 6529.io named", () => {
  assert.doesNotMatch(read("node-ui", "assets", "pages.js"), /If the reason above could make it sign wrongly|Today reminds you to install the next release once it's out\.`\)|The release list didn't answer/);
  // language round 5: the standing facts once, under "About updates"
  assert.match(read("node-ui", "assets", "pages.js"), /h\("span\.label", tr\("About updates"\)\)/);
});

test("the top bar: the time always shows, a read-only page says why and the way back, a newer release on the pill", () => {
  const APP = read("node-ui", "assets", "app.js");
  // language round 4: no leading dot; why it can only show things. D161: a
  // signature goes out right after it is signed, so the clock never hides.
  assert.doesNotMatch(APP, /HIDDEN_TIME|HIDDEN_WHY|Time hidden|Clock hidden|This page can only look|· time hidden|opened by its address/);
  // language round 6: "what app, if this page is the app?"
  assert.match(APP, /Read-only preview\./);
  assert.match(APP, /This page wasn't opened \$\{app \? tr\("from 6529 Validator"\) : tr\("with the validator's one-time link"\)\}\. To change settings, \$\{reopenWords\(O\)\}/);
  assert.match(APP, /h\("span\.sword", tr\("Update available"\)\)/);
});

// Every alert code the node can raise has the page's words: no engine
// text ("cycle 20744 has no result: ...; no vote", "a driver pass
// failed", "class C") reaches a holder (language round 3).
test("every alert code the node raises reads in the page's words", () => {
  const src = [
    read("node", "src", "driver.rs"), read("node", "src", "node.rs"), read("node", "src", "updates.rs"),
  ].join("\n");
  const codes = new Set();
  for (const m of src.matchAll(/(?:core\.alert|alerts\.raise|alerts\.push)\(\s*\(?\s*(?:node_api::types::)?(?:AlertLevel::)?AL\d,\s*"([A-Z_]+)"/g)) codes.add(m[1]);
  for (const m of src.matchAll(/note\("([A-Z_]+)"/g)) codes.add(m[1]);
  for (const m of src.matchAll(/\(AlertLevel::AL\d, "([A-Z_]+)",/g)) codes.add(m[1]);
  // node-net's own, the reasons a day has no result, and the named constants
  for (const c of ["ONION_UNREACHABLE", "NO_MESH", "NO_PEERS", "WINDOW_CLOSED", "WAITING_FINALITY", "WAITING_SOURCE", "UNKNOWN_FORMAT", "INPUT_INVALID", "READS_MISSING", "DUAL_RUN_MISMATCH", "SIGNER_STATE", "NOT_GRANTED", "EXCLUDED", "CLOCK"]) codes.add(c);
  assert.match(read("node-net", "src", "sm", "onion_health.rs"), /pub const ONION_ALERT: &str = "ONION_UNREACHABLE";/);
  assert.match(read("node-net", "src", "network.rs"), /pub const MESH_ALERT: &str = "NO_MESH";/);
  assert.ok(codes.size >= 30, `found ${codes.size}`);
  const S = state(status({ today: T }));
  for (const code of codes) {
    const t = P.alertText({ code, message: `cycle ${T} has no result: x; no vote`, cycle_day: T, raised_unix: T * DAY }, S);
    assert.doesNotMatch(t, /no words for|cycle \d|no vote|class [A-D]|grant\b|root\b|driver/, `${code}: ${t}`);
  }
  // where to report, said whole
  assert.match(P.alertText({ code: "PANIC" }, S), /report it under “Report a problem” on 6529\.io\/validator\./);
});

// The safety lane's GRANT_CHANGED (node grant_watch.rs): the node's words,
// their first sentence bold, then who else it could have been.
test("an authorization this computer didn't make reads in the node's words", () => {
  const S = state(status({ today: T }));
  const said = (message) => P.alertText({ code: "GRANT_CHANGED", level: "AL1", message, cycle_day: T, raised_unix: T * DAY }, S);
  const other = "If it wasn't you, someone has one of your wallets.";
  assert.equal(
    said("Your account's authorization changed, and it wasn't made on this computer. Wallet 0x2b90…41d7 signed it. It adds key 9f3a2c71 and keeps this computer's key."),
    `**Your identity's authorization changed, and it wasn't made on this computer.** Wallet 0x2b90…41d7 signed it. It adds key 9f3a2c71 and keeps this computer's key. ${other}`,
  );
  assert.equal(
    said("Your account has no authorization that counts from Sat 14 Nov 2026, so its keys don't sign. Wallet 0x2b90…41d7 signed one this computer didn't make."),
    `**Your identity has no authorization that counts from Sat 14 Nov 2026, so its keys don't sign.** Wallet 0x2b90…41d7 signed one this computer didn't make. ${other}`,
  );
  assert.equal(said("cycle 20771: grant 0xab changed"), `**Your identity's authorization changed, and it wasn't made on this computer.** ${other}`);
});

// Holders with several computers change the authorization
// themselves, so the row says "That was me" beside "What to do", which
// dismisses it on this computer only (the node's Acknowledge).
test("History: an authorization this computer didn't make offers What to do and That was me", () => {
  store.clear();
  const message = "Your account's authorization changed, and it wasn't made on this computer. Wallet 0x2b90…41d7 signed it. It adds key 9f3a2c71 and keeps this computer's key.";
  const al = { id: `GRANT_CHANGED:${T}`, level: "AL1", code: "GRANT_CHANGED", cycle_day: T, message, raised_unix: T * DAY, acknowledged: false };
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), signedIn(T - 1)], alerts: [al] });
  const A = actions();
  const v = P.history(authorized(st), A);
  const row = all(v.main, "li").find((li) => /authorization changed/.test(textOf(li)));
  assert.ok(row, words(v).slice(0, 400));
  const what = all(row, "a").find((a) => textOf(a) === "What to do");
  assert.equal(what && what.getAttribute("href"), "/help/keys#wallet");
  const mine = all(row, "button").find((b) => textOf(b) === "That was me");
  assert.ok(mine, textOf(row));
  mine.click();
  assert.deepEqual(A.calls[0], ["control", { command: "acknowledge", id: `GRANT_CHANGED:${T}`, raised_unix: T * DAY }]);
  // Dismissed: in the record, with no buttons.
  const done = P.history(authorized(status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), signedIn(T - 1)], alerts: [{ ...al, acknowledged: true }] })), actions());
  const kept = all(done.main, "li").find((li) => /authorization changed/.test(textOf(li)));
  assert.ok(kept && !all(kept, "button").length && !all(kept, "a.btn").length, kept && textOf(kept));
});

test("How keys work: statements as headings, at least 30 days, any backup, no virtual machine", () => {
  store.clear();
  const t = words(P.keysHow(state(status({ today: T }))));
  assert.ok(P.KEY_FAQ.every(([q]) => !q.endsWith("?")), "B72: no question as a heading");
  // language round 4: what "stops counting" costs, where the folder is, at most once
  // language round 5: how long, at most, said where it is first said
  // language round 6: how much longer, in plain lengths
  assert.match(t, /The validator key can't move NFTs or spend from your wallet\. Keep the key on one computer\. If it signs two different TDH results for the same day, the network stops counting your identity's signatures for 30 days\. A repeat within two years can cost a year or more\. You'll need fresh keys to return\./);
  assert.doesNotMatch(t, /at least 30 days|or longer if/);
  // A validator can also sign blocks and votes when it joins the chain.
  assert.doesNotMatch(t, /It signs nothing else|the most that happens|Only a second copy/);
  assert.match(t, /The validator makes this key on your computer when you set it up\. The key signs your identity's daily TDH result\. It can also sign reports on how your validator worked it out and how it compared with 6529\.io\. It signs two kinds of proof that it is a real validator key, one in your authorization and one for a connected validator that asks\. When your validator takes part in the chain, it uses the key to sign blocks and votes\./);
  assert.match(t, /Your validator has to sign while you're away\. Your wallet stays separate\. It signs an authorization when you set up or change your keys\. If you use a separate chain authorization, update it too when you replace the keys that vote on blocks\./);
  assert.match(t, /If the key signs two different TDH results for one day, your identity loses its vote for 30 days\. A repeat within two years can cost a year or more\. None of the keys in that day's authorization can ever count for your identity again\./);
  // language round 6: which backups, so the key step's Time Machine and this agree
  assert.match(t, /Never put an old copy of the validator's folder back from any backup, because an old copy can make the key sign a day twice\. That includes the signer folder inside it, the key's signing record: never put an older one back over the one in use\. Settings › Where it lives shows where the validator's folder is\./);
  // The validator keeps every folder out of Time Machine at each start; a
  // restore is safe only once the old computer's validator is off
  assert.match(t, /On a Mac, the validator keeps its folder out of Time Machine each time it starts, whoever set the folder up\. Restoring your Mac from Time Machine is safe once the validator on the old computer is off and stays off\./);
  assert.doesNotMatch(t, /Time Machine restore is safe/);
  // B105: evidence counts for 730 days, on the roster a validator stored
  // for the day (language round 6's "the last 8 days" was the bug's)
  assert.match(t, /A stopped key can't sign any new day\. A copy someone kept could still sign a past day a second time, up to two years back\. That can exclude your identity once at most, and it never touches your NFTs or funds\./);
  assert.doesNotMatch(t, /the last 8 days|by accident/);
  assert.doesNotMatch(t, /for a while|virtual machine|Back to Keys/);
});

test("Keys: an excluded key, a key never listed, and the account card by its address", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), signedIn(T - 1)] });
  st.keys[0].excluded_until = T + 29;
  const t = words(P.keys(authorized(st), actions()));
  assert.match(t, /This computer Excluded/);
  assert.match(t, new RegExp(`Your identity counts again from ${L.dayDate(T + 29)}, with a new key`));
  // a new computer whose key no authorization ever listed: "not yet"
  const other = "0x" + "77".repeat(32);
  const st2 = status({ today: T, cycles: [rec(T, "OPEN")] });
  const t2 = words(P.keys(state(st2, { grants: [grant({ from: D1, state: "EFFECTIVE", keys: [[other, 1]] })] }), actions()));
  assert.match(t2, /Not in your authorization yet/);
  assert.doesNotMatch(t2, /No longer in your authorization/);
  // one an earlier authorization listed: "no longer"
  const t3 = words(P.keys(state(st2, { grants: [grant({ from: D1, state: "EFFECTIVE", keys: [[KEY_ID, 1]] }), grant({ version: 2, from: D1 + 3, state: "EFFECTIVE", keys: [[other, 1]] })] }), actions()));
  assert.match(t3, /No longer in your authorization/);
});
