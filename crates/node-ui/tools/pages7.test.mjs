// rc.7: keyboard focus across redraws (UI-01), Linux's
// download check (UI-02), a server's own update words in rack mode
// (UI-03), the first signature's rule (B100), what the validator service is
// doing while it gets ready, the ways into Tor and the three things to do
// when Tor is blocked (B118, B119), the copied-key stop, and the naming of
// the validator service (tools/fixtures.mjs, tools/dom.mjs).
//
//   node --test crates/node-ui/tools/pages7.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;
const words = (v) => textOf([v.banner, v.main].filter(Boolean));

// ---------------------------------------------------------------- UI-01
// The page's own redraw: the old tree out, the new one in, the focus found
// again (app.js draw).
function redraw(root, build) {
  const mark = L.focusMark(document.activeElement, root);
  L.clear(root);
  root.appendChild(build());
  return L.focusAgain(root, mark);
}

test("UI-01: a switch with no id keeps the focus when the page draws itself again", () => {
  const root = L.h("div");
  const page = (paused) => L.h("main#main", L.h("div.card", { "data-key": "privacy" },
    L.switchEl(true, () => {}, false, "Private connection through Tor"), L.h("button.btn", paused ? "Resume signing" : "Pause signing")));
  root.appendChild(page(false));
  const sw = all(root, "button").find((b) => b.getAttribute("role") === "switch");
  sw.focus();
  assert.equal(document.activeElement, sw);
  assert.ok(redraw(root, () => page(true)));
  const now = document.activeElement;
  assert.notEqual(now, sw, "a new element");
  assert.equal(now.getAttribute("aria-label"), "Private connection through Tor");
  assert.ok(L.focusMark(now, root), "inside the page");
});

test("UI-01: a button whose words changed is found by its place; a How? summary by its fold", () => {
  const root = L.h("div");
  const page = (paused) => L.h("main", L.h("button.btn", paused ? "Resume signing" : "Pause signing"),
    L.howBox("One.", "privacy", "tor", "How?"), L.howBox("Two.", "privacy", "blocked", "How?"));
  root.appendChild(page(false));
  all(root, "button")[0].focus();
  redraw(root, () => page(true));
  assert.equal(textOf(document.activeElement), "Resume signing");
  // the second How?, by its fold's key
  const second = all(root, "summary")[1];
  second.focus();
  redraw(root, () => page(true));
  assert.equal(document.activeElement.parentNode.dataset.key, second.parentNode.dataset.key);
});

test("UI-01: a field with an id keeps its caret; a gone control leaves the focus to the page", () => {
  const root = L.h("div");
  const page = (n) => L.h("main", L.h("textarea#peeraddr"), n ? L.h("button.btn", "Add peer") : null);
  root.appendChild(page(true));
  const ta = all(root, "textarea")[0];
  ta.focus();
  ta.setSelectionRange(3, 9);
  redraw(root, () => page(true));
  assert.equal(document.activeElement.id, "peeraddr");
  assert.deepEqual([document.activeElement.selectionStart, document.activeElement.selectionEnd], [3, 9]);
  all(root, "button")[0].focus();
  assert.equal(redraw(root, () => page(false)), false, "nothing to give it back to");
  // outside the page: no mark at all
  assert.equal(L.focusMark(document.body, root), null);
});

test("UI-01: draw() keeps the focus for any control and focuses a new page's heading", async () => {
  const { readFileSync } = await import("node:fs");
  const app = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
  assert.match(app, /const keep = focusMark\(document\.activeElement, root\);/);
  assert.match(app, /kept = focusAgain\(root, keep\)/);
  assert.match(app, /focusMain\(true\)/);
  assert.doesNotMatch(app, /a && a\.id \? \{ id: a\.id/, "no longer only controls with an id");
});

// ---------------------------------------------------------------- UI-02, UI-03
const O = (os, rack = false, o = {}) => ({ os, rack, this: rack ? "this server" : "this computer", This: rack ? "This server" : "This computer", ...o });
const FILES = ["6529-Validator-0.1.1-x64.msi", "6529-Validator-0.1.1.dmg", "6529-validator_0.1.1_amd64.deb", "6529-validator_0.1.1_arm64.deb", "6529-Validator-0.1.1-x86_64.AppImage", "validator-0.1.1-aarch64-apple-darwin.tar.gz"].map((name) => ({ name, size: 1, sha256: "a".repeat(64) }));
const names = (o, svc) => P.filesFor(o, FILES, svc).map((f) => f.name);

test("UI-02: Linux's update steps never claim a package signature check", () => {
  for (const os of ["linux", "pi"]) {
    for (const below of [true, false]) {
      const t = P.osCheck(O(os), "6529.io/validator", below);
      assert.doesNotMatch(t, /signature is checked|checks the package's signature/);
      assert.match(t, /Linux doesn't check who made the package/);
      assert.match(t, below ? /check the download below before you install it/ : /compare its SHA-256 with the one 6529\.io\/validator lists before you install it/);
    }
  }
  // Windows and a Mac keep their own words
  assert.match(P.osCheck(O("win"), "6529.io/validator"), /Windows checks the installer's signature/);
  assert.equal(P.osCheck(O("mac"), "6529.io/validator"), "Download it only from 6529.io/validator.");
});

test("UI-03: in a data center the system decides the file, the checksum and the restart", () => {
  const S = state(status({ today: T, mode: "rack" }));
  // Windows: the .msi, PowerShell, the Services app, whatever the mode
  assert.deepEqual(names(O("win", true)), ["6529-Validator-0.1.1-x64.msi"]);
  assert.match(P.hashHow(O("win", true), "f.msi")[1], /^certutil -hashfile \$HOME\\Downloads\\f\.msi SHA256$/);
  assert.match(P.restartWords(S, O("win", true)), /Services app, right-click 6529 Validator service and choose Restart/);
  // a Mac: the app, Terminal's shasum; its system service, its own restart
  assert.deepEqual(names(O("mac", true)), ["6529-Validator-0.1.1.dmg"]);
  assert.equal(P.hashHow(O("mac", true), "f.dmg")[0], "In Terminal:");
  const svc = state(status({ today: T, mode: "rack" }), { setup: { os: "macos", detected_mode: "rack", configurable: [], places: { data_dir: "/Library/Application Support/6529-validator" } } });
  assert.match(P.restartWords(svc, O("mac", true)), /sudo launchctl kickstart -k system\/io\.6529\.validator/);
  // Linux: either chip's .deb, sha256sum where it was fetched, systemctl
  assert.deepEqual(names(O("linux", true)), ["6529-validator_0.1.1_amd64.deb", "6529-validator_0.1.1_arm64.deb"]);
  assert.equal(P.hashHow(O("linux", true), "f.deb")[1], "sha256sum f.deb");
  assert.match(P.restartWords(S, O("linux", true)), /sudo systemctl restart 6529-validator/);
  // at home nothing changed
  assert.deepEqual(names(O("linux")), ["6529-validator_0.1.1_amd64.deb", "6529-Validator-0.1.1-x86_64.AppImage"]);
});

test("UI-03: the Update page on a Windows server shows the .msi and PowerShell, never systemctl", () => {
  store.clear();
  const st = status({ today: T, mode: "rack" });
  st.update = { state: "AVAILABLE", check: true, current: "0.1.0", latest: "0.1.1", newer: true, severity: null, files: FILES, download_url: "https://6529.io/validator", source: "6529.io", checked_unix: st.now_unix - 60 };
  const S = state(st, { setup: { os: "windows", detected_mode: "rack", headless: false, configurable: [] } });
  const t = words(P.update(S, actions()));
  assert.match(t, /6529-Validator-0\.1\.1-x64\.msi/);
  assert.match(t, /Check the download \(optional, needs PowerShell\)/);
  assert.doesNotMatch(t, /\.deb|sha256sum|systemctl|the way this server got the first/);
});

// ---------------------------------------------------------------- B100
test("B100: the rule for that day, behind its How?", () => {
  assert.equal(V.DAY_KEYS_HOW, "An authorization counts from the first day whose snapshot, at 00:00 UTC, comes after the Ethereum block it names. The block is about 15 minutes old, so one signed at 00:05 UTC counts that day.");
  store.clear();
  const st = status({ today: T, history: "NONE", cycles: [rec(T, "OPEN")] });
  st.keys[0].standing = "AUTHORIZED_LATER";
  st.keys[0].counts_from_day = T + 1;
  const S = state(st, { grants: [grant({ from: T + 1 })] });
  const why = V.firstSignWhy(S);
  assert.ok(why, "a How? where the authorization counts from a later day");
  assert.match(textOf(why), /^Why that day An authorization counts from the first day whose snapshot/);
  assert.match(V.firstSignLine(S, V.machine(S)), /^Your authorization came after the latest snapshot, so this computer signs tomorrow/);
});

test("B100: once today's 02:15 has passed, it signs today, before the window closes, in the holder's time", () => {
  store.clear();
  const st = status({ today: T, now: T * DAY + 10 * 3600, cycles: [rec(T, "OPEN")] });
  st.keys[0].standing = "AUTHORIZED";
  st.keys[0].counts_from_day = T;
  const S = state(st, { grants: [grant({ from: T, state: "EFFECTIVE" })] });
  assert.equal(V.firstSignDay(S), T);
  assert.equal(V.firstSignLine(S, V.machine(S)), `This computer signs today, before ${L.hereFrom(T * DAY + 19 * 3600, st.now_unix)}.`);
  assert.equal(V.firstSignShort(S), `First signature today, before ${L.hereFrom(T * DAY + 19 * 3600, st.now_unix)}`);
  // after the window closed, never "today"
  st.now_unix = T * DAY + 20 * 3600;
  assert.equal(V.firstSignDay(S), T + 1);
});

// ---------------------------------------------------------------- what the service is doing
const PROGRESS = (o) => ({
  version: 1,
  steps: [
    { step: "data", label: "Read its key and history", doing: "Reading its key and history", state: "done", took_ms: 1000 },
    { step: "tor", label: "Connect to Tor", doing: "Connecting to Tor", state: o.tor || "running", since_unix_ms: o.torSince, detail: o.torDetail },
    { step: "ethereum", label: "Reach Ethereum servers", doing: "Asking Ethereum servers through Tor", state: o.eth || "waiting", since_unix_ms: o.ethSince, detail: o.ethDetail },
  ],
  events: [{ unix_ms: o.ev, part: "tor", level: "info", text: "Connecting to Tor." }],
});

test("the steps say what the validator service is doing now, in the app's words, with how long", () => {
  store.clear();
  const st = status({ today: T, history: "NONE", peers: 0, cycles: [rec(T, "OPEN")] });
  st.tor.state = "BOOTSTRAPPING";
  st.data.anchor_number = null;
  const S = state(st);
  const now = st.now_unix * 1000;
  S.progress = PROGRESS({ torSince: now - 150000, torDetail: "40%", ev: now - 150000 });
  assert.deepEqual(V.liveSteps(S), { peers: "Connecting to Tor: 40%, 2 min" });
  S.progress = PROGRESS({ tor: "done", eth: "running", ethSince: now - 95000, ethDetail: "2 of 4 tried", ev: now - 95000 });
  assert.deepEqual(V.liveSteps(S), { eth: "Asking Ethereum servers through Tor: 2 of 4 tried, 1 min" });
  const card = textOf(V.readyCard(S, { lean: true }));
  assert.match(card, /Asking Ethereum servers through Tor: 2 of 4 tried, 1 min/);
  assert.match(card, /Details \d\d:\d\d UTC Connecting to Tor\./, "its recent events, folded, in UTC (B134)");
  assert.equal(V.elapsedWords(41000), "41 s");
  assert.equal(V.elapsedWords(3900000), "1 h 5 min");
  // the restart notice, in the app's words
  S.progress = { ...PROGRESS({ tor: "done", ev: now }), restarts: 2, under_service: true, previous: { ended: "failed", unix_ms: now - 60000, step: "ethereum", text: "No Ethereum server answered through Tor." } };
  assert.match(textOf(V.restartNotice(S)), /^The validator service stopped at \d\d:\d\d UTC and macOS restarted it \(2nd time\)\. No Ethereum server answered through Tor\. It keeps what it finished\.$/);
  // B145: a stop on purpose says so, with its time.
  S.progress = { ...PROGRESS({ tor: "done", ev: now }), restarts: 0, previous: { ended: "stopped", unix_ms: now - 60000, text: "" } };
  assert.match(textOf(V.restartNotice(S)), /^Stopped at \d\d:\d\d UTC, then started again\. It keeps what it finished\.$/);
  // no file: no line and no fold
  S.progress = null;
  assert.equal(V.eventsFold(S), null);
});

test("the page-first fields: Tor's percentage, and the Ethereum servers asked before the light client starts", () => {
  store.clear();
  const st = status({ today: T, history: "NONE", peers: 0, cycles: [rec(T, "OPEN")] });
  Object.assign(st.tor, { state: "BOOTSTRAPPING", percent: 40, since_unix: st.now_unix - 150, attempts: [{ way: "relays", state: "trying", since_unix: st.now_unix - 150 }] });
  st.data.anchor_number = null;
  st.data.connecting = { since_unix: st.now_unix - 95, tried: 2, of: 4, rounds: 0 };
  const S = state(st);
  assert.equal(V.torNow(V.torWay(S)), "Connecting to Tor: 40%");
  const eth = V.ethState(S);
  assert.equal(eth.detail, "Asking Ethereum servers through Tor: 2 of 4 tried, 1 min.");
  assert.equal(eth.how, V.ETH_ASK_HOW);
  // between rounds: when it tries again
  st.data.connecting = { since_unix: st.now_unix - 400, tried: 4, of: 4, rounds: 1, next_try_unix: st.now_unix + 60, why: "NO_ANSWER" };
  assert.equal(V.ethState(S).detail, "No Ethereum server answered through Tor. Trying again in 1 min.");
  // blocked while it keeps trying Tor's relays: how long, never Needs you
  Object.assign(st.tor, { state: "BLOCKED", reason: "TIMEOUT", percent: null });
  const w = V.torWay(S);
  assert.equal(V.torNow(w), "Connecting to Tor: 2 min");
  assert.equal(w.allFailed, false);
  st.tor.attempts = [{ way: "relays", state: "failed", reason: "TIMEOUT" }];
  st.tor.next_try_unix = st.now_unix + 240;
  assert.equal(V.torWay(S).allFailed, true);
  // rc.7: one way, Tor keeps retrying it; the words from the reason field
  const O0 = V.machine(S);
  assert.equal(V.torBlockedLede(V.torWay(S), O0), "Every connection to Tor timed out. It keeps trying.");
  st.tor.reason = "REFUSED";
  assert.equal(V.torBlockedLede(V.torWay(S), O0), "Every connection to Tor was cut off. It keeps trying.");
  st.tor.reason = "OTHER";
  assert.equal(V.torBlockedLede(V.torWay(S), O0), "Tor's connections are failing. It keeps trying.");
  delete st.tor.reason;
  assert.equal(V.torBlockedLede(V.torWay(S), O0), "Tor's connections are failing. It keeps trying.");
  // Add bridges opens Settings with the box for bridge lines open
  const v = V.today(S, actions());
  assert.ok(all(v.main, "a.btn-primary").some((x) => textOf(x) === "Add bridges" && x.getAttribute("href") === "/settings#bridges"));
  S.setup = { ...S.setup, configurable: ["bridges", "tor_enabled"] };
  S.wantHash = "bridges";
  assert.match(textOf(P.settings(S, actions(), "").main), /To get some, open this address in a browser and copy the lines it shows./);
});

// ---------------------------------------------------------------- B118, B119
const blocked = (tor) => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 3 * 3600, cycles: [rec(T, "OPEN")] });
  Object.assign(st.tor, { state: "BLOCKED", without_tor_here: false }, tor);
  return state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
};
const NOW = T * DAY + 3 * 3600;
const RELAYS = { way: "relays", state: "failed", reason: "TIMEOUT", since_unix: NOW - 400, ended_unix: NOW - 300 };
const WT = { way: "webtunnel", state: "failed", reason: "REFUSED", since_unix: NOW - 300, ended_unix: NOW - 200 };

test("Tor blocked, trying bridges: each way with what it saw, in the node's order; nothing needs the holder yet", () => {
  const S = blocked({ reason: "TIMEOUT", attempts: [RELAYS, WT, { way: "obfs4", state: "trying", since_unix: NOW - 70 }, { way: "snowflake", state: "waiting" }] });
  const v = V.today(S, actions());
  const t = words(v);
  assert.equal(textOf(all(v.main, "h1")[0]), "Tor is blocked on this network.");
  // What Tor does after the lede's sentence about Tor (14 Nov)
  // what each way is is the ways' own fold (14 Nov)
  assert.match(t, /This computer is trying bridges by itself\. It can still sign today until /);
  assert.match(t, /Trying an obfs4 bridge: 1 min/);
  const rows = all(v.main, "ul.torways")[0].children.map(textOf);
  assert.deepEqual(rows, ["Tor's relays Timed out", "WebTunnel Cut off", "obfs4 Trying, 1 min", "Snowflake Next"], "the node's order, never sorted");
  assert.equal(v.top.status, "busy", "Getting ready while it still tries by itself");
  assert.match(t, /What these are A bridge is a way into Tor that isn't on Tor's public list\. WebTunnel looks like a visit to a website, obfs4 like random data, and Snowflake like a video call\./);
  // while it tries bridges by itself, the ways' own fold says what they
  // are; What Tor does sits under Add bridges where that button shows
  // (14 Nov: a fold in the middle of the lede)
  assert.match(t, /What these are /);
  assert.doesNotMatch(textOf(all(v.main, "p.lede")[0]), /What Tor does/);
  // ...and What Tor does beside What these are, never gone (correctness
  // review, 14 Nov)
  assert.match(t, /What these are .*What Tor does Tor sends the validator's connections through relays around the world/);
});

test("every way failed: its own words, Needs you, and the options in the order of B118 and B119, Connect without Tor last", () => {
  const S = blocked({ reason: "TIMEOUT", attempts: [RELAYS, WT, { way: "obfs4", state: "failed", reason: "TIMEOUT" }], next_try_unix: NOW + 240 });
  const v = V.today(S, actions());
  const t = words(v);
  assert.equal(v.top.status, "need");
  // "It" only after a sentence about this computer (2 Dec)
  assert.match(t, /None of the ways into Tor worked here\. This computer can still sign today until /);
  assert.doesNotMatch(t, /is trying bridges by itself|Wait while it tries/);
  const steps = all(all(v.main, "div.toropts")[0], "ol")[0].children.map((li) => textOf(all(li, "b")[0]));
  assert.deepEqual(steps, ["Wait for its next try.", "Check this computer and network.", "Last resort."]);
  // a page that can only look has no button, so the step names the action
  // (correctness review, 14 Nov)
  const look = blocked({ reason: "TIMEOUT", attempts: [RELAYS, WT, { way: "obfs4", state: "failed", reason: "TIMEOUT" }], next_try_unix: NOW + 240 });
  look.session.admin = false;
  const lookSteps = all(all(V.today(look, actions()).main, "div.toropts")[0], "ol")[0].children.map((li) => textOf(all(li, "b")[0]));
  assert.equal(lookSteps[2], "Last, connect without Tor.");
  // the wait in one line, why behind its fold (2 Dec)
  assert.match(t, /Trying again in 4 min\. ?Why\? Between rounds it waits a few minutes/);
  // rc.8: one line per option, its cost behind its How?
  assert.match(t, /Last resort\. How\? Peers and Ethereum servers then see this network's IP address, which shows roughly where this computer is\. Your key never leaves this computer\. On any other network it uses Tor again\./);
  const btnDirect = all(v.main, "button").find((b) => textOf(b) === "Connect without Tor on this network");
  assert.ok(btnDirect && btnDirect.classList.contains("btn-ghost"), "the last option, never the primary button");
  // it asks first, and Keep trying Tor is the safe default
  const A = actions();
  btnDirect.click();
  assert.equal(S.directConfirm, true);
  const asked = V.today(S, A);
  assert.match(words(asked), /Connect without Tor on this network\? Peers and Ethereum servers would see this network's IP address\./);
  const yes = all(asked.main, "button").find((b) => textOf(b) === "Connect without Tor");
  assert.ok(all(asked.main, "button").some((b) => b.id === "keeptry" && b.classList.contains("btn-primary")));
  yes.click();
  assert.deepEqual(A.calls.find((c) => c[0] === "control")[1], { command: "connect_without_tor" });
});

test("the rule: what the validator saw and general advice, never a product, a guessed cause or IT", () => {
  const S = blocked({ reason: "TIMEOUT", attempts: [RELAYS, WT], next_try_unix: NOW + 240 });
  const all3 = [words(V.today(S, actions())), words(U.welcome(S, actions())), textOf(V.torOptions(S, actions(), V.machine(S), V.torWay(S)))].join(" ");
  assert.doesNotMatch(all3, /FortiClient|Fortinet|Norton|McAfee|Kaspersky|Avast|carrier|your IT|IT team|company laptop/i);
  // where to report: the download page's feedback section, in the app too
  const S2 = blocked({ reason: "TIMEOUT", attempts: [RELAYS] });
  S2.session.app = true;
  const rep = V.reportProblem(S2);
  assert.equal(textOf(rep), "To report a problem, use Send feedback on 6529.io/validator.");
  assert.equal(all(rep, "a")[0].getAttribute("href"), "https://6529.io/validator#send-feedback");
  assert.equal(all(rep, "button").length, 0, "no word the rc.7 app doesn't take");
  // 2 Dec: three short lines, not a paragraph
  assert.match(all3, /Tor needs the right clock and time zone\. ?A firewall, antivirus or VPN can block Tor\. ?Another network may work\./);
});

test("an older node, which tries no bridges: its words as before, Add bridges its one button, the Tor switch the last resort", () => {
  const S = blocked({});
  delete S.status.tor.without_tor_here;
  const v = V.today(S, actions());
  const t = words(v);
  assert.equal(v.top.status, "need");
  assert.match(t, /Bridges may help\. This computer can still sign today until /);
  assert.ok(all(v.main, "a.btn-primary").some((a) => textOf(a) === "Add bridges"));
  assert.doesNotMatch(t, /Connect without Tor on this network|Trying/);
  assert.match(t, /Last, turn Tor off in Settings › Privacy\. How\? Servers and validators then see this computer's internet address\./);
});

test("connected through a bridge, chosen without Tor here, no internet, a sign-in network", () => {
  store.clear();
  const st = status({ today: T, history: "NONE", peers: 0, cycles: [rec(T, "OPEN")] });
  Object.assign(st.tor, { state: "READY", via: "obfs4", attempts: [RELAYS, { way: "obfs4", state: "connected" }], without_tor_here: false });
  const S = state(st);
  assert.match(V.liveSteps(S).peers, /^Connected to Tor through an obfs4 bridge\./);
  assert.match(textOf(P.settings(S, actions(), "").main), /Connected by an obfs4 bridge/);
  // the holder's choice: off on this network, with the way back
  Object.assign(st.tor, { state: "OFF", without_tor_here: true });
  const set = textOf(P.settings(S, actions(), "").main);
  assert.match(set, /You chose to connect without Tor on this network\. Elsewhere this computer uses Tor\./);
  assert.match(set, /Off on this network Use Tor here again/);
  // before any way into Tor: one short sentence, nothing to press
  Object.assign(st.tor, { state: "BOOTSTRAPPING", without_tor_here: false, network_state: "OFFLINE", attempts: [] });
  const off = V.today(S, actions());
  assert.equal(textOf(all(off.main, "h1")[0]), "No internet connection.");
  assert.equal(off.top.status, "busy");
  st.tor.network_state = "PORTAL";
  assert.equal(textOf(all(V.today(S, actions()).main, "h1")[0]), "This network may need you to sign in.");
});

test("the way that worked here last time, and asking the Tor Project, each say what they are", () => {
  const S = blocked({ state: "BOOTSTRAPPING", attempts: [{ way: "obfs4", state: "trying", since_unix: NOW - 20, remembered: true }, { way: "webtunnel", state: "waiting" }] });
  assert.equal(V.torNow(V.torWay(S)), "Using the bridge that worked here last time: 20 s");
  const M = blocked({ attempts: [RELAYS, WT, { way: "moat", state: "trying", since_unix: NOW - 20 }] });
  assert.equal(V.torNow(V.torWay(M)), "Asking the Tor Project for other bridges: 20 s");
  assert.match(textOf(V.torAttempts(V.torWay(M))), /Asking the Tor Project It asks the Tor Project's bridge service for other bridges, as Tor Browser does\. The request carries no key or address of yours, and a country code only if you set one\./);
});

// The copied-key stop moved to pages8.test.mjs (rc.8: the node's
// KeyView.elsewhere and KEY_ELSEWHERE).

// ---------------------------------------------------------------- naming
test("the background part is the validator service on every status and control that names it", () => {
  const S = state(status({ today: T }), { setup: { os: "windows", detected_mode: "home", configurable: [] } });
  const O2 = V.machine(S);
  assert.match(P.restartWords(S, O2), /right-click 6529 Validator service/);
  assert.match(P.nextStartWords(S, O2), /^It takes effect the next time the validator service starts/);
  assert.match(P.startsAgain(S, O2), /^The validator service starts again by itself/);
  assert.match(P.startWords(O2), /^If the validator service isn't running/);
});
