// Language round 4, the merge: what one part of the page asked of another's
// files, each held by a test (setup, Today, the pages and the node).
//
//   node --test crates/node-ui/tools/merge7.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store, win } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const E = await import("../assets/explain.js");
const U = await import("../assets/setup.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const ASSETS = join(HERE, "..", "assets");
const src = (f) => readFileSync(join(ASSETS, f), "utf8");
const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;
const words = (view) => textOf([view.banner, view.main].filter(Boolean)).replace(/ /g, " ");

// An authorization whose day has come, which the day's list doesn't count
// (KeyView.standing NOT_COUNTED): the node's NO_TDH alert says the wallet
// holds no TDH, or there is none.
function notCounted(alert) {
  const st = status({ today: T, now: T * DAY + 3 * 3600, cycles: [rec(T, "OPEN")], alerts: alert ? [{ code: "NO_TDH", level: "AL4", cycle_day: T, message: "Key 9f3a2c71's authorization came from 0x1111111111111111111111111111111111111111, a wallet that holds no TDH, so it does not count. Sign again with another wallet: any of the wallets in the consolidated account that holds your TDH.", raised_unix: T * DAY, acknowledged: false }] : [] });
  st.keys[0].standing = "NOT_COUNTED";
  st.keys[0].counts_from_day = T - 1;
  return state(st, { grants: [grant({ from: T - 1, state: "EFFECTIVE" })] });
}

test("an authorization the day's list doesn't count is said on Today, Keys and History, never shown as authorized", () => {
  store.clear();
  const S = notCounted(true);
  assert.equal(V.derive(S).state, "notcounted");
  const t = words(V.today(S, actions()));
  assert.match(t, /Your authorization doesn't count today\. It came from a wallet with no TDH\. Another wallet in your identity can sign it\./);
  assert.match(t, /Sign again/);
  assert.doesNotMatch(t, /You're set|Everything is working/);
  // without the node's word on the wallet: both causes, the likelier first
  const t2 = words(V.today(notCounted(false), actions()));
  // language round 6 (lean): the likelier cause in the lede, the other behind How?
  assert.match(t2, /Your authorization doesn't count today\. Most often the wallet that signed holds no TDH\. Use a wallet of the identity that holds your TDH\./);
  assert.match(t2, /Another cause Sometimes another wallet in your identity signed a newer authorization without this key\./);
  // Keys: no "Signing" beside a key the list doesn't count
  const k = words(P.keys(notCounted(true), actions()));
  assert.match(k, /Not counted today · sign again with a wallet of the identity that holds your TDH/);
  assert.doesNotMatch(k, /Signing · counts from/);
  // History: the alert in Today's words, never "isn't in your authorization"
  assert.equal(P.alertText(S.status.alerts[0], S), V.NO_TDH_WORDS);
});

// What Update tells a Mac, in the order a holder acts (rc.5's page is how
// Mac testers install rc.6). rc.9: Quit for an update first, since Finder
// won't replace the app while the validator runs from inside it. rc.26:
// for 12 hours at most, after which the updater starts it again
// (crates/validator updater/macos.rs QUIT_HOLD).
const MAC_STEPS = [
  "Choose Quit for an update, in the menu of the 6529 Validator logo in the menu bar, or in the 6529 Validator menu at the top of the screen. It stops the validator until the new version opens, for 12 hours at most.",
  "Open the download and drag the app to Applications, replacing the old one.",
  "Open 6529 Validator. It starts the validator service on the new version.",
];

test("Update tells a Mac to quit the app, replace it and open it once: the app restarts the validator when the version changed", () => {
  store.clear();
  // The page: the three steps, numbered, wherever it says how to install
  // (a newer release listed, the newest already, no release check).
  const st = status({ today: T, now: T * DAY + 19 * 3600, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] });
  const now = st.now_unix;
  const current = { state: "CURRENT", check: true, current: "0.1.0-rc.5", latest: "0.1.0-rc.5", newer: false, severity: null, download_url: "https://6529.io/validator", files: [], source: "6529.io", checked_unix: now - 60, attempted_unix: now - 60, error: null };
  const cases = [[{ ...current, state: "AVAILABLE", latest: "0.1.1", newer: true, severity: "normal" }, "Installing it"], [current, "When the next one is out"], [undefined, "When it's out"]];
  for (const [u, where] of cases) {
    st.update = u;
    const v = P.update(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions());
    assert.match(textOf(v.main), new RegExp(where), where);
    const lists = all(v.main, "ol.plainsteps.numbered");
    assert.equal(lists.length, 1, where);
    assert.deepEqual(all(lists[0], "li").map(textOf), MAC_STEPS, where);
  }
  // A PC keeps its one sentence.
  st.update = current;
  const pc = P.update(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })], setup: { detected_mode: "home", reason: "", os: "windows", headless: false, configurable: [] } }), actions());
  assert.equal(all(pc.main, "ol.plainsteps").length, 0);
  assert.match(textOf(pc.main), /Open the download and follow the installer\. It replaces this version and keeps everything\./);
  assert.doesNotMatch(src("pages.js"), /log out and back in, or restart this computer/);

  // The code that makes each step true (crates/app, the bundle's
  // executable).
  const root = join(HERE, "..", "..", "..");
  const code = (...p) => readFileSync(join(root, ...p), "utf8");
  // The bundle opens validator-app itself (B149: rc.8's launcher.sh exec'd
  // it, and macOS saw another process than the one it opened).
  assert.match(code("packaging", "macos", "Info.plist"), /<key>CFBundleExecutable<\/key>\s*<string>validator-app<\/string>/);
  const main = code("crates", "app", "src", "main.rs");
  const mac = code("crates", "app", "src", "sys", "macos.rs");
  // 1. The menu's item by that name. It only ends the app, and nothing
  // starts the app again (its login item has no KeepAlive). An app left
  // open would only be brought forward when opened again (Reopen), and
  // the version check runs once, as the app starts.
  // Its words follow the service: "Quit app", with "(the validator service
  // keeps running)" while it runs (state::quit_label).
  assert.match(main, /quit: MenuItem::new\(state::quit_label\(Service::Unknown\), true, None\)/);
  assert.match(main, /i\.quit\.set_text\(state::quit_label\(service\)\);/);
  const stateRs = code("crates", "app", "src", "state.rs");
  assert.match(stateRs, /Service::Running \| Service::Changing => "Quit app \(the validator service keeps running\)",/);
  assert.match(stateRs, /Service::Stopping \| Service::Stopped \| Service::Down \| Service::Missing \| Service::Unknown => "Quit app",/);
  // rc.11: the menu's Quit goes through the window's machine (sm/window.rs),
  // whose Quit effect ends the app.
  const win = code("crates", "app", "src", "sm", "window.rs");
  assert.match(main, /\} else if id == self\.items\.quit\.id\(\) \{\s*Some\(win::Item::Quit\)/);
  assert.match(win, /Item::Quit => \{\s*s\.quitting = true;\s*fx\.push\(Effect::Quit\);/);
  assert.match(main, /win::Effect::Quit => self\.quit = true,/);
  // rc.9: Quit for an update, in the menu-bar logo's menu and the app menu,
  // takes the validator's agent down without disabling it (not Stop), so
  // nothing runs from inside the app while Finder replaces it.
  assert.match(main, /update: MenuItem::new\("Quit for an update", true, None\)/);
  assert.match(main, /fn app_menu\(browser: &MenuItem, update: &MenuItem\)/);
  assert.match(main, /if id == self\.items\.update\.id\(\) \{[\s\S]*?sys::quit_for_update\(&self\.setup\)[\s\S]*?win::Event::Menu\(win::Item::Quit, None\)/);
  const quitForUpdate = mac.match(/pub fn quit_for_update[\s\S]*?\n\}\n/)[0];
  assert.match(quitForUpdate, /launchctl\(&\["bootout", &target\]\)/);
  assert.doesNotMatch(quitForUpdate, /"disable"/);
  assert.match(code("crates", "app", "src", "autostart.rs"), /assert!\(!p\.contains\("KeepAlive"\), "Quit stays quit"\);/);
  assert.match(main, /Event::Reopen \{ \.\. \} => app\.feed\(target, win::Event::Show\(Why::Dock\)\)/);
  assert.equal((main.match(/sys::prepare\(/g) || []).length, 1);
  // First thing in the poller's thread (rc.14: its Ok sets up the Mac's
  // updater beside the validator's agent; rc.26: at the loop's first look,
  // and again while the app runs).
  assert.match(main, /fn start_poller\([\s\S]*?std::thread::spawn\(move \|\| \{\s*(?:if let Err\(e\) = |(?:let prepared = )?match )sys::prepare\(&setup\)/);
  assert.match(main, /if prepared && updater\.due\(/);
  // 2. The agent runs the bundle's Contents/Resources/validator, and its
  // data is in Application Support, outside the bundle, so replacing the
  // app keeps the key and the record, and the running validator keeps
  // the program it started with.
  assert.match(code("packaging", "macos", "io.6529.validator.agent.plist"), /<string>\{\{BINARY\}\}<\/string>\s*<string>run<\/string>/);
  assert.match(mac, /\.map\(\|c\| c\.join\("Resources"\)\.join\("validator"\)\)/);
  assert.match(mac, /\.replace\("\{\{BINARY\}\}", &xml\(&v\.display\(\)\.to_string\(\)\)\)/);
  assert.match(code("crates", "app", "src", "lib.rs"), /home\.join\("Library"\)\.join\("Application Support"\)\.join\("6529-validator"\)/);
  // 3. The new app's start loads the agent when it is not loaded (after
  // Quit for an update), and restarts it (launchctl kickstart -k) when the
  // version it last started, in run/app-version, differs from this copy's.
  // rc.26: its few seconds of tries (update::AGENT_LOAD_WAITS); only the
  // start after a swap waits 30.
  // (the load's failure is kept with what the open found, for Report a
  // problem: `if let Err(e) = load(..)`, after its comment lines)
  assert.match(mac, /if !loaded\(&target\) \{\s*(?:\/\/[^\n]*\n\s*)*(?:if let Err\(e\) = )?load\(\*uid, plist, &target, &update::AGENT_LOAD_WAITS\)/);
  assert.match(mac, /lines\.extend\(restart_after_update\(&v, data, &target, started\)\);/);
  assert.match(mac, /data\.join\("run"\)\.join\("app-version"\)/);
  // A8 (slice 2a): the stamp waits until the restart worked.
  assert.match(mac, /let last = last\.as_deref\(\)\.map\(str::trim\)\.filter\(\|l\| !l\.is_empty\(\)\);\s*let current = last == Some\(version\.as_str\(\)\);/);
  assert.match(mac, /if !started && !current \{\s*let result = match launchctl\(&\["kickstart", "-k", target\]\)/);
  assert.match(mac, /restarted = result\.is_ok\(\);/);
  assert.match(mac, /if control::stamp_after_open\(started, current, restarted\) \{\s*let _ = std::fs::create_dir_all\(data\.join\("run"\)\);\s*let _ = std::fs::write\(&stamp/);
});

test("Network says a few accounts in the round's words: the largest outweighs the rest, the limit on what", () => {
  // language round 5: "one person deciding is the opposite of the point";
  // "a limit on what?"
  const net = src("network.js");
  // one source with Today's (merge, language round 5)
  assert.match(net, /const FEW = V\.FEW_DECIDE;/);
  assert.match(net, /const CAP_LATER = V\.CAP_STARTS;/);
  // language round 6: "one whale decides" from four readers; the two accounts by name, and whose network
  assert.equal(V.FEW_DECIDE, "Until six identities take part, one large identity can outweigh the rest.");
  assert.equal(V.CAP_STARTS, "Once six or more identities take part, no identity counts above 19.99% of the counted TDH, except 6529Research and the 6529 Network Museum, which hold the 6529 Network's own collection.");
  assert.doesNotMatch(net, /decided the day alone/);
});

test("the ready card's right column is in sentence case, as the peak's", () => {
  store.clear();
  const st = status({ today: D1 - 1, history: "NONE", now: (D1 - 1) * DAY + 20 * 3600, cycles: [rec(D1 - 1, "OPEN")] });
  st.keys[0].standing = "AUTHORIZED_LATER";
  st.keys[0].counts_from_day = D1;
  const card = V.readyCard(state(st, { grants: [grant({ from: D1 })] }));
  const rights = all(card, "span.r").map((x) => textOf(x)).filter(Boolean);
  assert.ok(rights.length, "some steps say where they are");
  for (const r of rights) assert.match(r, /^[^a-z]/, r);
});

test("a new computer's key goes in at setup's Authorize step, never Keys › Replace", () => {
  for (const os of ["mac", "win"]) {
    // the key step's own line, in the words the Authorize step offers
    // (language round 5: grant.js keepChoice and the split step's "Or keep
    // only this computer's key")
    const k = U.keepFolder({ os, this: "this computer", This: "This computer" }).join(" ");
    // language round 6: "keep the old key" and "keep only the new one" read
    // as two orders; the choice by the label the step shows
    assert.match(k, /install the validator fresh\. Its Authorize step asks about your old key\. Choose “Keep only this computer's key”\./);
    assert.doesNotMatch(k, /Keys › Replace|Migration Assistant|transfer tool/);
  }
  assert.match(src("grant.js"), /"Keep only this computer's key"/);
  assert.match(src("grant.js"), /"Or keep only this computer's key"/);
});

test("Help: a key is a Watcher until its authorization counts, and the DM line is the guide's", () => {
  store.clear();
  const st = status({ today: D1 - 1, history: "NONE", now: (D1 - 1) * DAY + 20 * 3600, cycles: [rec(D1 - 1, "OPEN")] });
  win.innerWidth = 1440;
  const t = textOf(E.topic(state(st, { grants: [grant({ from: D1 })] }), actions(), "start").main).replace(/ /g, " ");
  assert.match(t, /The authorization usually counts from the next day\. Until then this computer is a Watcher: it follows the network and checks each day's TDH result without signing\. From then on it's a Signer\./);
  assert.doesNotMatch(t, /is a Watcher until your wallet authorizes its key/);
  assert.equal(E.SAFE_DM, "6529 never starts a DM with you or asks for a seed phrase.");
});

test("the unsafe strip gives the one instruction History and the alerts give", () => {
  // views.js updateBanner and pages.js updateWords say the same sentence
  // language round 5: the strip has its own Pause button and says what
  // pausing does; History's row has its own Pause button too, and its
  // words are the strip's, so both send nobody to another page (merge,
  // language round 5: two pages had two instructions)
  // language round 6: the step after the version, in one function
  // (views.js updateStep) that the strip, Today's action slot, History's
  // row, the alerts and Update's lede call; the step first, then why ("the
  // step comes after the threat"). Merge, language round 6: two pages wrote
  // "Pause signing, then install" and the grade's "Press Pause signing now,
  // then install"; the grade's, once.
  assert.match(src("views.js"), /return fix \? tr`Press Pause signing now, then install \$\{fix\}\.` : tr\("Pause signing until a fixed release is out\."\);/);
  assert.match(src("pages.js"), /`\*\*\$\{cur\} is listed as unsafe\.\*\* \$\{updateStep\(S\)\} \$\{sentence\(u\.unsafe_reason\)\}/);
  // rc.10: only where the release can sign wrong (views.js signsWrong)
  assert.match(src("pages.js"), /lede = signsWrong\(S\) \? \(newer \? tr`\$\{updateStep\(S\)\} A paused day is never a fault\.`/);
  assert.doesNotMatch(src("pages.js"), /Pause signing now, then install|6529 can't pause it for you/);
});

test("the grant fold says where the holder hears of a wallet without TDH", () => {
  // in view, by the page's name (language round 5: "Today tells you" read
  // as "today it tells you"); language round 6: and when, by the day
  assert.match(src("grant.js"), /If the wallet you sign with holds no TDH, Today says so once \$\{O\.this\} has the history\$\{historyFrom\(S\) \? `, on \$\{dayDate\(historyFrom\(S\)\)\} or later` : ""\}, and you sign again with another\./);
  void ACCOUNT;
});
