// Language round 5 (B49): the round's blockers and the
// fixes the earlier tests don't hold, on Leave, Settings, History, Keys,
// This computer, Network and the top bar.
//
//   node --test crates/node-ui/tools/pages5.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const CRATES = join(HERE, "..", "..");
const read = (...p) => readFileSync(join(CRATES, ...p), "utf8");
const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const signedIn = (day, o = {}) => rec(day, "CERTIFIED", { computed: true, cert: cert(day, { final: true, ...o }), keys: [outcome({ outcome: "SIGNED", inCert: true })] });

// The layout blocker: the step rows' grid hit the numbered folder steps
// inside step 2, which printed one word a line in a 22 px column.
test("Leave › Uninstall: the step grid is for the step rows only, never a list inside a step", () => {
  const css = read("node-ui", "assets", "app.css");
  assert.match(css, /\.checks > li \{ display: grid; grid-template-columns: 22px minmax\(0, 1fr\) auto;/);
  assert.doesNotMatch(css, /(^|\n)\.checks li \{/);
  // and the render check that would have caught it
  const shots = read("node-ui", "tools", "shots.mjs");
  assert.match(shots, /S12 text squeezed into a narrow column/);
});

// The Windows blocker: the service starts with Windows (service.rs
// start= delayed-auto), so Stop in the Services app lasts until the PC
// restarts. Since the desktop app (crates/app), the page offers the app's
// Stop instead: `validator service stop`, which sets the service to
// Disabled before stopping it (rc.13; Windows then refuses every start but
// Start), so that Stop does last after a restart.
test("Where it lives on Windows never says Stop turns the validator off completely", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), signedIn(T - 1)] });
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  S.setup = { ...S.setup, os: "windows", device: "Desktop PC" };
  for (const v of [P.settings(S, actions(), ""), P.thisMachine(S, actions())]) {
    const t = words(v);
    // the app's menu by the clock, and how long it stays off
    // rc.18: one short sentence for each way to stop
    assert.match(t, /To turn it off, choose Stop the validator service in the 6529 Validator menu by the clock\. It stays off, even after a restart, until you choose Start the validator service\./);
    assert.doesNotMatch(t, /off completely|Start turns it on again|stop 6529 Validator in the Services app/);
  }
  // what makes "stays off after a restart" true: the menu's items, which
  // run `validator service stop|start` elevated, and stop's start= disabled
  // rc.11: the menu's words come from the window's machine (sm/window.rs).
  const app = read("app", "src", "sm", "window.rs");
  assert.match(app, /"Start the validator service"\s*\}\s*else\s*\{\s*"Stop the validator service"/);
  assert.match(read("app", "src", "control.rs"), /Manager::WindowsService \{ validator \} => \{\s*vec!\[Command::new\(validator, &\["service", action\.word\(\)\], true\)\]/);
  const service = read("validator", "src", "service.rs");
  assert.match(service, /pub fn plan_stop[\s\S]*?Platform::Windows\) => vec!\[\s*run_step\(&\["sc\.exe", "config", SERVICE_NAME, "start=", "disabled"\]\),\s*\/\/[^\n]*\n\s*run_any\(&\["sc\.exe", "stop", SERVICE_NAME\]\),/);
  assert.match(service, /fn start_steps[\s\S]*?\(IntentEffect::SetToStart, Platform::Windows\) => \{\s*vec!\[run_step\(&\["sc\.exe", "config", SERVICE_NAME, "start=", "delayed-auto"\]\)\]/);
});

// The History blocker: "1 needs you before Tue 1 Dec" with nothing to
// install yet.
test("History: the release list's deadline needs the holder only once a newer release is listed", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), signedIn(T - 1)] });
  st.now_unix = V.FORK_HORIZON - 5 * DAY;
  // The list's deadline for this version, five days away.
  st.update = { current: "0.1.0-rc.5", latest: "0.1.0-rc.5", newer: false, state: "CURRENT", check: true, source: "6529.io", checked_unix: st.now_unix - 60, deadline_unix: V.FORK_HORIZON };
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  assert.equal(P.deadlineNeeds(S), false);
  const v = P.history(S, actions());
  assert.equal(v.top.alerts, 0);
  assert.doesNotMatch(words(v), /\d needs? you/);
  st.update = { ...st.update, latest: "0.1.1", newer: true, state: "AVAILABLE" };
  assert.equal(P.deadlineNeeds(S), true);
  assert.equal(P.history(S, actions()).top.alerts, 1);
  // The horizon five days away, no list deadline: nothing (rc.25).
  st.update = { ...st.update, deadline_unix: null };
  assert.equal(P.deadlineNeeds(S), false);
  assert.equal(P.history(S, actions()).top.alerts, 0);
  // the top bar counts it the same way
  assert.match(read("node-ui", "assets", "app.js"), /deadlineNeeds\(S\) && !urgentUpdate\(S\)/);
});

// The Keys blocker: "leaves the daily list of identities whose TDH counts"
// read as the TDH on 6529.io stopping.
test("Keys › Stop says what stops counting and that the TDH on 6529.io doesn't change", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), signedIn(T - 1)] });
  const t = words(P.keys(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions(), "stop"));
  assert.match(t, /stops counting toward each day's agreement/);
  assert.match(t, /Your TDH, NFTs, funds and wallets don't change\./);
  assert.doesNotMatch(t, /copy someone kept|two years/);
});

test("Settings: plain bridges by their address, nothing to pick on the site", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN")] });
  const S = state(st, { setup: { detected_mode: "home", os: "macos", device: "Mac mini", configurable: ["tor_enabled", "bridges"], settings: { tor_enabled: true } } });
  S.bridgeEdit = true;
  const t = words(P.settings(S, actions(), ""));
  assert.match(t, /To get some, open this address in a browser and copy the lines it shows\./);
  // language round 6: the site's name shown ("vanilla" read as an ice
  // cream), the whole address copied
  assert.ok(t.includes(L.BRIDGES_SHOWN));
  assert.ok(!t.includes("transport=vanilla"));
  assert.equal(L.BRIDGES_AT, "bridges.torproject.org/bridges?transport=vanilla");
  assert.match(read("node-ui", "assets", "pages.js"), /const ok = await copyText\(BRIDGES_AT\);/);
  assert.match(t, /Paste the lines the bridge page gave you, one per line\./);
  assert.doesNotMatch(t, /“none”/);
});

test("Keys: Stop apart from Rename and Replace; How keys work holds the new computer and another account", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), signedIn(T - 1)] });
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const v = P.keys(S, actions(), "");
  const stop = all(v.main, "a").find((a) => textOf(a) === "Stop");
  assert.ok(stop.classList.contains("kstop"));
  assert.match(read("node-ui", "assets", "app.css"), /\.keyitem \.kact \.kstop \{ margin-left: 16px; \}/);
  const how = words(P.keysHow(S));
  // language round 6: the choice by its label, and who can do harm
  assert.match(how, /A new computer On a new computer, install the validator fresh\. Its Authorize step asks about your old key\. Choose “Keep only this computer's key”\./);
  assert.match(how, /Its password sits in a file beside it, so the validator starts by itself\. Anyone who uses your computer could copy the key\. Only a second copy of the key, running somewhere else, can do harm\./);
  assert.match(how, /On Windows, uninstall it in Windows Settings › Apps\./);
  assert.match(how, /On a Mac, click the 6529 Validator logo in the menu bar and choose Stop the validator service\./);
  assert.doesNotMatch(how, /own randomness|So the encryption/);
  // one share said out of 10,000 for a single key
  const fresh = { key_id: "0x" + "99".repeat(32), pubkey: "0x" + "99".repeat(44) + "d07e51a9" };
  assert.deepEqual(P.replacePlan(null, null, fresh, ACCOUNT).keys, [[fresh.key_id, 10000]]);
});

test("the top bar: an Authorized pill, the badge in words, the setup footer where the signature is", () => {
  const APP = read("node-ui", "assets", "app.js");
  assert.match(APP, /authorized: \["ok", "checkc", "Authorized"\]/);
  assert.match(APP, /held: \["calm", "ring", "Held back today", "Held back"\]/);
  assert.match(APP, /h\("span\.count", String\(need\), h\("span\.cwords", ` \$\{need === 1 \? "needs" : "need"\} you`\)\)/);

  assert.match(APP, /In setup, your wallet signs one message, on the Authorize step\./);
  // language round 6: "someone tried something. Who?"
  assert.match(APP, /A link from another website opened this page\. The page ignores such links, so nothing changed\./);
});

test("alerts: what the node raises OWN_VOTE for, and a route error in words", () => {
  // the outbox still sends it (driver.rs: it stays in own_votes), so never
  // "it wasn't sent"
  // language round 6: "what did my computer sign, and why would it fail?"
  assert.match(P.alertText({ code: "OWN_VOTE" }), /^This computer caught a fault in its own signature for the day, so the signature doesn't count\. It signs again tomorrow, and you don't need to do anything\.$/);
  assert.doesNotMatch(P.alertText({ code: "OWN_VOTE" }), /wasn't sent/);
  // language round 6: "caught a fault", and that it signs again tomorrow
  assert.match(read("node", "src", "driver.rs"), /"OWN_VOTE",\s*format!\(\s*"This validator caught a fault in its own signature for the day, so the signature[\s\\]*doesn't count\. It signs again tomorrow\./);
  assert.match(read("node", "src", "driver.rs"), /The vote stays in own_votes and goes out/);
  const e = new Error("send the command as application/json");
  e.status = 415;
  assert.equal(L.controlError(e), "This page and the validator don't match. Reload the page.");
  const bad = new Error("not a control command: unknown variant");
  bad.status = 400;
  assert.equal(L.controlError(bad), "This page and the validator don't match. Reload the page.");
  assert.match(P.alertText({ code: "WINDOW_CLOSED" }), /didn't sign in time/);
  // the signing time by its hours, never "the window"
  const S = state(status({ today: T }));
  assert.match(P.alertText({ code: "OFFLINE", cycle_day: T - 1 }, S), new RegExp(`missed the signing time, ${L.signingHours(T - 1).replace(/[()]/g, "\\$&")}\\. It may have been off or asleep`));
});

test("Network: a keyless computer's part, one list of keys, and the account's part in Today's phrase", () => {
  store.clear();
  const NET = read("node-ui", "assets", "network.js");
  assert.match(NET, /They pass on what validators send, such as signatures and the history\. Signatures are public, so passing them on is safe\./);
  assert.match(NET, /const TOOK_PART = "of the TDH that took part";/);
  // language round 6: the account's part of the same total as the row
  // above it ("0.3% of the TDH counted today" under "76.4% of the TDH
  // that voted the day before" read as two totals)
  // B96: the account is marked in the list of who takes part, its share
  // of the same W as every row's
  assert.match(NET, /a\.own \? \[" ", h\("span\.tag\.you\.mtag", "Your identity"\)\]/);
  assert.match(NET, /weightOf\(a\.weight \/ w\)/);
  assert.match(NET, /weightOf\(k\.weight \/ w\)/);
  assert.equal(L.COUNTED_TODAY, "of the TDH counted today");
  assert.doesNotMatch(NET, /h\("th\.ph-hide", "Agreement"\)/);
});
