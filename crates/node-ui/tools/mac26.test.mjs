// rc.26: a Mac's automatic updates never fail without a word. The node
// says when the updater isn't set up or hasn't run for an hour, in words
// that send the holder to the app (crates/node-api install.rs
// MAC_NOT_SET_UP, MAC_NO_UPDATER), a step on Today with a newer release
// held; the app says when it couldn't set the updater up (crates/app
// update.rs Told.updater); a failed automatic download says why, and
// offers "Connect without Tor on this network" when Tor is blocked
// (AutoView.last_error); the updater's skips show as the node passes them
// on (BLOCKED with its line).
// Athens (UTC+2 in November) shows a time in the holder's zone.
//
//   node --test crates/node-ui/tools/mac26.test.mjs

process.env.TZ = "Europe/Athens";

const { test } = await import("node:test");
const assert = (await import("node:assert/strict")).default;
const { readFileSync } = await import("node:fs");
const { dirname, join } = await import("node:path");
const { fileURLToPath } = await import("node:url");
const { installDom, textOf, all } = await import("./dom.mjs");
const { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } = await import("./fixtures.mjs");

installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const rust = (p) => readFileSync(join(ROOT, p), "utf8");
// A Rust string constant's text, its continuation lines joined.
const rustConst = (src, name) => {
  const m = new RegExp(`pub const ${name}: &str =\\s*"((?:[^"\\\\]|\\\\[\\s\\S])*)"`).exec(src);
  return m ? m[1].replace(/\\\r?\n\s*/g, "") : null;
};
// The node's Mac lines, where node-api keeps them beside NO_UPDATER.
const INSTALL_RS = rust("crates/node-api/src/install.rs");
const AUTODL_RS = rust("crates/validator/src/autodl.rs");
const MAC_NOT_SET_UP = rustConst(INSTALL_RS, "MAC_NOT_SET_UP");
const MAC_NO_UPDATER = rustConst(INSTALL_RS, "MAC_NO_UPDATER");
const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;
const NOW = T * DAY + 14 * 3600 + 5 * 60;
const signedIn = (day) => rec(day, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 900 })], cert: cert(day, { final: true, acc: 5, signed: 5 }) });
const FILE = { name: "6529-Validator-0.1.0-rc.15.dmg", size: 55_200_000, sha256: "a".repeat(64) };
const SETUP = { detected_mode: "home", reason: "", os: "macos", device: "Mac mini", headless: false, configurable: ["update_check", "update_auto"], settings: {} };
const URGENT = { state: "URGENT", severity: "urgent", reason: "Fixes a crash when Tor restarts." };

// The node's UpdateView on a Mac with automatic updates: `auto` merged
// over "on, nothing to do", a newer release when `newer`.
function upd(auto, o = {}) {
  const base = {
    state: "CURRENT", check: true, url: "https://6529.io/validator/releases.json", current: "0.1.0-rc.14", listed: true, channel: "test",
    latest: "0.1.0-rc.14", newer: false, severity: null, reason: null, notes: null, notes_url: null, date: "2026-11-08", commit: null,
    download_url: "https://6529.io/validator", files: [], deadline_unix: null, deadline_reason: null, unsafe_reason: null,
    sequence: 20, source: "6529.io", received_unix: NOW - 3600, checked_unix: NOW - 240, attempted_unix: NOW - 240, next_check_unix: NOW + 2460, error: null,
    install: "mac", install_file: null, download: null, go_back: null, whats_new: null,
  };
  const newer = o.newer ? { state: "AVAILABLE", latest: "0.1.0-rc.15", newer: true, severity: "normal", notes: "Reads Ethereum's blocks after its next upgrade.", date: "2026-11-09", files: [FILE], install_file: FILE } : {};
  const a = { on: true, state: "IDLE", download_at: null, waiting_for: null, blocked: null, last: null, updater_ran_unix: NOW - 600, ...auto };
  return { ...base, ...newer, ...(o.u || {}), auto: a };
}
function S(auto, o = {}) {
  L.setLocalTime(false);
  const st = status({ today: T, now: NOW, grantedFor: ACCOUNT, lastSigned: T, cycles: [signedIn(T), signedIn(T - 1)] });
  st.update_by_unix = V.FORK_HORIZON;
  st.update = upd(auto, o);
  if (o.tor) st.tor = o.tor;
  const s = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })], setup: o.setup || SETUP });
  // Opened by the app, which says what it knows (window.appUpdate).
  if (o.app) s.appUpd = o.app;
  return s;
}
const autoLine = (s) => all(P.update(s, actions()).main, "p.autonext")[0];
const settingsRow = (s) => all(P.settings(s, actions(), "").main, "#update-auto")[0];

// ------------------------------------------------- fixes 1 and 2: the node
test("The node's Mac lines send the holder to the app, never to a restart", () => {
  assert.equal(MAC_NOT_SET_UP, "Open the 6529 Validator app once to set up automatic updates.");
  assert.equal(MAC_NO_UPDATER, "The automatic updater hasn't run here for an hour. Open the 6529 Validator app to start it again.");
  for (const w of [MAC_NOT_SET_UP, MAC_NO_UPDATER]) assert.doesNotMatch(w, /restart/i);
  // Windows and Linux keep theirs.
  assert.equal(rustConst(rust("crates/node-api/src/install.rs"), "NO_UPDATER"), P.NO_UPDATER);
  assert.match(P.NO_UPDATER, /^Restart this computer/);
});

test("A Mac running the system daemon says it updates by hand: BLOCKED, never a restart, and no step to open the app", () => {
  const daemon = rustConst(INSTALL_RS, "MAC_DAEMON");
  assert.equal(daemon, "This Mac runs the validator as a system service, which updates by hand. Install each update yourself.");
  const s = S({ state: "BLOCKED", blocked: daemon, updater_ran_unix: null }, { newer: true });
  assert.equal(textOf(autoLine(s)), daemon);
  assert.equal(V.macStalled(s), false);
  assert.equal(V.holderStep(s), null);
  assert.doesNotMatch(V.updateStep(S({ state: "BLOCKED", blocked: daemon }, { newer: true, u: URGENT })), /restart|Open the 6529 Validator app/i);
});

test("Update: a Mac whose updater doesn't run says so in every state, with the alert's mark", () => {
  for (const why of [MAC_NOT_SET_UP, MAC_NO_UPDATER]) {
    for (const newer of [false, true]) {
      const line = autoLine(S({ state: "BLOCKED", blocked: why }, { newer }));
      assert.equal(textOf(line), why, `${why} ${newer}`);
      assert.equal(all(line, "svg.g.you").length, 1, "the page's warning look");
    }
  }
});

test("Settings and About: the Mac's line in the switch's place, and updates by hand for now", () => {
  for (const why of [MAC_NOT_SET_UP, MAC_NO_UPDATER]) {
    const s = S({ state: "BLOCKED", blocked: why }, { newer: true });
    assert.equal(textOf(settingsRow(s)), `Install updates automatically ${why}`);
    const about = textOf(all(P.settings(s, actions(), "").main, "#about")[0]);
    assert.match(about, /Updates don't install by themselves now\./);
    assert.match(about, /By hand for now/);
  }
});

test("Today, the strip and History: a newer release a Mac's updater doesn't install is the holder's step, to open the app", () => {
  const MAC_STEP = "It hasn't installed by itself. Open the 6529 Validator app, or install it from the Update page.";
  const alert = { id: "UPDATE_AVAILABLE", level: "AL4", code: "UPDATE_AVAILABLE", cycle_day: null, message: "Validator 0.1.0-rc.15 is available. Install it from 6529.io/validator when it suits you.", raised_unix: NOW - 600, acknowledged: false };
  assert.equal(V.MAC_NOT_SET_UP, MAC_NOT_SET_UP, "the page's copy is the node's");
  assert.equal(V.MAC_NO_UPDATER, MAC_NO_UPDATER, "the page's copy is the node's");
  for (const why of [MAC_NOT_SET_UP, MAC_NO_UPDATER]) {
    const s = S({ state: "BLOCKED", blocked: why }, { newer: true });
    assert.equal(V.autoInstalls(s), false);
    assert.equal(V.autoStalled(s), false, "Windows' and Linux's stays theirs");
    assert.equal(V.macStalled(s), true);
    assert.equal(V.holderStep(s), "auto");
    const t = V.today(s, actions());
    assert.equal(t.top.status, "need");
    assert.equal(textOf(all(all(t.main, "div.updateact")[0], "p")[0]), MAC_STEP.replace(/^It /, "0.1.0-rc.15 "));
    assert.equal(P.alertText(alert, s), `**0.1.0-rc.15 is available.** ${MAC_STEP} Until then 0.1.0-rc.14 keeps signing.`);
    // An urgent one: the strip says it, never a restart.
    const u = S({ state: "BLOCKED", blocked: why }, { newer: true, u: URGENT });
    assert.equal(V.updateStep(u), MAC_STEP);
    assert.equal(V.updateStep(u, true), MAC_STEP.replace(/^It /, "0.1.0-rc.15 "));
    // Nothing newer: nothing to do, the line on Update and Settings says it.
    assert.equal(V.holderStep(S({ state: "BLOCKED", blocked: why })), null);
  }
  // Another BLOCKED line (an account that can't replace the app) is no
  // step: Install now is the way, as before.
  const account = S({ state: "BLOCKED", blocked: "This Mac account can't replace 6529 Validator in Applications, so updates don't install by themselves. Install each one from the Update page, with an administrator's name and password." }, { newer: true });
  assert.equal(V.macStalled(account), false);
  assert.equal(V.holderStep(account), null);
});

// ------------------------------------------- fix 6: the updater's skips
test("Update and the CLI's source: what the updater skipped shows as the node passes it on", () => {
  const mod = rust("crates/validator/src/updater/mod.rs");
  const skips = [rustConst(mod, "UNLISTED_LINE"), rustConst(mod, "CONFIG_UNREAD_LINE"), "0.1.0-rc.15 is older than the 6529 chain needs now, so it doesn't install by itself. Install a newer release from the Update page once it's out."];
  assert.equal(skips[0], "6529's release list doesn't name the release installed here, so updates don't install by themselves. Install each one from the Update page.");
  assert.equal(skips[1], "The automatic updater can't open this validator's settings file (config.toml), or it isn't valid, so updates don't install by themselves. Fix the file: if it isn't valid, the validator won't start with it either.");
  assert.ok(mod.includes("is older than the 6529 chain needs now, so it doesn't install by itself. Install a newer release \\"), "the floor's line, as offered() words it");
  for (const why of skips) {
    const s = S({ state: "BLOCKED", blocked: why }, { newer: true });
    const line = autoLine(s);
    assert.equal(textOf(line), why);
    assert.equal(all(line, "svg.g.you").length, 1);
    // Nothing promises it installs by itself; Install now stays, by hand.
    assert.equal(V.autoInstalls(s), false);
    assert.doesNotMatch(textOf(P.update(s, actions()).main), /installs within 15 minutes|by itself at about/);
  }
});

// ------------------------------------- fix 5: a failed automatic download
const TOR_NOT = "Tor isn't connected yet, and this validator downloads nothing without it";
const TOR_BLOCKED = { enabled: true, state: "BLOCKED", use: "BLOCKED", without_tor_here: false, progress: null, bridges: 0, ethereum: true, fetches: true };
const TOR_READY = { ...TOR_BLOCKED, state: "READY", use: "READY" };
const AT = NOW + 2 * 3600 + 47 * 60;

test("Update: WAITING after a failed automatic download says why, and the next try", () => {
  const s = S({ state: "WAITING", download_at: AT, last_error: "no data came for a minute" }, { newer: true, tor: TOR_READY });
  assert.equal(textOf(autoLine(s)), "The last download didn't work: no data came for a minute. Next try about 16:52 UTC.");
  // The node's time not drawn yet; a reason with its own full stop.
  const unset = S({ state: "WAITING", last_error: "6529.io could not be reached." }, { newer: true, tor: TOR_READY });
  assert.equal(textOf(autoLine(unset)), "The last download didn't work: 6529.io could not be reached. It tries again within two hours.");
  // Without one, as before.
  assert.equal(textOf(autoLine(S({ state: "WAITING", download_at: AT }, { newer: true, tor: TOR_READY }))), "This validator downloads 0.1.0-rc.15 by itself at about 16:52 UTC.");
  // Tor connected now: no offer to go without it.
  assert.equal(all(P.update(s, actions()).main, ".autotor").length, 0);
  assert.equal(all(P.update(s, actions()).main, "button").filter((b) => /Connect without Tor/.test(textOf(b))).length, 0);
});

test("Update: Tor blocked on this network, it offers Connect without Tor on this network, asking first", async () => {
  const s = S({ state: "WAITING", download_at: AT, last_error: TOR_NOT }, { newer: true, tor: TOR_BLOCKED });
  const sent = [];
  const A = { ...actions(), rerender: () => {}, control: async (c, ok) => { sent.push([c, ok]); return {}; } };
  const page = () => P.update(s, A).main;
  assert.equal(textOf(autoLine(s)), `The last download didn't work: ${TOR_NOT}. Next try about 16:52 UTC.`);
  assert.equal(textOf(all(page(), ".autotor")[0]), "Tor is blocked on this network.");
  const offer = () => all(page(), "button").filter((b) => textOf(b) === "Connect without Tor on this network");
  assert.equal(offer().length, 1);
  // Pressed: Today's question, word for word, before anything is sent.
  offer()[0].click();
  assert.equal(s.directConfirm, true);
  assert.equal(sent.length, 0);
  const ask = all(page(), "#direct-confirm")[0];
  assert.match(textOf(ask), /^Connect without Tor on this network\? Peers and Ethereum servers would see this network's IP address\./);
  all(ask, "button").find((b) => textOf(b) === "Connect without Tor").click();
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(sent.map(([c]) => c), [{ command: "connect_without_tor" }]);
  // A page that may only look: the line, and no button.
  const ro = S({ state: "WAITING", download_at: AT, last_error: TOR_NOT }, { newer: true, tor: TOR_BLOCKED });
  ro.session.admin = false;
  assert.equal(all(P.update(ro, A).main, "button").filter((b) => /Connect without Tor/.test(textOf(b))).length, 0);
  // A node that can't connect without Tor on one network: no offer.
  const old = S({ state: "WAITING", download_at: AT, last_error: TOR_NOT }, { newer: true, tor: { ...TOR_BLOCKED, without_tor_here: undefined } });
  delete old.status.tor.without_tor_here;
  assert.equal(all(P.update(old, A).main, ".autotor").length, 0);
});

test("Update: the failure's reason is said once, above Try again, when Update now's failed download is the same one", () => {
  const failed = { state: "FAILED", version: "0.1.0-rc.15", name: FILE.name, size: FILE.size, sha256: FILE.sha256, path: null, started_unix: NOW - 900, finished_unix: NOW - 600, error: "no data came for a minute", superseded: false, done_bytes: 0 };
  const s = S({ state: "WAITING", download_at: AT, last_error: "no data came for a minute" }, { newer: true, tor: TOR_READY, u: { download: failed } });
  const text = textOf(P.update(s, actions()).main);
  assert.equal(text.split("no data came for a minute").length - 1, 1, text);
  assert.ok(all(P.update(s, actions()).main, "button").some((b) => textOf(b) === "Try again"));
  // Another failure of Update now's own: both said, as before.
  const other = S({ state: "WAITING", download_at: AT, last_error: "no data came for a minute" }, { newer: true, tor: TOR_READY, u: { download: { ...failed, error: "6529.io answered HTTP 503" } } });
  assert.match(textOf(P.update(other, actions()).main), /Not downloaded: 6529\.io answered HTTP 503\./);
});

test("The CLI's line and the page's are the same words", () => {
  const src = rust("crates/validator/src/update.rs");
  assert.ok(src.includes(`"Automatic updates: the last download didn't work: {}. {}"`));
  assert.ok(src.includes(`format!("Next try about {}.", common::when_of(t, now))`));
  assert.ok(src.includes(`"It tries again within two hours."`));
});

// --------------------------------- fix 3: the app's failed updater set-up
const APP_SAYS = "Automatic updates aren't set up: macOS didn't start the updater (exit code 5). In System Settings, open General, then Login Items (Login Items & Extensions on newer macOS). Under Allow in the Background, turn on 6529 Collection LLC (the maker of 6529 Validator). The app tries again in a minute.";

test("The app's words for a failed set-up are the app's", () => {
  const app = rust("crates/app/src/update.rs");
  assert.ok(app.includes("\"Automatic updates aren't set up: macOS didn't start the updater ({why}). {} The app tries again in a \\\n"), "updater_unloaded_words");
  assert.ok(app.includes("in the Background, turn on {SIGNER} (the maker of 6529 Validator).\""), "allow_in_background, by the Developer ID's name");
  assert.ok(app.includes(`pub const SIGNER: &str = "6529 Collection LLC";`), "the name macOS lists the switch under");
  assert.ok(app.includes(`"updater": self.updater,`), "Told's script says it");
});

// The updater's last run, by this computer's clock: two hours ago, so not
// current; the app's words count only then.
const QUIET = () => Math.floor(Date.now() / 1000) - 2 * 3600;

test("Update and Settings: the app's failed set-up shows in its window, in the node's line's place, until a look works", () => {
  for (const auto of [{ state: "IDLE" }, { state: "WAITING", download_at: AT }, { state: "READY", waiting_for: "It installs within 15 minutes." }, { state: "BLOCKED", blocked: MAC_NOT_SET_UP }, { state: "WAITING", updater_ran_unix: null }]) {
    const s = S({ updater_ran_unix: QUIET(), ...auto }, { newer: true, app: { previous: null, updater: APP_SAYS } });
    const line = autoLine(s);
    assert.equal(textOf(line), APP_SAYS, auto.state);
    assert.equal(all(line, "svg.g.you").length, 1);
    assert.equal(textOf(settingsRow(s)), `Install updates automatically ${APP_SAYS}`);
    assert.equal(V.autoInstalls(s), false, `${auto.state}: nothing promises it installs by itself`);
    assert.equal(V.autoBlocked(s), true);
    assert.match(textOf(all(P.settings(s, actions(), "").main, "#about")[0]), /Updates don't install by themselves now\./);
  }
  // Today: a release waiting to install is the holder's step, by hand, as
  // the app is open already; with nothing waiting, no step.
  const waiting = S({ state: "WAITING", download_at: AT, updater_ran_unix: QUIET() }, { newer: true, app: { updater: APP_SAYS } });
  assert.equal(V.holderStep(waiting), "auto");
  assert.equal(textOf(all(all(V.today(waiting, actions()).main, "div.updateact")[0], "p")[0]), "0.1.0-rc.15 hasn't installed by itself. Install it from the Update page.");
  assert.equal(V.holderStep(S({ state: "IDLE", updater_ran_unix: QUIET() }, { app: { updater: APP_SAYS } })), null);
  // An updater that ran within the hour still does its work (one loaded
  // from before): the app's word waits, and the node's line stands.
  const ran = S({ state: "WAITING", download_at: AT, updater_ran_unix: Math.floor(Date.now() / 1000) - 600 }, { newer: true, app: { updater: APP_SAYS } });
  assert.equal(V.appUpdaterFailed(ran), null);
  assert.equal(textOf(autoLine(ran)), "This validator downloads 0.1.0-rc.15 by itself at about 16:52 UTC.");
  assert.equal(V.UPDATER_FRESH, Number(/pub const UPDATER_FRESH: u64 = (\d+) \* (\d+);/.exec(AUTODL_RS).slice(1).reduce((a, b) => a * b, 1)));
  // Stuck (a loaded updater that hasn't finished a run, even started
  // again): its own words, the same way.
  const stuck = rustConst(rust("crates/app/src/update.rs"), "UPDATER_STUCK_WORDS");
  assert.equal(stuck, "Automatic updates are stuck: the updater hasn't finished a run for an hour, even after the app started it again. Choose Report a problem in the app's menu, and add the end of the updater's log, ~/Library/Application Support/6529 Validator/updater/updater.log (in Finder, choose Go › Go to Folder and paste the path).");
  assert.equal(textOf(autoLine(S({ state: "BLOCKED", blocked: MAC_NO_UPDATER, updater_ran_unix: QUIET() }, { newer: true, app: { updater: stuck } }))), stuck);
  // A look that worked: the node's line again.
  const ok = S({ state: "WAITING", download_at: AT }, { newer: true, app: { previous: null, updater: null } });
  assert.equal(textOf(autoLine(ok)), "This validator downloads 0.1.0-rc.15 by itself at about 16:52 UTC.");
  assert.equal(V.autoInstalls(ok), true);
  // An install under way runs on an updater already loaded: as before.
  const installing = S({ state: "INSTALLING", updater_ran_unix: QUIET() }, { newer: true, app: { updater: APP_SAYS } });
  assert.equal(V.appUpdaterFailed(installing), null);
  assert.equal(V.autoInstalls(installing), true);
  // Switched off: off, whatever the app says.
  const off = S({ on: false, state: "OFF", updater_ran_unix: QUIET() }, { newer: true, app: { updater: APP_SAYS } });
  assert.match(textOf(autoLine(off)), /^Automatic updates are off/);
});
