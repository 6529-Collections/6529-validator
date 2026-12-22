// rc.10: Update now on the Update page (docs/releases-feed.md
// section 8; node_api::install; crates/app update.rs). The node downloads
// this computer's file of the newest release and checks it against the
// signed list; the app installs it on Install, never by itself; a .deb's
// one command; Install after today's vote; what the app tells the page;
// Go back (tools/fixtures.mjs, tools/dom.mjs).
//
//   node --test crates/node-ui/tools/updatenow.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store, win } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;
const NOW = T * DAY + 19 * 3600 + 35 * 60;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const HEX = (c) => c.repeat(64);
const DMG = { name: "6529-Validator-0.1.1.dmg", size: 55_190_528, sha256: HEX("a") };
const SETUP = { name: "6529-Validator-Setup-0.1.1-x64.exe", size: 19_013_120, sha256: HEX("b") };
const DEB = { name: "6529-validator_0.1.1_arm64.deb", size: 15_440_210, sha256: HEX("c") };
const SETUPS = {
  mac: { detected_mode: "home", reason: "", os: "macos", device: "Mac mini", headless: false, configurable: [] },
  win: { detected_mode: "home", reason: "", os: "windows", device: "Desktop PC", headless: false, configurable: [] },
  pi: { detected_mode: "home", reason: "", os: "linux", device: "Raspberry Pi 5", headless: true, configurable: [] },
};

// The node's UpdateView with 0.1.1 out, this install's file, and the
// download in `dl` (null: not pressed).
function upd(file, install, dl) {
  return {
    state: "AVAILABLE", check: true, url: "https://6529.io/validator/releases.json", current: "0.1.0-rc.5", listed: true, channel: "test",
    latest: "0.1.1", newer: true, severity: "normal", reason: null, notes: "Reads Ethereum's blocks after its next upgrade.", notes_url: "https://6529.io/validator/releases/0.1.1",
    date: "2026-11-12", commit: null, download_url: "https://6529.io/validator", files: [DMG, SETUP, DEB], deadline_unix: null, deadline_reason: null, unsafe_reason: null,
    sequence: 15, source: "6529.io", received_unix: NOW - 3600, checked_unix: NOW - 252, attempted_unix: NOW - 252, next_check_unix: NOW + 2460, error: null,
    install, install_file: file, download: dl,
  };
}
const ready = (f, path) => ({ state: "READY", version: "0.1.1", name: f.name, size: f.size, sha256: f.sha256, path, started_unix: NOW - 90, finished_unix: NOW - 5, error: null });
const signedDay = (day, published) => rec(day, published ? "CERTIFIED" : "OPEN", { computed: !!published, keys: [outcome(published ? { outcome: "SIGNED", inCert: true, published } : { outcome: "PENDING" })], cert: published ? cert(day, { final: true, acc: 5, signed: 5 }) : null });

// A signer's state on `os`; `app`: in the app's window (window.ipc).
function S(os, file, install, dl, o = {}) {
  store.clear();
  const now = o.now ?? NOW;
  const st = status({ today: T, now, grantedFor: ACCOUNT, lastSigned: T, cycles: o.cycles || [signedDay(T, T * DAY + 1200), signedDay(T - 1, (T - 1) * DAY + 1200)] });
  st.role = "SIGNER";
  st.update_by_unix = V.FORK_HORIZON;
  st.update = upd(file, install, dl);
  if (os === "pi") { st.name = "Raspberry Pi 5"; st.keys[0].key.label = "Raspberry Pi 5"; }
  const s = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })], setup: SETUPS[os] });
  if (o.app) s.session.app = true;
  if (o.told) s.appUpd = o.told;
  return s;
}
function inApp(fn) {
  const posted = [];
  win.ipc = { postMessage: (w) => posted.push(w) };
  try { fn(posted); } finally { delete win.ipc; }
}
const isOff = (b) => b.disabled === true || b.getAttribute("disabled") !== null;
const button = (v, re) => all(v.main, "button").find((b) => re.test(textOf(b)));

test("a newer release with a file this install takes: Update now, its size, and the manual route beside it", () => {
  const A = actions();
  const v = P.update(S("mac", DMG, "mac", null), A);
  assert.equal(textOf(all(v.main, "h1")[0]), "0.1.1 is available.");
  const now = button(v, /^Update now$/);
  assert.ok(now.className.includes("btn-primary"));
  assert.match(words(v), /Update now Downloads 55\.2 MB\. You choose when it installs\./);
  const manual = all(v.main, "a").find((a) => /Get it on 6529\.io\/validator/.test(textOf(a)));
  assert.equal(manual.getAttribute("href"), "https://6529.io/validator");
  assert.equal(manual.getAttribute("rel"), "noopener noreferrer");
  now.click();
  assert.deepEqual(A.calls, [["control", { command: "download_update" }]]);
  // one primary action, and the manual steps still folded
  assert.equal(all(v.main, ".btn-primary").length, 1);
  assert.equal(all(v.main, "details.foldcard").length, 2);
  // no file this install takes (an older node, a release without one): the
  // download page, as before
  const old = P.update(S("mac", null, null, null), actions());
  assert.equal(button(old, /^Update now$/), undefined);
  assert.ok(all(old.main, "a.btn-primary").some((a) => /Get 0\.1\.1 on 6529\.io\/validator/.test(textOf(a))));
});

test("downloading, then a failure in plain words with Try again", () => {
  const A = actions();
  const dl = { state: "DOWNLOADING", version: "0.1.1", name: DMG.name, size: DMG.size, sha256: DMG.sha256, path: null, started_unix: NOW - 30, finished_unix: null, error: null };
  const v = P.update(S("mac", DMG, "mac", dl), A);
  const busy = button(v, /^Downloading…$/);
  assert.equal(busy.getAttribute("aria-busy"), "true");
  assert.ok(isOff(busy));
  // No bytes yet: what it downloads, and no bar.
  assert.match(words(v), /Downloading 0\.1\.1\. The validator keeps working\./);
  assert.equal(all(v.main, "svg.pbar").length, 0);
  button(v, /^Cancel$/).click();
  assert.deepEqual(A.calls, [["control", { command: "cancel_download" }]]);
  // Under way: how far, and the time left once the node can tell.
  const going = { ...dl, size: 94_400_000, done_bytes: 42_100_000, rate_bytes_per_sec: 100_000, eta_unix: NOW + 9 * 60 + 10 };
  const g = P.update(S("mac", DMG, "mac", going), actions());
  assert.match(words(g), /Downloading 0\.1\.1: 42 MB of 94 MB, about 9 minutes left\. The validator keeps working\./);
  assert.equal(all(g.main, "svg.pbar").length, 1);
  assert.match(words(P.update(S("mac", DMG, "mac", { ...going, eta_unix: null }), actions())), /Downloading 0\.1\.1: 42 MB of 94 MB\. The validator/);
  assert.equal(P.dlProgress({ ...going, eta_unix: NOW + 40 }, NOW), "42 MB of 94 MB, about a minute left");
  assert.equal(P.dlProgress({ ...going, eta_unix: NOW + 2 * 3600 + 600 }, NOW), "42 MB of 94 MB, about 2 hours left");
  assert.equal(P.dlProgress({ ...going, done_bytes: 400_000 }, NOW), "0.4 MB of 94 MB, about 9 minutes left");
  assert.equal(P.dlProgress({ ...going, state: "READY" }, NOW), null);
  const failed = { ...dl, state: "FAILED", finished_unix: NOW - 5, error: "the file's SHA-256 doesn't match 6529's release list, so it was not kept" };
  const f = P.update(S("win", SETUP, "windows", failed), actions());
  assert.match(words(f), /Not downloaded: the file's SHA-256 doesn't match 6529's release list, so it was not kept\./);
  assert.ok(button(f, /^Try again$/));
  assert.ok(all(f.main, "a").some((a) => /Get it on 6529\.io\/validator/.test(textOf(a))));
});

test("ready in the app: what's new and the known issues before Install, and Install tells the app", () => {
  inApp((posted) => {
    const v = P.update(S("mac", DMG, "mac", ready(DMG, "/Users/you/Library/Application Support/6529-validator/run/update/6529-Validator-0.1.1.dmg"), { app: true }), actions());
    assert.equal(textOf(all(v.main, "h1")[0]), "0.1.1 is ready to install.");
    assert.match(words(v), /Downloaded and checked against 6529's signed list\./);
    assert.match(words(v), /What's new in 0\.1\.1/);
    const issues = all(v.main, "a").find((a) => textOf(a) === "Known issues");
    assert.equal(issues.getAttribute("href"), "https://6529.io/validator/known-issues");
    assert.equal(issues.getAttribute("target"), "_blank");
    assert.match(words(v), /The app reopens on the new version; the validator stops for a minute\./);
    // the manual folds give way to the checked file
    assert.equal(all(v.main, "details.foldcard").length, 0);
    // outside the vote's minutes: no second button
    assert.equal(button(v, /after today's vote/), undefined);
    button(v, /^Install now$/).click();
    assert.deepEqual(posted, ["update-install"]);
    // Windows: its own words
    const w = P.update(S("win", SETUP, "windows", ready(SETUP, "C:\\ProgramData\\6529-validator\\run\\update\\x.exe"), { app: true }), actions());
    assert.match(words(w), /Windows asks for permission, then the installer opens\./);
  });
});

// Setup.exe closed before it finished (Burn's 1602): the app's line for
// each press, read from crates/app's update.rs (setup_result) so the two
// never drift, is drawn by the button that tries again. Nothing changed, so
// after Install now that button stays the main one with its line under
// it; after Go back the line is under Go back, never under the newer
// release's Install now, and shows when no download waits too.
const APP_RS = readFileSync(new URL("../../app/src/update.rs", import.meta.url), "utf8");
const appLine = (name) => {
  const m = new RegExp(`pub const ${name}: &str =\\s*"([^"\\\\]*)";`).exec(APP_RS);
  assert.ok(m, `crates/app/src/update.rs has no ${name}`);
  return m[1];
};
test("an installer closed before it finished: each press's line by its own button (crates/app update.rs)", () => {
  const onInstall = appLine("CLOSED_ON_INSTALL");
  const onBack = appLine("CLOSED_ON_GO_BACK");
  assert.match(onInstall, /Press Install now to try again\.$/);
  assert.match(onBack, /Press Go back to try again\.$/);
  // Under a button's own row: the text after that button and before the
  // next button of the page.
  const under = (v, re) => {
    const b = button(v, re);
    assert.ok(b, `no button ${re}`);
    return textOf(b.parentNode.parentNode || b.parentNode);
  };
  inApp((posted) => {
    // Install now: still the main button, its line under it.
    const v = P.update(S("win", SETUP, "windows", ready(SETUP, "C:\\x.exe"), { app: true, told: { error: onInstall } }), actions());
    const main = all(v.main, "button.btn-primary");
    assert.equal(main.length, 1);
    assert.equal(textOf(main[0]), "Install now");
    assert.ok(!isOff(main[0]));
    assert.ok(words(v).indexOf("Install now") < words(v).indexOf(onInstall), "the line is under Install now");
    main[0].click();
    assert.deepEqual(posted, ["update-install"]);
    // Go back, with the newer release's download ready: under Go back,
    // and not under Install now.
    const back = S("win", SETUP, "windows", ready(SETUP, "C:\\x.exe"), { app: true, told: { previous: "0.1.0-rc.4", back_error: onBack } });
    back.status.update = { ...back.status.update, go_back: "0.1.0-rc.4" };
    const w = P.update(back, actions());
    assert.match(under(w, /^Go back to 0\.1\.0-rc\.4$/), new RegExp(onBack.replace(/[.]/g, "\\.")));
    assert.ok(!under(w, /^Install now$/).includes(onBack), "Go back's line under Install now");
    assert.ok(words(w).indexOf(onBack) > words(w).indexOf("Go back to 0.1.0-rc.4"));
    // Go back with no download waiting: the line still shows, under Go back.
    const current = S("win", null, "windows", null, { app: true, told: { previous: "0.1.0-rc.4", back_error: onBack } });
    current.status.update = { ...current.status.update, newer: false, latest: "0.1.0-rc.5", state: "CURRENT", install_file: null, go_back: "0.1.0-rc.4" };
    const c = P.update(current, actions());
    assert.match(under(c, /^Go back to 0\.1\.0-rc\.4$/), new RegExp(onBack.replace(/[.]/g, "\\.")));
    // A Go back that found no release kept: no Go back to offer, but its
    // line still shows, where Go back would be.
    const none = "No earlier release is kept on this computer.";
    const gone = S("win", null, "windows", null, { app: true, told: { previous: null, back_error: none } });
    gone.status.update = { ...gone.status.update, newer: false, latest: "0.1.0-rc.5", state: "CURRENT", install_file: null, go_back: null };
    const g = P.update(gone, actions());
    assert.equal(button(g, /^Go back/), undefined);
    assert.ok(words(g).includes(none), words(g));
    // In a browser the app's words never show.
    const browser = S("win", null, "windows", null, { told: { previous: null, back_error: none } });
    assert.ok(!words(P.update(browser, actions())).includes(none));
  });
});

test("ready in a browser: the app installs it; a .deb is the one command", () => {
  const v = P.update(S("mac", DMG, "mac", ready(DMG, "/x/6529-Validator-0.1.1.dmg")), actions());
  assert.match(words(v), /Open the 6529 Validator app on this computer to install it\./);
  assert.equal(button(v, /^Install now$/), undefined);
  const A = actions();
  const pi = P.update(S("pi", DEB, "deb", ready(DEB, "/var/lib/6529-validator/run/update/6529-validator_0.1.1_arm64.deb")), A);
  assert.match(words(pi), /To install it, run this in a terminal:/);
  assert.ok(all(pi.main, "code.cmd").some((c) => c.getAttribute("data-cmd") === "sudo apt install --reinstall /var/lib/6529-validator/run/update/6529-validator_0.1.1_arm64.deb"));
  button(pi, /^Remove the download$/).click();
  assert.deepEqual(A.calls, [["control", { command: "cancel_download" }]]);
});

test("the vote's minutes: Install after today's vote, and the wait the app reports", () => {
  // 23:55 UTC: the next day's vote starts in 5 minutes
  const late = (T + 1) * DAY - 300;
  inApp((posted) => {
    const v = P.update(S("mac", DMG, "mac", ready(DMG, "/x.dmg"), { app: true, now: late }), actions());
    assert.match(words(v), /The day's vote starts in about 5 minutes\./);
    button(v, /^Install after today's vote$/).click();
    assert.deepEqual(posted, ["update-after-vote"]);
    // the app says it waits: Install now stays, and Don't wait
    const w = P.update(S("mac", DMG, "mac", ready(DMG, "/x.dmg"), { app: true, now: late, told: { waiting_vote: true } }), actions());
    assert.match(words(w), /Installs once today's vote is out\./);
    button(w, /^Don't wait$/).click();
    assert.deepEqual(posted, ["update-after-vote", "update-cancel-wait"]);
    // installing, opened (Windows), refused
    assert.ok(isOff(button(P.update(S("mac", DMG, "mac", ready(DMG, "/x.dmg"), { app: true, told: { installing: true } }), actions()), /^Installing…$/)));
    const opened = P.update(S("win", SETUP, "windows", ready(SETUP, "C:\\x.exe"), { app: true, told: { opened: true } }), actions());
    assert.match(words(opened), /The installer is open\. Follow its steps\./);
    // Setup.exe's 3010: not "installed" until Windows restarts
    const restart = P.update(S("win", SETUP, "windows", ready(SETUP, "C:\\x.exe"), { app: true, told: { restart: true } }), actions());
    assert.match(words(restart), /Restart Windows to finish the update\. Until then the release before keeps running\./);
    assert.equal(button(restart, /^Install now$/), undefined);
    const refused = P.update(S("win", SETUP, "windows", ready(SETUP, "C:\\x.exe"), { app: true, told: { error: "The installer has no signature, so it wasn't opened." } }), actions());
    assert.match(words(refused), /The installer has no signature, so it wasn't opened\./);
  });
});

test("the vote rule is the app's (crates/app update.rs vote_due, the same cases)", () => {
  const day = 20765 * DAY;
  const mine = (o) => ({ key_id: "0xaa", ...o });
  const st = (now, state, keys, o = {}) => ({ now_unix: now, today: Math.floor(now / DAY), role: "SIGNER", signing_paused: false, keys: [{ key: { key_id: "0xaa" } }],
    cycles: [{ day: Math.floor(now / DAY), state, window: { opens: Math.floor(now / DAY) * DAY }, keys }], ...o });
  const pending = [mine({ outcome: "PENDING", published_unix: null })];
  assert.equal(P.voteDueSoon(st(day - 600, "FINAL", [])), true);
  assert.equal(P.voteDueSoon(st(day - 1200, "FINAL", [])), false);
  for (const s of ["OPEN", "CLOSED", "COMPUTING", "SIGNED"]) assert.equal(P.voteDueSoon(st(day + 600, s, pending)), true, s);
  assert.equal(P.voteDueSoon(st(day + 1500, "SIGNED", [mine({ outcome: "SIGNED", published_unix: day + 1200 })])), false);
  assert.equal(P.voteDueSoon(st(day + 1500, "SIGNED", [mine({ outcome: "NOT_SIGNED", published_unix: null })])), false);
  assert.equal(P.voteDueSoon(st(day + 1500, "SIGNED", [{ key_id: "0xbb", outcome: "SIGNED", published_unix: day + 1200 }])), true);
  assert.equal(P.voteDueSoon(st(day + 7200, "OPEN", pending)), false);
  // just after midnight, before the node has the day's record
  assert.equal(P.voteDueSoon({ ...st(day + 30, "OPEN", pending), cycles: [] }), true);
  // two keys here: due until both are out
  const two = { ...st(day + 1500, "SIGNED", [mine({ outcome: "SIGNED", published_unix: day + 1200 }), { key_id: "0xcc", outcome: "PENDING", published_unix: null }]), keys: [{ key: { key_id: "0xaa" } }, { key: { key_id: "0xcc" } }] };
  assert.equal(P.voteDueSoon(two), true);
  assert.equal(P.voteDueSoon(st(day + 600, "OPEN", pending, { signing_paused: true })), false);
  assert.equal(P.voteDueSoon(st(day + 600, "OPEN", pending, { role: "WATCHER" })), false);
  assert.equal(P.voteDueSoon({}), false);
});

test("Go back to the release the app kept, in the app only", () => {
  inApp((posted) => {
    const s = S("mac", null, "mac", null, { app: true, told: { previous: "0.1.0-rc.4" } });
    s.status.update = { ...s.status.update, newer: false, latest: "0.1.0-rc.5", state: "CURRENT", install_file: null, go_back: null };
    // the validator doesn't allow it (not listed, unsafe, below the list's
    // minimum or the chain's): no button
    assert.equal(button(P.update(s, actions()), /^Go back/), undefined);
    s.status.update.go_back = "0.1.0-rc.4";
    const v = P.update(s, actions());
    button(v, /^Go back to 0\.1\.0-rc\.4$/).click();
    assert.deepEqual(posted, ["update-rollback"]);
    assert.match(words(v), /Installs 0\.1\.0-rc\.4 again, the way this update came\./);
  });
  const browser = S("mac", null, "mac", null, { told: { previous: "0.1.0-rc.4" } });
  assert.equal(button(P.update(browser, actions()), /^Go back/), undefined);
});

test("the page offers Install after today's vote exactly when the app's rule says it is due (crates/app/tests/vote_cases.json)", () => {
  const all = JSON.parse(readFileSync(new URL("../../app/tests/vote_cases.json", import.meta.url), "utf8"));
  const day = 20765 * DAY;
  for (const c of all.cases) {
    const now = day + c.t, today = Math.floor(now / DAY);
    const keys = c.keys.map(([key_id, outcome, at]) => ({ key_id, outcome, published_unix: at == null ? null : day + at }));
    const st = {
      now_unix: now, today, role: c.role || "SIGNER", signing_paused: !!c.paused,
      keys: (c.mine || ["0xaa"]).map((key_id) => ({ key: { key_id } })),
      cycles: c.record === false ? [] : [{ day: today, state: c.state, window: { opens: today * DAY }, keys }],
    };
    assert.equal(P.voteDueSoon(st), c.due, c.name);
  }
});

// Windows across a version drop: Go back is the automatic updater's
// (UpdateView.go_back_by_updater). Offered only when the updater takes it
// now; otherwise off, with the node's line on when it opens. Once asked,
// the app's line shows until the updater has run since; then the
// updater's result shows on this page as well as on Today.
test("the updater's Go back across a version drop: offered when ready, off with its reason, asked, and its result", () => {
  const current = (o, upd = {}) => {
    const s = S("win", null, "windows", null, { app: true, ...o });
    s.status.update = { ...s.status.update, newer: false, latest: "0.1.0-rc.5", state: "CURRENT", install_file: null, go_back: "0.1.0-rc.4", ...upd };
    return s;
  };
  inApp((posted) => {
    // Ready: offered even with no copy the app kept, and the caption says
    // what happens.
    const v = P.update(current({ told: {} }, { go_back_by_updater: true, go_back_drop: true }), actions());
    const back = button(v, /^Go back to 0\.1\.0-rc\.4$/);
    assert.ok(back && !isOff(back));
    assert.match(words(v), /The updater goes back to 0\.1\.0-rc\.4 within 15 minutes, and the app closes and opens again\./);
    assert.match(words(v), /Settings you changed since the update go back to how they were\./);
    back.click();
    assert.deepEqual(posted, ["update-rollback"]);
    // Not now: off, with when it opens.
    const waits = "Go back opens when the updater has finished checking 0.1.0-rc.5, by about 14:05 UTC on 24 November.";
    const w = P.update(current({ told: {} }, { go_back_by_updater: false, go_back_drop: true, go_back_blocked: waits }), actions());
    assert.ok(isOff(button(w, /^Go back to 0\.1\.0-rc\.4$/)));
    assert.ok(words(w).includes(waits));
    // Another reason Go back waits, not across a drop (a release before
    // automatic updates): only over the copy the app kept, as before.
    const first = "Turn on Settings › About › Install updates automatically first.";
    const o = P.update(current({ told: {} }, { go_back_blocked: first }), actions());
    assert.ok(!button(o, /^Go back to/), "no copy kept: no Go back");
    const kept = P.update(current({ told: { previous: "0.1.0-rc.4" } }, { go_back_blocked: first }), actions());
    assert.ok(isOff(button(kept, /^Go back to 0\.1\.0-rc\.4$/)) && words(kept).includes(first));
    // Asked: the app's line, until the updater has run since.
    const asked = "The updater goes back to 0.1.0-rc.4 at its next run, within 15 minutes.";
    const told = { asked_back: asked, asked_at: NOW - 60 };
    const a = P.update(current({ told }, { go_back_by_updater: true, go_back_drop: true, auto: { on: true, state: "IDLE", updater_ran_unix: NOW - 600 } }), actions());
    assert.ok(words(a).includes(asked));
    assert.ok(!button(a, /^Go back to/), "no second press while asked");
    // The updater ran since, and went back: its result shows here.
    const line = "You asked to go back, and this validator went back from 0.1.0-rc.5 to 0.1.0-rc.4.";
    const last = { outcome: "ROLLED_BACK", from: "0.1.0-rc.4", to: "0.1.0-rc.5", at_unix: NOW - 30, line, asked: true };
    const r = P.update(current({ told }, { go_back: null, auto: { on: true, state: "IDLE", updater_ran_unix: NOW - 30, last } }), actions());
    assert.ok(!words(r).includes(asked));
    assert.ok(words(r).includes(line), words(r));
  });
});

// docs/ui-words.md's budgets on the Update page across a version drop, with
// the longest lines Go back shows there (the node's steps by hand, the
// updater's, the caption when the updater takes it), counted by shots.mjs
// WORDS_OF's rules (budgets.mjs) with no browser: the main area, a word a
// run with a letter or a digit, a closed fold's words apart but its
// summary. The first screen needs layout and isn't measured here.
test("the Update page across a version drop keeps its word budgets, with Go back's longest lines", async () => {
  const B = await import("./budgets.mjs");
  const RX = /[^\s\u00a0]+/g;
  const isWord = (w) => /[\p{L}\p{N}]/u.test(w);
  const count = (t) => (String(t || "").match(RX) || []).filter(isWord).length;
  const wordsOf = (main) => {
    const n = { answer: 0, page: 0, folded: 0, data: 0 };
    const walk = (node, ctx) => {
      if (!node.tagName) {
        const k = count(node.data);
        if (ctx.shut) n.folded += k;
        else if (ctx.data) n.data += k;
        else { n.page += k; if (ctx.answer) n.answer += k; }
        return;
      }
      if (["NAV", "SCRIPT", "STYLE", "TITLE", "DESC"].includes(node.tagName) || node.hasAttribute("hidden")) return;
      const c = { ...ctx, data: ctx.data || node.getAttribute("data-words") === "data", answer: ctx.answer || node.hasAttribute("data-answer") };
      const closed = node.tagName === "DETAILS" && !node.hasAttribute("open");
      for (const k of node.childNodes) walk(k, closed && k.tagName !== "SUMMARY" ? { ...c, shut: true } : c);
    };
    walk(main, {});
    const h1 = main.querySelector("h1");
    const lede = main.querySelector("p.lede");
    const hows = main.querySelectorAll("details.how").map((d) => {
      const p = d.querySelector("p");
      const link = p && p.querySelector("a.howmore");
      return { summary: textOf(d.querySelector("summary")), words: count((p ? textOf(p) : "").replace(link ? textOf(link) : "", "")) };
    });
    return { ...n, headline: h1 ? count(textOf(h1)) : 0, lede: lede ? count(textOf(lede)) : 0, hows };
  };
  const page = (upd) => {
    const s = S("win", null, "windows", null, { app: true, told: {} });
    s.status.update = { ...s.status.update, current: "0.27.0", newer: false, latest: "0.27.0", state: "CURRENT", install_file: null, go_back: "0.1.0-rc.26", go_back_drop: true, ...upd };
    return P.update(s, actions());
  };
  const node = "Windows can't install 0.1.0-rc.26 over 0.27.0, which has a higher version number. To go back by hand, turn off Settings › About › Install updates automatically first, or they install 0.27.0 again. Then uninstall 0.27.0 as administrator and run 0.1.0-rc.26's Setup.exe from 6529.io/validator, or from the app's update\\previous folder if the app installed it.";
  const updater = "To go back, turn off Settings › About › Install updates automatically first, or they install 0.27.0 again. Then copy 0.1.0-rc.26's Setup.exe from %ProgramData%\\6529-validator-updater\\kept\\back as administrator (6529.io/validator has it too), uninstall 0.27.0, and run the copy.";
  inApp(() => {
    for (const [name, upd, line] of [
      ["the node's steps", { go_back_blocked: node }, node],
      ["the updater's steps", { go_back_blocked: updater }, updater],
      ["the updater takes it", { go_back_by_updater: true }, "Settings you changed since the update go back to how they were."],
    ]) {
      const v = page(upd);
      assert.ok(textOf(v.main).includes(line), name);
      const w = wordsOf(v.main);
      assert.deepEqual(B.budgetProblems("/update", 0, {}, w), [], `${name}: ${JSON.stringify(w)}`);
    }
  });
});
