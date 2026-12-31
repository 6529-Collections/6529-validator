// Automatic updates in the page (docs/releases-feed.md section 10;
// UpdateView.auto): Settings › About's switch, Today's line from the
// updater beside What's new, the Update page's line on what happens next,
// and the privacy words. A status without `auto` (a release before them,
// a development build) keeps the pages update.test.mjs checks.
// Athens (UTC+2 in November) shows a time in the holder's zone.
//
//   node --test crates/node-ui/tools/auto14.test.mjs

process.env.TZ = "Europe/Athens";

const { test } = await import("node:test");
const assert = (await import("node:assert/strict")).default;
const { readFileSync } = await import("node:fs");
const { dirname, join } = await import("node:path");
const { fileURLToPath } = await import("node:url");
const { installDom, textOf, all } = await import("./dom.mjs");
const { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } = await import("./fixtures.mjs");

const { store, win } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const N = await import("../assets/notes.js");
const E = await import("../assets/explain.js");

const ASSETS = join(dirname(fileURLToPath(import.meta.url)), "..", "assets");
const CSS = readFileSync(join(ASSETS, "app.css"), "utf8");
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const rust = (p) => readFileSync(join(ROOT, p), "utf8");
// A Rust string constant's text, its continuation lines joined.
const rustConst = (src, name) => {
  const m = new RegExp(`pub const ${name}: &str =\\s*"((?:[^"\\\\]|\\\\[\\s\\S])*)"`).exec(src);
  return m ? m[1].replace(/\\\r?\n\s*/g, "") : null;
};
// The Mac's own blocked line (crates/validator/src/updater/macos.rs
// blocked_line, for an app in Applications).
const MAC_BLOCKED = "This Mac account can't replace 6529 Validator in Applications, so updates don't install by themselves. Install each one from the Update page, with an administrator's name and password.";
const NO_UPDATER = P.NO_UPDATER;
// Windows' restart to finish installing 0.1.0-rc.15 (service_sm::auto::restart_wait).
const RW15 = "Restart Windows to finish installing 0.1.0-rc.15.";
const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;
const NOW = T * DAY + 14 * 3600 + 5 * 60;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const signedIn = (day) => rec(day, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 900 })], cert: cert(day, { final: true, acc: 5, signed: 5 }) });
const FILE = { name: "6529-Validator-0.1.0-rc.15.dmg", size: 55_200_000, sha256: "a".repeat(64) };

// The node's UpdateView with automatic updates: `auto` merged over "on,
// nothing to do", a newer release when `newer`.
function upd(auto, o = {}) {
  const base = {
    state: "CURRENT", check: true, url: "https://6529.io/validator/releases.json", current: "0.1.0-rc.14", listed: true, channel: "test",
    latest: "0.1.0-rc.14", newer: false, severity: null, reason: null, notes: null, notes_url: null, date: "2026-11-08", commit: null,
    download_url: "https://6529.io/validator", files: [], deadline_unix: null, deadline_reason: null, unsafe_reason: null,
    sequence: 20, source: "6529.io", received_unix: NOW - 3600, checked_unix: NOW - 240, attempted_unix: NOW - 240, next_check_unix: NOW + 2460, error: null,
    install: "mac", install_file: null, download: null, go_back: null, whats_new: null,
  };
  const newer = o.newer ? { state: "AVAILABLE", latest: "0.1.0-rc.15", newer: true, severity: "normal", notes: "Reads Ethereum's blocks after its next upgrade.", date: "2026-11-09", files: [FILE], install_file: FILE } : {};
  const a = auto === null ? null : { on: true, state: "IDLE", download_at: null, waiting_for: null, blocked: null, last: null, updater_ran_unix: NOW - 600, ...auto };
  return { ...base, ...newer, ...(o.u || {}), auto: a };
}
function S(auto, o = {}) {
  store.clear();
  L.setLocalTime(!!o.local);
  const st = status({ today: T, now: NOW, grantedFor: ACCOUNT, lastSigned: T, cycles: [signedIn(T), signedIn(T - 1)] });
  st.update_by_unix = V.FORK_HORIZON;
  st.update = upd(auto, o);
  const s = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })], setup: o.setup });
  if (o.readOnly) s.session.admin = false;
  return s;
}
const SETUP = { detected_mode: "home", reason: "", os: "macos", device: "Mac mini", headless: false, configurable: ["update_check", "update_auto"], settings: {} };
const LAST = {
  UPDATED: { outcome: "UPDATED", from: "0.1.0-rc.14", to: "0.1.0-rc.15", at_unix: NOW - 9 * 3600, line: "Updated to 0.1.0-rc.15." },
  ROLLED_BACK: { outcome: "ROLLED_BACK", from: "0.1.0-rc.14", to: "0.1.0-rc.15", at_unix: NOW - 9 * 3600, line: "0.1.0-rc.15 didn't run properly, so this validator went back to 0.1.0-rc.14." },
  FAILED: { outcome: "FAILED", from: "0.1.0-rc.14", to: "0.1.0-rc.15", at_unix: NOW - 9 * 3600, line: "0.1.0-rc.15 couldn't be installed: the installer's signature isn't 6529's. This validator still runs 0.1.0-rc.14, and installs the next release by itself." },
};
const tick = () => new Promise((r) => setImmediate(r));

// -------------------------------------------------------------- Settings › About
test("Settings: the switch shows only where this install updates by itself, with its words on and off", () => {
  const A = actions();
  const row = (s) => all(P.settings(s, A, "").main, "#update-auto")[0];
  assert.equal(row(S(null, { setup: SETUP })), undefined, "a build without automatic updates has no row");
  const on = row(S({}, { setup: SETUP }));
  assert.equal(textOf(on), `Install updates automatically ${P.AUTO_ON_WORDS}`);
  assert.equal(P.AUTO_ON_WORDS, "When 6529 releases an update, this validator installs it by itself, after the day's vote, and goes back to this release if the new one doesn't start.");
  const sw = all(on, "button")[0];
  assert.deepEqual([sw.getAttribute("role"), sw.getAttribute("aria-checked"), sw.getAttribute("aria-disabled"), sw.getAttribute("aria-label")], ["switch", "true", null, "Install updates automatically"]);
  const off = row(S({ on: false, state: "OFF" }, { setup: SETUP }));
  assert.equal(textOf(off), "Install updates automatically You install each update yourself, from the Update page.");
  assert.equal(all(off, "button")[0].getAttribute("aria-checked"), "false");
  // Right under the check's switch, in About.
  const about = all(P.settings(S({}, { setup: SETUP }), A, "").main, "#about")[0];
  const ids = all(about, "div").map((d) => d.id).filter(Boolean);
  assert.deepEqual(ids.slice(ids.indexOf("update-check"), ids.indexOf("update-check") + 2), ["update-check", "update-auto"]);
});

test("Settings: the switch sends configure with update_auto, in effect at once, as the check's does", async () => {
  const s = S({}, { setup: SETUP });
  const A = actions();
  const sw = all(all(P.settings(s, A, "").main, "#update-auto")[0], "button")[0];
  sw.click();
  assert.equal(s.updAutoPending, false, "the switch shows the change while it is sent");
  await tick();
  assert.deepEqual(A.calls[0], ["control", { command: "configure", update_auto: false }]);
  assert.equal(s.updAutoPending, null);
  assert.doesNotMatch(textOf(all(P.settings(s, A, "").main, "#update-auto")[0]), /restart/i);
  // A node that can't write it: the switch can't move.
  const ro = S({}, { setup: { ...SETUP, configurable: ["update_check"] } });
  assert.equal(all(all(P.settings(ro, A, "").main, "#update-auto")[0], "button")[0].getAttribute("aria-disabled"), "true");
});

test("Settings: with the check off the switch can go off but not on, and says why; blocked, the updater's line", () => {
  const A = actions();
  const sw = (s) => all(all(P.settings(s, A, "").main, "#update-auto")[0], "button")[0];
  // On, with the check off: it can still be turned off, and why nothing
  // installs takes the promise's place.
  const on = S({}, { setup: SETUP, u: { check: false } });
  const row = all(P.settings(on, A, "").main, "#update-auto")[0];
  assert.equal(sw(on).getAttribute("aria-disabled"), null);
  assert.equal(textOf(row), "Install updates automatically Updates can't install by themselves while Check for new releases is off.");
  assert.equal(all(row, "span.autonote").length, 0);
  // Off, with the check off: it can't go on, and says why under the words.
  const offRow = all(P.settings(S({ on: false, state: "OFF" }, { setup: SETUP, u: { check: false } }), A, "").main, "#update-auto")[0];
  assert.equal(all(offRow, "button")[0].getAttribute("aria-disabled"), "true");
  assert.equal(textOf(all(offRow, "span.autonote")[0]), "Updates can't install by themselves while Check for new releases is off.");
  // While the check's own switch is being turned off, the same.
  const pending = S({ on: false, state: "OFF" }, { setup: SETUP });
  pending.updCheckPending = false;
  assert.equal(sw(pending).getAttribute("aria-disabled"), "true");
  // Blocked: the Mac's own line in the promise's place, and it can go off.
  const b = all(P.settings(S({ state: "BLOCKED", blocked: MAC_BLOCKED }, { setup: SETUP }), A, "").main, "#update-auto")[0];
  assert.equal(textOf(b), `Install updates automatically ${MAC_BLOCKED}`);
  assert.doesNotMatch(textOf(b), /goes back to this release/);
  assert.equal(all(b, "button")[0].getAttribute("aria-disabled"), null, "the holder can still turn it off");
  // Off and blocked: the off words.
  assert.equal(textOf(all(P.settings(S({ on: false, state: "OFF", blocked: MAC_BLOCKED }, { setup: SETUP }), A, "").main, "#update-auto")[0]), "Install updates automatically You install each update yourself, from the Update page.");
  assert.match(CSS, /\.setrow span\.autonote \{/);
  // macos.rs says the same line.
  const mac = rust("crates/validator/src/updater/macos.rs").replace(/\\\r?\n\s*/g, "");
  assert.ok(mac.includes(MAC_BLOCKED), "the Mac's line, as macos.rs's test has it");
});

test("Settings › About: the promise and the Updates row say what is true with the switch on", () => {
  const A = actions();
  const on = textOf(all(P.settings(S({}, { setup: SETUP }), A, "").main, "#about")[0]);
  assert.match(on, /^About Only releases 6529 signed install by themselves\. Nobody else can change the program on your computer\./);
  assert.match(on, /Updates By themselves, after the day's vote/);
  assert.doesNotMatch(on, /You install every update yourself/);
  for (const s of [S({ on: false, state: "OFF" }, { setup: SETUP }), S({}, { setup: SETUP, u: { check: false } }), S(null, { setup: SETUP })]) {
    const t = textOf(all(P.settings(s, A, "").main, "#about")[0]);
    assert.match(t, /^About You install every update yourself\. Nobody else, 6529 included, can change the program on your computer\./);
    assert.match(t, /Updates Only when you install them/);
  }
});

// -------------------------------------------------------------- Today
test("Today: the updater's line, a quiet note when it updated, closed with auto_result_seen", async () => {
  const s = S({ last: LAST.UPDATED });
  const A = actions();
  const v = V.today(s, A);
  const card = all(v.main, "section.autolast")[0];
  assert.ok(card, "the strip");
  // Its Close is the quiet ✕, named in words for a screen reader.
  assert.equal(textOf(card), "Updated to 0.1.0-rc.15.");
  assert.ok(card.classList.contains("dashed") && !card.classList.contains("you"), "quiet");
  assert.equal(all(card, "svg.g.dim").length, 1);
  // A note, never an alert: the status Today shows is the day's.
  const plain = V.today(S({}), actions());
  assert.equal(v.top.status, plain.top.status);
  assert.equal(v.top.alerts, plain.top.alerts);
  const close = all(card, "button")[0];
  assert.equal(close.getAttribute("aria-label"), "Close the automatic update's note");
  assert.ok(close.classList.contains("xbtn") && !close.classList.contains("btn"), "a quiet ✕, not a button with words");
  close.click();
  assert.deepEqual(A.calls.find((c) => c[0] === "control"), ["control", { command: "auto_result_seen", at_unix: LAST.UPDATED.at_unix }]);
  assert.equal(all(V.today(s, A).main, "section.autolast").length, 0, "gone once closed");
  // A newer outcome shows again.
  s.status.update.auto.last = { ...LAST.UPDATED, at_unix: NOW - 60, line: "Updated to 0.1.0-rc.16." };
  assert.equal(textOf(N.autoLastCard(s, A)), "Updated to 0.1.0-rc.16.");
});

test("Today: a release that went back or didn't install looks like a warning, still not an alert", () => {
  for (const k of ["ROLLED_BACK", "FAILED"]) {
    const s = S({ last: LAST[k] });
    const v = V.today(s, actions());
    const card = all(v.main, "section.autolast")[0];
    assert.equal(textOf(card), LAST[k].line);
    assert.ok(card.classList.contains("you") && !card.classList.contains("dashed"), k);
    assert.equal(card.getAttribute("data-outcome"), k);
    assert.equal(all(card, "svg.g.you").length, 1, "the page's warning look");
    const plain = V.today(S({}), actions());
    assert.equal(v.top.status, plain.top.status, k);
    assert.equal(v.top.alerts, plain.top.alerts, k);
    assert.equal(all(v.main, "section.urgent").length, 0);
  }
  // Nothing to show: no strip; a node before automatic updates: none.
  assert.equal(N.autoLastCard(S({}), actions()), null);
  assert.equal(N.autoLastCard(S(null), actions()), null);
  assert.equal(N.autoLastCard({ status: { update: { auto: { on: true, state: "IDLE", last: { ...LAST.UPDATED, line: "" } } } } }, actions()), null);
});

test("Today: a page that can only look keeps the close in this browser", () => {
  const s = S({ last: LAST.ROLLED_BACK }, { readOnly: true });
  const A = actions();
  all(N.autoLastCard(s, A), "button")[0].click();
  assert.equal(A.calls.length, 0, "it asks the node nothing");
  assert.equal(store.getItem("validator.autolast"), String(LAST.ROLLED_BACK.at_unix));
  assert.equal(N.autoLastCard({ ...s, autoLastClosed: undefined }, A), null);
  // A page that can change things asks the node, whatever this browser kept.
  assert.ok(N.autoLastCard({ ...s, autoLastClosed: undefined, session: { ...s.session, admin: true } }, A));
});

test("Today: an update to What's new's own release says so in What's new, one Close for both", () => {
  const rel = { version: "0.1.0-rc.15", channel: "test", date: "2026-11-09", severity: null, reason: null, summary: "Installs updates by itself.", notes_url: null, full: "HELD", text: "# 6529 validator 0.1.0-rc.15\n\n- Installs updates by itself.\n", why: null };
  const s = S({ last: LAST.UPDATED }, { u: { current: "0.1.0-rc.15", latest: "0.1.0-rc.15", whats_new: { version: "0.1.0-rc.15", releases: ["0.1.0-rc.15"] } } });
  s.releases = { current: "0.1.0-rc.15", listed: true, channel: "test", sequence: 20, releases: [rel] };
  s.session.admin = true;
  const A = actions();
  const v = V.today(s, A);
  // One card: the updater's line is What's new's quiet line, the version once.
  assert.equal(all(v.main, "section.autolast").length, 0);
  const card = all(v.main, "section.whatsnew")[0];
  const kick = all(card, "p").find((p) => p.classList.contains("wnkick"));
  // the day it updated (9 hours before NOW), not the release's date (Mon 9 Nov)
  assert.equal(textOf(kick).replace(/\s*·\s*/g, " · "), `Updated to 0.1.0-rc.15 · ${L.localDate(LAST.UPDATED.at_unix)}`);
  assert.notEqual(L.localDate(LAST.UPDATED.at_unix), "Mon 9 Nov");
  assert.equal(textOf(card).split("0.1.0-rc.15").length - 1, 1, textOf(card));
  assert.equal(card.getAttribute("data-auto"), "UPDATED");
  const close = all(card, "button");
  assert.equal(close.length, 1, "one ✕");
  close[0].click();
  // Closing it marks both seen.
  assert.deepEqual(A.calls.filter((c) => c[0] === "control").map((c) => c[1]), [{ command: "whats_new_seen", version: "0.1.0-rc.15" }, { command: "auto_result_seen", at_unix: LAST.UPDATED.at_unix }]);
  const after = V.today(s, A);
  assert.equal(all(after.main, "section.autolast").length + all(after.main, "section.whatsnew").length, 0);
  // A page that can only look keeps both closes in this browser.
  const r = S({ last: LAST.UPDATED }, { readOnly: true, u: { current: "0.1.0-rc.15", latest: "0.1.0-rc.15", whats_new: { version: "0.1.0-rc.15", releases: ["0.1.0-rc.15"] } } });
  r.releases = s.releases;
  all(N.whatsNewCard(r, actions()), "button")[0].click();
  assert.equal(store.getItem("validator.whatsnew"), "0.1.0-rc.15");
  assert.equal(store.getItem("validator.autolast"), String(LAST.UPDATED.at_unix));
});

test("Today: a release that went back keeps its own line above What's new, the two grouped", () => {
  const s = S({ last: LAST.ROLLED_BACK }, { u: { current: "0.1.0-rc.14", latest: "0.1.0-rc.15", whats_new: { version: "0.1.0-rc.14", releases: ["0.1.0-rc.14"] } } });
  s.releases = { current: "0.1.0-rc.14", listed: true, channel: "test", sequence: 20, releases: [{ version: "0.1.0-rc.14", channel: "test", date: "2026-11-08", severity: null, reason: null, summary: "Joins over Tor faster.", notes_url: null, full: "NONE", text: null, why: null }] };
  const v = V.today(s, actions());
  const secs = all(v.main, "section").filter((x) => x.classList.contains("autolast") || x.classList.contains("whatsnew"));
  assert.deepEqual(secs.map((x) => x.classList.contains("autolast") ? "auto" : "whatsnew"), ["auto", "whatsnew"]);
  assert.ok(secs[0].classList.contains("you"), "the warning look");
  assert.equal(secs[0].parentNode, secs[1].parentNode);
  assert.equal(secs[0].parentNode.childNodes.indexOf(secs[1]) - secs[0].parentNode.childNodes.indexOf(secs[0]), 1, "next to each other");
  assert.match(CSS, /\.autolast \+ \.whatsnew \{ margin-top: 12px; \}/);
  assert.equal(textOf(all(secs[1], "p").find((p) => p.classList.contains("wnkick"))).replace(/\s*·\s*/g, " · "), "What's new in 0.1.0-rc.14 · Sun 8 Nov");
  // Closing one leaves the other.
  all(secs[0], "button")[0].click();
  const after = V.today(s, actions());
  assert.equal(all(after.main, "section.autolast").length, 0);
  assert.equal(all(after.main, "section.whatsnew").length, 1);
});

// -------------------------------------------------------------- the Update page
const nextLine = (s) => { const p = all(P.update(s, actions()).main, "p.autonext"); return p.length ? textOf(p[0]) : null; };

test("Update: what happens next, one line for each state, with Update now beside it", () => {
  const at = NOW + 2 * 3600 + 47 * 60;
  assert.equal(nextLine(S({ state: "WAITING", download_at: at }, { newer: true })), "This validator downloads 0.1.0-rc.15 by itself at about 16:52 UTC.");
  // In the holder's own time, as every time on the page.
  assert.equal(nextLine(S({ state: "WAITING", download_at: at }, { newer: true, local: true })), "This validator downloads 0.1.0-rc.15 by itself at about 18:52 your time (16:52 UTC).");
  // Another day: its weekday.
  assert.equal(nextLine(S({ state: "WAITING", download_at: (T + 1) * DAY + 3 * 3600 }, { newer: true })), "This validator downloads 0.1.0-rc.15 by itself at about Sun 03:00 UTC.");
  assert.equal(nextLine(S({ state: "DOWNLOADING" }, { newer: true })), "This validator is downloading 0.1.0-rc.15 by itself.");
  assert.equal(nextLine(S({ state: "READY" }, { newer: true })), "It installs once the day's vote is sent.");
  // The node's own sentences, shown as they come.
  assert.equal(nextLine(S({ state: "READY", waiting_for: P.VOTE_WAIT }, { newer: true })), "It installs once the day's vote is sent.");
  assert.equal(nextLine(S({ state: "READY", waiting_for: NO_UPDATER }, { newer: true })), NO_UPDATER);
  assert.equal(nextLine(S({ state: "READY", waiting_for: "It installs once this Mac's user logs in." }, { newer: true })), "It installs once this Mac's user logs in.");
  // INSTALLING: the headline says it, and no line repeats it.
  const installing = P.update(S({ state: "INSTALLING" }, { newer: true }), actions());
  assert.equal(nextLine(S({ state: "INSTALLING" }, { newer: true })), null);
  assert.equal(textOf(all(installing.main, "h1")[0]), "Installing 0.1.0-rc.15.");
  assert.match(words(installing), /Installing 0\.1\.0-rc\.15\. This validator installs it by itself, and then restarts on it\./);
  const b = all(P.update(S({ state: "BLOCKED", blocked: MAC_BLOCKED }, { newer: true }), actions()).main, "p.autonext")[0];
  assert.equal(textOf(b), MAC_BLOCKED);
  assert.equal(all(b, "svg.g.you").length, 1);
  // Update now stays, to install at once, and says what it adds.
  const v = P.update(S({ state: "WAITING", download_at: at }, { newer: true }), actions());
  const t = words(v);
  assert.match(t, /0\.1\.0-rc\.15 is available\. It's a test version too\. It keeps your key, your authorization and your history\. What's new/);
  assert.doesNotMatch(t, /Install it when it suits you|You choose when it installs/);
  assert.ok(t.indexOf("by itself at about") < t.indexOf("Update now"), "the line, then the button");
  assert.match(t, /Update now Downloads 55\.2 MB now, so you can install it at once\./);
  assert.match(t, /About updates This validator installs 6529's signed releases by itself, after the day's vote\. Nobody else can change the program on your computer\./);
  const A = actions();
  all(P.update(S({ state: "WAITING", download_at: at }, { newer: true }), A).main, "button").find((x) => textOf(x) === "Update now").click();
  assert.deepEqual(A.calls.find((c) => c[0] === "control"), ["control", { command: "download_update" }]);
  // Nothing newer: nothing to say.
  assert.equal(nextLine(S({})), null);
  assert.match(words(P.update(S({}), actions())), /About updates This validator installs 6529's signed releases by itself/);
});

test("Today: a way back the updater can't take by itself says the release it stays on, why, and what to do", () => {
  // service_sm::auto::no_back_line, its template from the Rust.
  const src = rust("crates/service-sm/src/auto.rs");
  const m = /pub fn no_back_line\(from: &str, to: &str\) -> String \{\s*format!\(\s*"((?:[^"\\]|\\[\s\S])*)"/.exec(src);
  const line = m[1].replace(/\\\r?\n\s*/g, "").replaceAll("{from}", "0.1.0-rc.14").replaceAll("{to}", "0.1.0-rc.15");
  assert.equal(line, "0.1.0-rc.15 didn't run properly, and this validator can't go back to 0.1.0-rc.14 by itself: releases came out between the two, and 0.1.0-rc.14 may not read the records 0.1.0-rc.15 keeps. This computer stays on 0.1.0-rc.15. Install the next release from 6529.io/validator once it's out.");
  const s = S({ last: { outcome: "FAILED", from: "0.1.0-rc.14", to: "0.1.0-rc.15", at_unix: NOW - 3600, line } });
  assert.equal(textOf(N.autoLastCard(s, actions())), line);
});

test("Update: on probation, which vote checks the release installed by itself, and about when, in the holder's time", () => {
  // The updater's AutoView.vote_check: the release that runs, and when its
  // first day's result is final (19:30 UTC the next day here).
  const check = (at, version = "0.1.0-rc.14") => ({ state: "IDLE", vote_check: { version, at_unix: at } });
  const at = (T + 1) * DAY + 19 * 3600 + 1800;
  assert.equal(nextLine(S(check(at))), "0.1.0-rc.14 is installed. This validator checks it through its first day's vote, about Sun 19:30 UTC.");
  assert.equal(nextLine(S(check(at), { local: true })), "0.1.0-rc.14 is installed. This validator checks it through its first day's vote, about Sun 21:30 your time (19:30 UTC).");
  // The probation's end, sooner, the same day.
  assert.equal(nextLine(S(check(NOW + 3600))), "0.1.0-rc.14 is installed. This validator checks it through its first day's vote, about 15:05 UTC.");
  // A release other than the one that runs (gone back by hand since the
  // updater's last run), or a newer one to install: not said.
  assert.equal(nextLine(S(check(at, "0.1.0-rc.15"))), null);
  assert.notEqual(nextLine(S({ state: "WAITING", vote_check: { version: "0.1.0-rc.14", at_unix: at } }, { newer: true })), nextLine(S(check(at))));
  // The words are the updater's (service_sm::auto::VOTE_CHECK).
  assert.equal(rustConst(rust("crates/service-sm/src/auto.rs"), "VOTE_CHECK"), P.VOTE_CHECK);
  assert.equal(P.VOTE_CHECK, "This validator checks it through its first day's vote, about ");
  // A newer release downloaded meanwhile waits for that check, in the
  // holder's time; the words are the updater's (INSTALL_WAIT).
  const held = { state: "READY", waiting_for: "x", vote_check: { version: "0.1.0-rc.14", at_unix: at } };
  assert.equal(nextLine(S(held, { newer: true })), "It installs once this validator has checked 0.1.0-rc.14 through its first day's vote, about Sun 19:30 UTC.");
  assert.equal(nextLine(S(held, { newer: true, local: true })), "It installs once this validator has checked 0.1.0-rc.14 through its first day's vote, about Sun 21:30 your time (19:30 UTC).");
  assert.equal(rustConst(rust("crates/service-sm/src/auto.rs"), "INSTALL_WAIT"), P.INSTALL_WAIT);
});

test("Update: off, a line pointing to Settings; with the check off, its own card says nothing installs", () => {
  const off = P.update(S({ on: false, state: "OFF" }, { newer: true }), actions());
  const line = all(off.main, "p.autonext")[0];
  assert.equal(line.textContent, "Automatic updates are off (Settings).");
  assert.equal(all(line, "a")[0].getAttribute("href"), "/settings#update-auto");
  const t = words(off);
  assert.match(t, /Install it when it suits you\./);
  assert.match(t, /Downloads 55\.2 MB\. You choose when it installs\./);
  assert.match(t, /About updates You install every update yourself\./);
  // Nothing newer: in the side card, under About updates.
  const idle = P.update(S({ on: false, state: "OFF" }), actions());
  const aside = all(idle.main, "aside")[0];
  assert.equal(all(aside, "p.autonext").length, 1);
  // The check off: no line of its own; the check's card says it.
  const nocheck = P.update(S({ state: "IDLE" }, { newer: true, u: { check: false } }), actions());
  assert.equal(all(nocheck.main, "p.autonext").length, 0);
  assert.match(words(nocheck), /The check of 6529\.io is off\. Other validators still pass new release lists on, so this page still hears of a new release\. Nothing installs by itself while it's off\. Check now asks 6529\.io once\./);
  assert.match(words(nocheck), /About updates You install every update yourself\./);
  // A build without automatic updates: Update as it was.
  const none = words(P.update(S(null, { newer: true }), actions()));
  assert.doesNotMatch(none, /by itself|Automatic updates|Nothing installs/);
  assert.match(none, /Downloads 55\.2 MB\. You choose when it installs\./);
});

test("Update: the node's reason as a phrase, a wait with no time, and a release the updater refused", () => {
  // INTERFACES' example reason, "After today's vote.", in a sentence.
  assert.equal(nextLine(S({ state: "READY", waiting_for: "After today's vote." }, { newer: true })), "It installs by itself after today's vote.");
  assert.equal(P.autoWaits(" "), "It installs once the day's vote is sent.");
  assert.equal(nextLine(S({ state: "WAITING" }, { newer: true })), "This validator downloads 0.1.0-rc.15 by itself within 30 minutes, or after the day's vote if the vote is near.");
  // Nothing scheduled for a newer release: why, from the updater's last
  // outcome, and Update now beside it.
  const idle = P.update(S({ state: "IDLE", last: LAST.ROLLED_BACK }, { newer: true }), actions());
  assert.equal(textOf(all(idle.main, "p.autonext")[0]), "This validator went back from 0.1.0-rc.15, so it doesn't install it by itself. The next release installs by itself once it's out.");
  assert.equal(nextLine(S({ state: "IDLE", last: LAST.FAILED }, { newer: true })), "0.1.0-rc.15 didn't install here, so this validator doesn't try it again by itself.");
  // With no outcome naming it (the holder went back from it by hand).
  assert.equal(nextLine(S({ state: "IDLE" }, { newer: true })), "0.1.0-rc.15 doesn't install by itself here. Update now installs it by hand.");
  assert.doesNotMatch(words(idle), /Install it when it suits you/);
  assert.match(words(idle), /Downloads 55\.2 MB\. You choose when it installs\./);
  assert.equal(V.autoNextStep(S({ state: "IDLE" }, { newer: true })), false);
  assert.equal(V.autoNextStep(S({ state: "WAITING" }, { newer: true })), true);
});

test("Blocked: no promise that updates install by themselves, anywhere", () => {
  const blocked = "This Mac's user can't replace apps in Applications. Ask an administrator, or install each update yourself.";
  const s = S({ state: "BLOCKED", blocked }, { newer: true, setup: SETUP });
  assert.equal(V.autoInstalls(s), false);
  const up = words(P.update(s, actions()));
  assert.match(up, /Install it when it suits you\./);
  // On, but blocked for now: neither "by themselves" nor "yourself".
  assert.match(up, /About updates Updates don't install by themselves now, for the reason this page gives\./);
  const about = textOf(all(P.settings(s, actions(), "").main, "#about")[0]);
  assert.match(about, /^About Updates don't install by themselves now\. The line under Install updates automatically says why\./);
  assert.match(about, /Updates By hand for now/);
  assert.doesNotMatch(`${up} ${about}`, /You install every update yourself|Only when you install them/);
  // Off: you install each one.
  const off = S({ on: false, state: "OFF" }, { newer: true, setup: SETUP });
  assert.match(textOf(all(P.settings(off, actions(), "").main, "#about")[0]), /^About You install every update yourself\./);
  assert.match(textOf(E.topic(s, actions(), "privacy").main), /Updates don't install by themselves on this computer now\./);
});

test("History's alert rows: a newer release and an unsafe one, with automatic updates on", () => {
  const alert = (code, message) => ({ id: code, level: "AL4", code, cycle_day: null, message, raised_unix: NOW - 600, acknowledged: false });
  const avail = alert("UPDATE_AVAILABLE", "Validator 0.1.0-rc.15 is available. Install it from 6529.io/validator when it suits you.");
  assert.equal(P.alertText(avail, S({ state: "WAITING", download_at: NOW + 3600 }, { newer: true })), "**0.1.0-rc.15 is available.** It installs by itself after the day's vote. Until then 0.1.0-rc.14 keeps signing.");
  // 0.31.1: once the update comes first (past the list's deadline, or the
  // chain stopped as this release is too old), no vote is waited for.
  for (const u of [{ deadline_unix: NOW - 60 }, { release_too_old: true }]) {
    assert.equal(P.alertText(avail, S({ state: "WAITING", download_at: NOW + 3600 }, { newer: true, u })), "**0.1.0-rc.15 is available.** It installs by itself. Until then 0.1.0-rc.14 keeps signing.", JSON.stringify(u));
  }
  assert.equal(P.alertText(avail, S({ on: false, state: "OFF" }, { newer: true })), "**0.1.0-rc.15 is available.** Install it when it suits you. Until then 0.1.0-rc.14 keeps signing.");
  // An unsafe release: a fixed one installs by itself, so no "Nothing
  // installs by itself"; the Update page's How? says the same.
  const u = { state: "URGENT", severity: "urgent", unsafe_reason: "It can stop counting after the chain switch." };
  const on = S({ state: "WAITING", download_at: NOW + 600 }, { newer: true, u });
  const unsafe = alert("UNSAFE_RELEASE", "0.1.0-rc.14 is listed as unsafe.");
  assert.doesNotMatch(P.alertText(unsafe, on), /Nothing installs/);
  assert.match(P.alertText(unsafe, S({ on: false, state: "OFF" }, { newer: true, u })), /Nothing installs by itself\.$/);
});

test("An AppImage needs a restart even after the validator has replaced the file", () => {
  const file = { ...FILE, name: "6529-Validator-0.1.0-rc.15-x86_64.AppImage" };
  const u = { install: "appimage", install_file: file, files: [file], state: "URGENT", severity: "urgent" };
  const waiting = S({ state: "WAITING" }, { setup: { ...SETUP, os: "linux", device: "Laptop" }, newer: true, u });
  const row = textOf(all(P.settings(waiting, actions(), "").main, "#update-auto")[0]);
  assert.match(row, /replaces the AppImage/);
  assert.doesNotMatch(row, /goes back/);
  assert.match(textOf(E.topic(waiting, actions(), "privacy").main), /stop the validator between votes and reopen the file/);
  assert.equal(V.urgentUpdate(waiting), true);
  assert.equal(V.autoHandles(waiting), false);
  const A = actions();
  const before = P.update(waiting, A);
  assert.match(words(before), /stop the validator between votes and reopen the AppImage/);
  assert.doesNotMatch(words(before), /install it at once|sudo apt/);
  all(before.main, "button").find((b) => textOf(b) === "Download now").click();
  assert.deepEqual(A.calls[0], ["control", { command: "download_update" }]);
  const download = { ...file, state: "DOWNLOADING", version: "0.1.0-rc.15", done_bytes: file.size / 2 };
  const during = P.update(S({ state: "DOWNLOADING" }, { newer: true, u: { ...u, download } }), actions());
  const progress = all(during.main, "div").find((el) => el.getAttribute("role") === "progressbar");
  assert.equal(progress.getAttribute("aria-valuenow"), "50");
  assert.equal(progress.getAttribute("aria-valuetext"), "28 MB of 55 MB");
  const waiting_for = "0.1.0-rc.15 is ready. Stop the validator when it is safe, then reopen this AppImage.";
  for (const on of [true, false]) {
    const changed = S({ state: "READY", on, waiting_for }, { newer: true, u: { ...u, check: on, install_file: null } });
    assert.equal(V.updateStep(changed), waiting_for);
    const after = words(P.update(changed, actions()));
    assert.ok(after.includes(waiting_for));
    assert.doesNotMatch(after, /Remove the download|Download now|Restart this computer/);
  }
  const off = S({ state: "OFF", on: false }, { newer: true, u });
  const manual = words(P.update(off, actions()));
  assert.match(manual, /Get it on 6529\.io/);
  assert.doesNotMatch(manual, /Download now|Update now|install it at once/);
  const warning = "Do not reopen this AppImage until 0.1.0-rc.15 has been replaced.";
  const blocked = "Check for updates and get the current release from the download page.";
  const withdrawn = S({ state: "BLOCKED", on: false, blocked }, { u: { install: "appimage", check: false, warning } });
  assert.equal(V.imageWarning(withdrawn).getAttribute("role"), "alert");
  assert.ok(textOf(V.imageWarning(withdrawn)).includes(warning));
  assert.equal(V.imageWarning(waiting), null);
  const stopped = words(P.update(withdrawn, actions()));
  assert.ok(stopped.includes(blocked));
  assert.ok(stopped.includes(warning));
  const replacement = S({ state: "WAITING" }, { newer: true, u: { ...u, latest: "0.1.0-rc.16", warning } });
  const next = words(P.update(replacement, actions()));
  assert.ok(next.includes(warning));
  assert.match(next, /Download now/);
  assert.doesNotMatch(next, /0\.1\.0-rc\.15 is ready/);
});

test("An AppImage warning stays visible but only alerts when it appears or changes", (t) => {
  const root = L.h("div");
  t.mock.method(document, "getElementById", (id) => root.querySelector(`#${id}`));
  const warning = "Do not reopen this AppImage until 0.1.0-rc.15 has been replaced.";
  // As in draw(), build the next page before replacing the current one.
  const draw = (message, onUpdate = false) => {
    const s = S({ state: "BLOCKED", on: false }, { u: { install: "appimage", check: false, warning: message } });
    const banner = onUpdate ? P.update(s, actions()).banner : V.imageWarning(s);
    L.clear(root);
    if (banner) root.appendChild(banner);
    return banner;
  };
  assert.equal(draw(warning).getAttribute("role"), "alert");
  for (const onUpdate of [false, true, true, false]) {
    const banner = draw(warning, onUpdate);
    assert.ok(textOf(banner).includes(warning));
    assert.equal(banner.getAttribute("role"), null);
    assert.equal(all(banner, "a").length, onUpdate ? 0 : 1);
  }
  const changed = warning.replace("rc.15", "rc.16");
  assert.equal(draw(changed, true).getAttribute("role"), "alert");
  assert.equal(draw(changed).getAttribute("role"), null);
  assert.equal(draw(null), null);
  assert.equal(draw(changed).getAttribute("role"), "alert");
});

test("Installing: nothing to press beside the updater; ready: the manual install says now", () => {
  const ready = { state: "READY", name: FILE.name, size: FILE.size, sha256: FILE.sha256, version: "0.1.0-rc.15", path: `/x/${FILE.name}`, started_unix: NOW - 60, finished_unix: NOW - 30, error: null, superseded: false };
  const inst = P.update(S({ state: "INSTALLING" }, { newer: true, u: { download: ready } }), actions());
  assert.equal(all(inst.main, "button").filter((b) => /Update now|Install|Remove|Get /.test(textOf(b))).length, 0, textOf(inst.main));
  assert.doesNotMatch(words(inst), /Open the 6529 Validator app|Get 0\.1\.0-rc\.15 on/);
  const browser = words(P.update(S({ state: "READY" }, { newer: true, u: { download: ready } }), actions()));
  assert.match(browser, /It installs once the day's vote is sent\. .*Open the 6529 Validator app on this computer to install it now\./);
  const deb = words(P.update(S({ state: "READY" }, { newer: true, u: { download: ready, install: "deb" } }), actions()));
  assert.match(deb, /To install it now, run this in a terminal:/);
  const image = (on) => words(P.update(S({ on, state: on ? "READY" : "OFF" }, { newer: true, u: { download: ready, install: "appimage" } }), actions()));
  assert.match(image(true), /Keep the validator running until it replaces the AppImage/);
  assert.match(image(false), /Turn on both update settings/);
  assert.doesNotMatch(image(true), /sudo apt|Open the 6529 Validator app/);
  // Off: as before.
  assert.match(words(P.update(S({ on: false, state: "OFF" }, { newer: true, u: { download: ready } }), actions())), /Open the 6529 Validator app on this computer to install it\./);
  // An unsafe release whose fix installs by itself: its headline, the
  // step taken for the holder, and the line under the notes.
  const fix = P.update(S({ state: "INSTALLING" }, { newer: true, u: { state: "URGENT", severity: "urgent", unsafe_reason: "It can stop counting after the chain switch.", download: ready } }), actions());
  assert.equal(textOf(all(fix.main, "h1")[0]), "0.1.0-rc.14 is listed as unsafe.");
  assert.match(words(fix), /0\.1\.0-rc\.14 is listed as unsafe\. This validator is installing 0\.1\.0-rc\.15 by itself now\. It can stop counting after the chain switch\./);
  assert.equal(textOf(all(fix.main, "p.autonext")[0]), "This validator is installing 0.1.0-rc.15 now, and then restarts on it.");
  assert.doesNotMatch(words(fix), /Install 0\.1\.0-rc\.15 now|Press Pause signing now/);
  // BLOCKED with no words of its own: the line still says it.
  assert.equal(nextLine(S({ state: "BLOCKED" }, { newer: true })), "This validator can't install updates by itself here.");
  // A reason without its full stop gets one.
  assert.equal(P.autoWaits("After today's vote"), "It installs by itself after today's vote.");
});

test("Go back with automatic updates off, to a release before them: the switch goes on first, in the node's words", () => {
  const BLOCKED = "Turn on Settings › About › Install updates automatically first. 0.1.0-rc.13 doesn't read that setting, so it wouldn't start.";
  const goBack = (auto, prev, blocked = null) => {
    const s = S(auto, { u: { go_back: prev, go_back_blocked: blocked, current: "0.1.0-rc.15", latest: "0.1.0-rc.15" } });
    s.appUpd = { previous: prev };
    s.session.app = true;
    return s;
  };
  // In the app's window (window.ipc), where Go back is offered.
  win.ipc = { postMessage() {} };
  const appTalks = (s) => all(P.update(s, actions()).main, "button").find((b) => /Go back/.test(textOf(b)));
  const s = goBack({ on: false, state: "OFF" }, "0.1.0-rc.13", BLOCKED);
  const b = appTalks(s);
  assert.ok(b, "Go back is offered");
  assert.equal(b.hasAttribute("disabled"), true);
  assert.ok(words(P.update(s, actions())).includes(BLOCKED));
  assert.equal(appTalks(goBack({}, "0.1.0-rc.13")).hasAttribute("disabled"), false, "on: nothing to turn on");
  assert.equal(appTalks(goBack({ on: false, state: "OFF" }, "0.1.0-rc.14")).hasAttribute("disabled"), false, "a release that reads it");
  delete win.ipc;
  // The node's words and the app's refusal are one rule (update.rs
  // go_back_blocked, app update.rs may_go_back).
  assert.match(rust("crates/validator/src/update.rs"), /"Turn on Settings › About › Install updates automatically first\. \{to\} doesn't read that setting, so it/);
  assert.match(rust("crates/app/src/update.rs"), /\["update"\]\["go_back_blocked"\]/);
});

test("The machine card is calm while the newer release installs by itself", () => {
  const lines = (s) => V.machineLines(s).filter((l) => /is available/.test(l[2]));
  assert.equal(lines(S({ state: "WAITING", download_at: NOW + 600 }, { newer: true }))[0][0], "calm");
  assert.equal(lines(S({ on: false, state: "OFF" }, { newer: true }))[0][0], "you");
});

test("Windows' restart: the one thing to do, on the page and in the line", () => {
  const restart = S({ state: "INSTALLING", waiting_for: RW15 }, { newer: true });
  const v = P.update(restart, actions());
  assert.equal(textOf(all(v.main, "h1")[0]), "Restart Windows to finish installing 0.1.0-rc.15.");
  assert.match(words(v), /Restart Windows to finish installing 0\.1\.0-rc\.15\. 0\.1\.0-rc\.15 is installed\. Until Windows restarts, 0\.1\.0-rc\.14 keeps running\./);
  assert.equal(all(v.main, "button").filter((b) => /Update now|Install|Remove/.test(textOf(b))).length, 0);
  // An unsafe release behind the restart: its headline, and the restart
  // in the lede, said once.
  const unsafe = P.update(S({ state: "INSTALLING", waiting_for: RW15 }, { newer: true, u: { state: "URGENT", severity: "urgent", unsafe_reason: "It can stop counting after the chain switch." } }), actions());
  assert.equal(all(unsafe.main, "p.autonext").length, 0);
  assert.match(words(unsafe), /Restart Windows to finish installing 0\.1\.0-rc\.15\. Until then this computer runs 0\.1\.0-rc\.14\. It can stop counting after the chain switch\./);
  // Turned off while Windows' restart is still to come: Windows finishes
  // it all the same.
  const offS = S({ on: false, state: "OFF", waiting_for: RW15 }, { newer: true, u: { download: { state: "READY", version: "0.1.0-rc.15", name: FILE.name, size: FILE.size, sha256: FILE.sha256, path: "/x.dmg", started_unix: NOW - 90, finished_unix: NOW - 5, error: null } } });
  offS.session.app = true;
  win.ipc = { postMessage() {} };
  const off = P.update(offS, actions());
  delete win.ipc;
  assert.equal(textOf(all(off.main, "h1")[0]), "0.1.0-rc.15 is installed.");
  assert.match(words(off), /Restart Windows to finish installing it\. Until then 0\.1\.0-rc\.14 keeps running\./);
  assert.equal(all(off.main, "button").filter((b) => /Install now|Update now/.test(textOf(b))).length, 0, "nothing to install");
  assert.doesNotMatch(words(off), /is ready to install/);
  // The restart is the step whatever the switch says: Today's, and it
  // needs you.
  assert.equal(V.holderStep(offS), "auto");
  assert.match(textOf(all(V.today(offS, actions()).main, "div.updateact")[0]), /^Restart Windows to finish installing 0\.1\.0-rc\.15\./);
  // A deadline, or an urgent release, the same step (never "Install it").
  const dueOff = S({ on: false, state: "OFF", waiting_for: RW15 }, { newer: true, u: { deadline_unix: (T + 5) * DAY } });
  assert.equal(V.updateStep(dueOff), "Restart Windows to finish installing 0.1.0-rc.15. Until then this computer runs 0.1.0-rc.14.");
  assert.doesNotMatch(textOf([V.today(dueOff, actions()).banner, V.today(dueOff, actions()).main].filter(Boolean)), /Install 0\.1\.0-rc\.15 before/);
  const urgentOff = S({ on: false, state: "OFF", waiting_for: RW15 }, { newer: true, u: { state: "URGENT", severity: "urgent" } });
  assert.equal(V.updateStep(urgentOff), "Restart Windows to finish installing 0.1.0-rc.15. Until then this computer runs 0.1.0-rc.14.");
  // Turned off while Windows waits to go back: it goes back all the same.
  const backOff = S({ on: false, state: "OFF", waiting_for: "Restart Windows to finish going back to 0.1.0-rc.14." }, { u: { current: "0.1.0-rc.15", latest: "0.1.0-rc.15" } });
  const bv = P.update(backOff, actions());
  assert.equal(textOf(all(bv.main, "h1")[0]), "0.1.0-rc.15 didn't run properly.");
  assert.match(words(bv), /Windows goes back to 0\.1\.0-rc\.14 at its next restart\./);
  assert.doesNotMatch(words(bv), /You're on the newest release|Automatic updates are off/);
});

test("Installed: the updater watches the release that now runs", () => {
  const v = P.update(S({ state: "INSTALLING" }, { u: { current: "0.1.0-rc.15", latest: "0.1.0-rc.15" } }), actions());
  assert.equal(textOf(all(all(v.main, "aside")[0], "p.autonext")[0]), "This validator checks that 0.1.0-rc.15 runs properly. The check takes up to 10 minutes.");
  assert.equal(textOf(all(v.main, "h1")[0]), "You're on the newest release.");
  // Going back: the updater's own sentence is the headline, and nothing
  // repeats it.
  const back = "Going back to 0.1.0-rc.14, because 0.1.0-rc.15 didn't run properly.";
  const g = P.update(S({ state: "INSTALLING", waiting_for: back }, { u: { current: "0.1.0-rc.15", latest: "0.1.0-rc.15" } }), actions());
  assert.equal(textOf(all(g.main, "h1")[0]), back);
  assert.match(words(g), /didn't run properly\. The check takes up to 10 minutes\. There is nothing to do\./);
  assert.equal(all(g.main, "p.autonext").length, 0);
});

test("The page's copies of the node's sentences are the node's", () => {
  assert.equal(rustConst(rust("crates/node-api/src/install.rs"), "VOTE_WAIT"), P.VOTE_WAIT);
  assert.equal(rustConst(rust("crates/service-sm/src/auto.rs"), "RESTART_WAIT"), P.RESTART_WAIT);
  assert.equal(rustConst(rust("crates/node-api/src/install.rs"), "NO_UPDATER"), P.NO_UPDATER);
});

test("The strip, Today and History: a release that installs by itself needs no step", () => {
  const urgent = { state: "URGENT", severity: "urgent", reason: "Fixes a crash when Tor restarts." };
  const waiting = S({ state: "WAITING", download_at: NOW + 600 }, { newer: true, u: urgent });
  assert.equal(V.updateStep(waiting), "This validator installs 0.1.0-rc.15 by itself, after the day's vote. Until then 0.1.0-rc.14 keeps signing.");
  assert.equal(V.updateStep(S({ state: "INSTALLING" }, { newer: true, u: urgent })), "This validator is installing 0.1.0-rc.15 by itself now.");
  assert.equal(V.updateStep(S({ state: "INSTALLING", waiting_for: RW15 }, { newer: true, u: urgent })), "Restart Windows to finish installing 0.1.0-rc.15. Until then this computer runs 0.1.0-rc.14.");
  assert.match(words(P.update(waiting, actions())), /0\.1\.0-rc\.15 is an urgent update\. Fixes a crash when Tor restarts\. This validator installs 0\.1\.0-rc\.15 by itself, after the day's vote\./);
  assert.doesNotMatch(textOf(V.updateBanner(waiting)), /Install 0\.1\.0-rc\.15|as soon as you can/);
  // Off: the step, as before.
  assert.match(V.updateStep(S({ on: false, state: "OFF" }, { newer: true, u: urgent })), /^Install it as soon as you can\./);
  // An unsafe release that can sign wrong: Pause first, even so.
  const wrong = { state: "URGENT", severity: "urgent", unsafe_reason: "It can sign a wrong result after a restart." };
  const s = S({ state: "WAITING", download_at: NOW + 600 }, { newer: true, u: wrong });
  assert.ok(V.signsWrong(s));
  assert.match(V.updateStep(s), /^Press Pause signing now/);
  // Paused already: the release installs by itself, with no duty to wait
  // for, and signing stays paused.
  s.status.signing_paused = true;
  assert.equal(V.updateStep(s), "This validator installs 0.1.0-rc.15 by itself once it's downloaded. Signing stays paused until you resume it.");
  // Downloaded and checked: within 15 minutes.
  const ready = S({ state: "READY", waiting_for: "It installs within 15 minutes." }, { newer: true, u: wrong });
  ready.status.signing_paused = true;
  assert.equal(V.updateStep(ready), "This validator installs 0.1.0-rc.15 by itself within 15 minutes. Signing stays paused until you resume it.");
  assert.doesNotMatch(textOf(V.today(s, actions()).main), /keeps signing|after the day's vote/);
});

test("Cancel and Remove the download say the release comes back by itself", () => {
  const dl = (state) => ({ state, name: FILE.name, size: FILE.size, sha256: FILE.sha256, version: "0.1.0-rc.15", path: state === "READY" ? `/x/${FILE.name}` : null, started_unix: NOW - 60, finished_unix: state === "READY" ? NOW - 30 : null, error: null, superseded: false });
  const line = (s) => { const p = all(P.update(s, actions()).main, "p.autoagain"); return p.length ? textOf(p[0]) : null; };
  assert.equal(line(S({ state: "DOWNLOADING" }, { newer: true, u: { download: dl("DOWNLOADING") } })), P.AUTO_AGAIN);
  assert.equal(line(S({ state: "READY" }, { newer: true, u: { download: dl("READY") } })), P.AUTO_AGAIN);
  assert.equal(line(S({ state: "READY" }, { newer: true, u: { download: dl("READY"), install: "deb" } })), P.AUTO_AGAIN);
  assert.equal(P.AUTO_AGAIN, "Automatic updates download it again by themselves later. To stop that, turn them off in Settings.");
  assert.equal(line(S({ on: false, state: "OFF" }, { newer: true, u: { download: dl("READY") } })), null);
});

test("Go back: automatic updates don't install the release left again", () => {
  win.ipc = { postMessage() {} };
  const s = S({}, { u: { go_back: "0.1.0-rc.14", current: "0.1.0-rc.15", latest: "0.1.0-rc.15" } });
  s.appUpd = { previous: "0.1.0-rc.14" };
  s.session.app = true;
  assert.match(words(P.update(s, actions())), /Installs 0\.1\.0-rc\.14 again, the way this update came\. It keeps your key, your authorization and your history\. Automatic updates don't install 0\.1\.0-rc\.15 again\./);
  delete win.ipc;
});

test("Every screen says the state Update says: restart, installing, the updater not running", () => {
  const alert = { id: "UPDATE_AVAILABLE", level: "AL4", code: "UPDATE_AVAILABLE", cycle_day: null, message: "Validator 0.1.0-rc.15 is available. Install it from 6529.io/validator when it suits you.", raised_unix: NOW - 600, acknowledged: false };
  const restart = S({ state: "INSTALLING", waiting_for: RW15 }, { newer: true });
  const installing = S({ state: "INSTALLING" }, { newer: true });
  const stalled = S({ state: "READY", waiting_for: P.NO_UPDATER }, { newer: true });
  // History.
  assert.equal(P.alertText(alert, restart), "**0.1.0-rc.15 is installed.** Restart Windows to finish installing it.");
  assert.equal(P.alertText(alert, installing), "**0.1.0-rc.15 is available.** It's installing by itself now. Until then 0.1.0-rc.14 keeps signing.");
  assert.equal(P.alertText(alert, stalled), "**0.1.0-rc.15 is available.** It hasn't installed by itself. Restart this computer, or install it from the Update page. Until then 0.1.0-rc.14 keeps signing.");
  // The updater not running: no promise anywhere that it installs by itself.
  assert.equal(V.autoNextStep(stalled), false);
  assert.equal(V.autoStalled(stalled), true);
  const urgent = { state: "URGENT", severity: "urgent", reason: "Fixes a crash when Tor restarts." };
  assert.equal(V.updateStep(S({ state: "READY", waiting_for: P.NO_UPDATER }, { newer: true, u: urgent })), "It hasn't installed by itself. Restart this computer, or install it from the Update page.");
  assert.equal(V.updateStep(S({ state: "READY", waiting_for: P.NO_UPDATER }, { newer: true, u: urgent }), true), "0.1.0-rc.15 hasn't installed by itself. Restart this computer, or install it from the Update page.");
  assert.match(textOf(V.updateBanner(S({ state: "READY", waiting_for: P.NO_UPDATER }, { newer: true, u: urgent }))), /hasn't installed by itself/);
  // Today and the machine's line: Windows' restart is a step, the action
  // slot's, and Today says it once.
  const today = V.today(restart, actions());
  assert.equal(V.holderStep(restart), "auto");
  assert.match(textOf(all(today.main, "div.updateact")[0]), /^Restart Windows to finish installing 0\.1\.0-rc\.15\. Until then this computer runs 0\.1\.0-rc\.14\. Update/);
  assert.equal(all(today.main, "p.todayupd").length, 0);
  assert.equal(today.top.status, "need");
  // The updater not running: the same, with the computer's restart.
  const st = V.today(stalled, actions());
  assert.equal(V.holderStep(stalled), "auto");
  assert.match(textOf(all(st.main, "div.updateact")[0]), /^0\.1\.0-rc\.15 hasn't installed by itself\. Restart this computer, or install it from the Update page\. Update/);
  const line = V.machineLines(restart).find((l) => /0\.1\.0-rc\.15/.test(l[2]));
  assert.equal(line[0], "you");
  assert.match(line[2], /Restart Windows to finish installing 0\.1\.0-rc\.15$/);
  assert.equal(V.machineLines(installing).find((l) => /0\.1\.0-rc\.15/.test(l[2]))[0], "calm");
  assert.equal(textOf(all(V.today(installing, actions()).main, "p.todayupd")[0]), "This validator is installing 0.1.0-rc.15 by itself now.");
});

test("While the updater installs, Update has no folds to install or check by hand", () => {
  const folds = (s) => all(P.update(s, actions()).main, "details").map((d) => d.getAttribute("data-key")).filter((k) => k === "installfold" || k === "checkfold");
  assert.deepEqual(folds(S({ state: "INSTALLING" }, { newer: true })), []);
  assert.deepEqual(folds(S({ state: "INSTALLING", waiting_for: RW15 }, { newer: true })), []);
  assert.deepEqual(folds(S({ state: "WAITING", download_at: NOW + 600 }, { newer: true })), ["installfold", "checkfold"]);
});

test("Why a newer release doesn't install stays on Update after Today's line is closed", () => {
  // AutoView.refused, for as long as the updater refuses it.
  const why = (refused, last = null) => nextLine(S({ state: "IDLE", refused, last }, { newer: true }));
  assert.equal(why({ version: "0.1.0-rc.15", why: "ROLLED_BACK" }), "This validator went back from 0.1.0-rc.15, so it doesn't install it by itself. The next release installs by itself once it's out.");
  assert.equal(why({ version: "0.1.0-rc.15", why: "FAILED" }), "0.1.0-rc.15 didn't install here, so this validator doesn't try it again by itself.");
  assert.equal(why({ version: "0.1.0-rc.15", why: "BY_HAND" }), "You went back from 0.1.0-rc.15, so it doesn't install by itself. Update now installs it by hand.");
  // refused wins over a last result about something else.
  assert.equal(why({ version: "0.1.0-rc.15", why: "BY_HAND" }, LAST.ROLLED_BACK), "You went back from 0.1.0-rc.15, so it doesn't install by itself. Update now installs it by hand.");
  // Another release refused: not this one's reason.
  assert.equal(why({ version: "0.1.0-rc.13", why: "FAILED" }), "0.1.0-rc.15 doesn't install by itself here. Update now installs it by hand.");
});

test("A deadline or an urgent update that installs by itself: no hand step, anywhere", () => {
  const due = { deadline_unix: (T + 5) * DAY, deadline_reason: "Older releases can't follow the chain switch." };
  const auto = S({ state: "WAITING", download_at: NOW + 600 }, { newer: true, u: due });
  const hand = S({ on: false, state: "OFF" }, { newer: true, u: due });
  const say = "This validator installs 0.1.0-rc.15 by itself, after the day's vote. Until then 0.1.0-rc.14 keeps signing.";
  // Today: no step, not counted as needing the holder; the strip says
  // what it does.
  assert.equal(V.deadlineNeeds(auto), false);
  assert.equal(V.holderStep(auto), null);
  assert.equal(V.deadline(auto).need, false);
  const t = V.today(auto, actions());
  assert.notEqual(t.top.status, "need");
  assert.match(textOf(t.banner), new RegExp(say.replace(/[.()]/g, "\\$&")));
  assert.doesNotMatch(textOf([t.banner, t.main]), /Install 0\.1\.0-rc\.15 before|Update before/);
  // By hand: as before.
  assert.equal(V.deadlineNeeds(hand), true);
  assert.equal(V.holderStep(hand), "due");
  assert.match(textOf(V.today(hand, actions()).banner), /Install 0\.1\.0-rc\.15 before/);
  // Update: no "Install it before".
  assert.doesNotMatch(words(P.update(auto, actions())), /Install it before/);
  assert.match(words(P.update(hand, actions())), /Install it before/);
  // History's deadline row.
  const alert = { id: "UPDATE_DEADLINE", level: "AL2", code: "UPDATE_DEADLINE", cycle_day: null, message: `Install 0.1.0-rc.15 before ${L.dayDate(T + 5)}.`, raised_unix: NOW - 600, acknowledged: false };
  assert.match(P.alertText(alert, auto), new RegExp(`^\\*\\*This validator installs 0\\.1\\.0-rc\\.15 by itself, after the day's vote\\.\\*\\* Until then 0\\.1\\.0-rc\\.14 keeps signing\\. Older releases`));
  assert.match(P.alertText(alert, hand), /^\*\*Install a newer release before/);
  // An urgent one: the strip's step is the same sentence.
  const urgent = S({ state: "WAITING", download_at: NOW + 600 }, { newer: true, u: { state: "URGENT", severity: "urgent", reason: "Fixes a crash." } });
  assert.equal(V.updateStep(urgent), say);
});

test("After a way back, nothing pushes the release that failed", () => {
  const refused = { version: "0.1.0-rc.15", why: "ROLLED_BACK" };
  const s = S({ state: "IDLE", refused }, { newer: true });
  const v = P.update(s, actions());
  assert.equal(textOf(all(v.main, "p.autonext")[0]), "This validator went back from 0.1.0-rc.15, so it doesn't install it by itself. The next release installs by itself once it's out.");
  const now = all(v.main, "button").find((b) => textOf(b) === "Update now");
  assert.ok(now.classList.contains("btn-ghost") && !now.classList.contains("btn-primary"), "secondary");
  const alert = { id: "UPDATE_AVAILABLE", level: "AL4", code: "UPDATE_AVAILABLE", cycle_day: null, message: "Validator 0.1.0-rc.15 is available. Install it from 6529.io/validator when it suits you.", raised_unix: NOW - 600, acknowledged: false };
  assert.equal(P.alertText(alert, s), "**0.1.0-rc.15 is available.** It didn't run properly here, so this validator waits for the next release. Until then 0.1.0-rc.14 keeps signing.");
  assert.equal(P.alertText(alert, S({ state: "IDLE", refused: { version: "0.1.0-rc.15", why: "FAILED" } }, { newer: true })), "**0.1.0-rc.15 is available.** It didn't install here, so it doesn't install by itself. Until then 0.1.0-rc.14 keeps signing.");
  // Nothing refused: Update now is the primary button.
  const free = all(P.update(S({ state: "IDLE" }, { newer: true }), actions()).main, "button").find((b) => textOf(b) === "Update now");
  assert.ok(free.classList.contains("btn-primary"));
  // No file for this computer in the list.
  assert.equal(nextLine(S({ state: "IDLE" }, { newer: true, u: { install_file: null } })), "6529's list has no file of 0.1.0-rc.15 for this computer, so it doesn't install by itself.");
});

test("Settings: turning automatic updates on where they're blocked says the block", async () => {
  // Off, the node says OFF and passes the updater's blocked line on.
  const s = S({ on: false, state: "OFF", blocked: MAC_BLOCKED }, { setup: SETUP });
  const A = actions();
  let said = null;
  A.control = async (c, flash) => { A.calls.push(["control", c]); said = flash; return {}; };
  all(all(P.settings(s, A, "").main, "#update-auto")[0], "button")[0].click();
  await tick();
  assert.equal(said, `Automatic updates are on. ${MAC_BLOCKED}`);
  // Nothing blocks it: just that.
  const free = S({ on: false, state: "OFF" }, { setup: SETUP });
  all(all(P.settings(free, A, "").main, "#update-auto")[0], "button")[0].click();
  await tick();
  assert.equal(said, "Automatic updates are on.");
});

// -------------------------------------------------------------- privacy
test("Help: what the update check sends and downloads, and what installs by itself, as this validator does it", () => {
  const help = (st) => textOf(E.topic(st, actions(), "privacy").main);
  const on = help(S({}));
  assert.match(on, /About once an hour the validator reads 6529's signed list of releases\. At home the check goes through Tor\. A data-center validator checks directly, so 6529\.io sees its address each hour, which is public anyway\. To install a release it downloads that release's file, which must match the list\./);
  assert.match(on, /Only releases 6529 signed install by themselves, after the day's TDH signing\. To choose each release yourself, turn off Settings › About › Install updates automatically ?\./);
  assert.match(on, /6529 can't pause, stop or sign for your validator\./);
  for (const off of [S({ on: false, state: "OFF" }), S(null)]) {
    const t = help(off);
    assert.match(t, /Updates don't install by themselves on this computer now\. You install each release from Update ?\./);
    assert.doesNotMatch(t, /Only releases 6529 signed install|Install updates automatically/);
  }
  assert.doesNotMatch(on, /installs nothing|never install|remote pause, stop or install/i);
  // Getting started says the same
  assert.match(textOf(E.topic(S({}), actions(), "start").main), /and 6529's signed updates install by themselves\./);
  assert.doesNotMatch(textOf(E.topic(S({ on: false, state: "OFF" }), actions(), "start").main), /install by themselves/);
});

// -------------------------------------------------------------- the updater busy with the release before
const GOING_BACK = "Going back to 0.1.0-rc.14, because 0.1.0-rc.15 didn't run properly.";
const CHECKING = "Checking that 0.1.0-rc.14 still runs, because 0.1.0-rc.15 couldn't be installed.";
const BACK_RESTART = "Restart Windows to finish going back to 0.1.0-rc.14.";
const WENT_BACK = "This validator went back from 0.1.0-rc.15, so it doesn't install it by itself. The next release installs by itself once it's out.";
const AVAILABLE = { id: "UPDATE_AVAILABLE", level: "AL4", code: "UPDATE_AVAILABLE", cycle_day: null, message: "Validator 0.1.0-rc.15 is available. Install it from 6529.io/validator when it suits you.", raised_unix: NOW - 600, acknowledged: false };
const installingIt = /Installing 0\.1\.0-rc\.15|installing 0\.1\.0-rc\.15|installs it by itself, and then restarts/;
const re = (t) => new RegExp(t.replace(/[.()?*+]/g, "\\$&"));

test("While the release before is checked, nothing says the one it left is installing", () => {
  for (const [w, why] of [[GOING_BACK, "ROLLED_BACK"], [CHECKING, "FAILED"]]) {
    const s = S({ state: "INSTALLING", waiting_for: w, refused: { version: "0.1.0-rc.15", why } }, { newer: true });
    const v = P.update(s, actions());
    assert.equal(textOf(all(v.main, "h1")[0]), w);
    assert.doesNotMatch(words(v), installingIt);
    assert.equal(V.autoNextStep(s), false);
    const t = V.today(s, actions());
    assert.doesNotMatch(textOf([t.banner, t.main].filter(Boolean)), installingIt);
    assert.doesNotMatch(P.alertText(AVAILABLE, s), installingIt);
    // An unsafe release under it: its lede doesn't say the fix installs.
    const unsafe = S({ state: "INSTALLING", waiting_for: w, refused: { version: "0.1.0-rc.15", why } }, { newer: true, u: { unsafe_reason: "It stops reading Ethereum's blocks." } });
    assert.doesNotMatch(words(P.update(unsafe, actions())), installingIt);
  }
  // Going back, before the release is refused: History gives the
  // updater's sentence.
  const rolling = S({ state: "INSTALLING", waiting_for: GOING_BACK }, { newer: true });
  assert.equal(P.alertText(AVAILABLE, rolling), `**0.1.0-rc.15 is available.** ${GOING_BACK}`);
  assert.equal(V.autoNextStep(rolling), false);
});

test("An urgent or deadline release the updater went back from: one answer on every screen", () => {
  const refused = { version: "0.1.0-rc.15", why: "ROLLED_BACK" };
  const urgent = S({ state: "IDLE", refused }, { newer: true, u: { state: "URGENT", severity: "urgent", reason: "Fixes a crash." } });
  assert.equal(V.autoWentBack(urgent), true);
  assert.equal(V.updateStep(urgent), WENT_BACK);
  assert.equal(V.updateStep(urgent, true), WENT_BACK);
  const u = words(P.update(urgent, actions()));
  assert.doesNotMatch(u, /Install it as soon as you can|There is nothing to do|Install it before/);
  assert.equal(u.split(WENT_BACK).length - 1, 1, "said once on Update");
  // No step: a note. No red strip, nothing that needs you on Today.
  assert.equal(V.urgentQuiet(urgent), true);
  assert.equal(V.updateBanner(urgent), null);
  assert.equal(V.holderStep(urgent), null);
  const tu = V.today(urgent, actions());
  assert.notEqual(tu.top.status, "need");
  assert.equal(textOf(all(tu.main, "p.todayupd")[0]), "This validator went back from 0.1.0-rc.15, so it doesn't install it by itself.");
  assert.doesNotMatch(textOf(tu.main), /Install 0\.1\.0-rc\.15|as soon as you can/);
  const ua = { id: "UPDATE_URGENT", level: "AL4", code: "UPDATE_URGENT", cycle_day: null, message: "0.1.0-rc.15 is an urgent update.", raised_unix: NOW - 600, acknowledged: false };
  assert.match(P.alertText(ua, urgent), re(WENT_BACK));
  // Listed unsafe, or past its date: the strip and the step come back.
  assert.ok(V.updateBanner(S({ state: "IDLE", refused }, { newer: true, u: { state: "URGENT", severity: "urgent", deadline_unix: NOW - 60 } })));
  assert.equal(V.urgentQuiet(S({ state: "IDLE", refused }, { newer: true, u: { state: "URGENT", severity: "urgent", unsafe_reason: "It stops reading blocks." } })), false);
  // A deadline: no step, not counted, the strip says why.
  const due = { deadline_unix: (T + 5) * DAY, deadline_reason: "Older releases can't follow the chain switch." };
  const dl = S({ state: "IDLE", refused }, { newer: true, u: due });
  assert.equal(V.deadlineNeeds(dl), false);
  assert.equal(V.holderStep(dl), null);
  assert.equal(V.deadline(dl).need, false);
  const t = V.today(dl, actions());
  assert.match(textOf(t.banner), /This validator went back from 0\.1\.0-rc\.15/);
  assert.doesNotMatch(textOf([t.banner, t.main]), /Install 0\.1\.0-rc\.15 before|Update before/);
  const d = words(P.update(dl, actions()));
  assert.doesNotMatch(d, /Install it before|There is nothing to do/);
  assert.match(d, re(WENT_BACK));
  const alert = { id: "UPDATE_DEADLINE", level: "AL2", code: "UPDATE_DEADLINE", cycle_day: null, message: `Install 0.1.0-rc.15 before ${L.dayDate(T + 5)}.`, raised_unix: NOW - 600, acknowledged: false };
  assert.match(P.alertText(alert, dl), /^\*\*This validator went back from 0\.1\.0-rc\.15, so it doesn't install it by itself\.\*\*/);
  // Its deadline passed, so this release no longer signs: the step is to
  // install it, by hand, and the line under the notes says so.
  const passed = S({ state: "IDLE", refused }, { newer: true, u: { deadline_unix: NOW - 60 } });
  assert.equal(V.autoWentBack(passed), false);
  assert.equal(nextLine(passed), "This validator went back from 0.1.0-rc.15, so it doesn't install it by itself. Update now installs it by hand.");
  assert.equal(V.holderStep(passed), "due");
  // 6529 lists another file of it: the updater tries that one, so it
  // installs by itself again.
  const again = S({ state: "WAITING", download_at: NOW + 600, refused }, { newer: true, u: { state: "URGENT", severity: "urgent" } });
  assert.equal(V.autoWentBack(again), false);
  assert.equal(V.autoNextStep(again), true);
});

test("Windows going back at its restart: a step on Today until the release before is back", () => {
  const on15 = { current: "0.1.0-rc.15", latest: "0.1.0-rc.15" };
  const s = S({ state: "INSTALLING", waiting_for: BACK_RESTART, refused: { version: "0.1.0-rc.15", why: "ROLLED_BACK" } }, { u: on15 });
  assert.equal(V.autoRestart(s), true);
  assert.equal(V.holderStep(s), "auto");
  const today = V.today(s, actions());
  assert.match(textOf(all(today.main, "div.updateact")[0]), /^0\.1\.0-rc\.15 didn't run properly\. Restart Windows to finish going back to 0\.1\.0-rc\.14\. Update/);
  const v = P.update(s, actions());
  assert.equal(textOf(all(v.main, "h1")[0]), BACK_RESTART);
  assert.match(words(v), /0\.1\.0-rc\.15 didn't run properly\. Until Windows restarts, 0\.1\.0-rc\.15 keeps running\./);
  assert.doesNotMatch(words(v), /You're on the newest release/);
  // Turned off: the updater says OFF, and nothing asks for the restart.
  assert.equal(V.holderStep(S({ on: false, state: "OFF" }, { u: on15 })), null);
  // auto.rs's words.
  const src = rust("crates/service-sm/src/auto.rs");
  assert.equal(rustConst(src, "BACK_RESTART_WAIT"), V.BACK_RESTART);
  assert.match(src, /format!\("Going back to \{from\}, because \{to\} didn't run properly\."\)/);
  assert.match(src, /format!\("Checking that \{from\} still runs, because \{to\} couldn't be installed\."\)/);
});

test("A blocked Mac: Install now says the download opens in Finder", () => {
  const ready = { state: "READY", version: "0.1.0-rc.15", name: FILE.name, size: FILE.size, sha256: FILE.sha256, path: "/Users/you/x.dmg", started_unix: NOW - 90, finished_unix: NOW - 5, error: null };
  const inApp = (s) => { s.session.app = true; return s; };
  win.ipc = { postMessage: () => {} };
  try {
    const t = words(P.update(inApp(S({ state: "BLOCKED", blocked: MAC_BLOCKED }, { newer: true, u: { download: ready } })), actions()));
    assert.match(t, /The download opens in Finder\. Choose 6529 Validator › Quit for an update, then drag the app over 6529 Validator where it is now\./);
    assert.doesNotMatch(t, /The app reopens on the new version/);
    assert.match(words(P.update(inApp(S({ state: "READY", waiting_for: P.VOTE_WAIT }, { newer: true, u: { download: ready } })), actions())), /The app reopens on the new version/);
  } finally {
    delete win.ipc;
  }
  // The app's own menu item.
  assert.match(rust("crates/app/src/main.rs"), /MenuItem::new\("Quit for an update"/);
});

// -------------------------------------------------------------- round 7: one answer while the updater is busy
const BUSY = `${GOING_BACK} The check takes up to 10 minutes.`;
const ghostUpdate = (node) => all(node, "a").find((a) => /Update/.test(textOf(a)));

test("While the release before is checked, an urgent or deadline release has no install step anywhere", () => {
  const busy = { state: "INSTALLING", waiting_for: GOING_BACK };
  const urgent = S(busy, { newer: true, u: { state: "URGENT", severity: "urgent", reason: "Fixes a crash." } });
  const v = P.update(urgent, actions());
  assert.equal(textOf(all(v.main, "h1")[0]), GOING_BACK);
  assert.match(words(v), /The check takes up to 10 minutes\. There is nothing to do\./);
  assert.equal(V.updateStep(urgent), BUSY);
  assert.equal(V.updateStep(urgent, true), BUSY);
  // No step: a note. No red strip; Today gives the sentence, and nothing
  // needs you.
  assert.equal(V.updateBanner(urgent), null);
  assert.equal(V.holderStep(urgent), null);
  const t = V.today(urgent, actions());
  assert.notEqual(t.top.status, "need");
  assert.equal(textOf(all(t.main, "p.todayupd")[0]), GOING_BACK);
  assert.doesNotMatch(textOf([t.banner, t.main].filter(Boolean)), /as soon as you can|Install 0\.1\.0-rc\.15/);
  // A deadline: no step, not counted, the strip gives the sentence.
  const due = S(busy, { newer: true, u: { deadline_unix: (T + 5) * DAY, deadline_reason: "Older releases can't follow the chain switch." } });
  assert.equal(V.deadlineNeeds(due), false);
  assert.equal(V.holderStep(due), null);
  const td = V.today(due, actions());
  assert.match(textOf(td.banner), re(GOING_BACK));
  assert.doesNotMatch(textOf([td.banner, td.main]), /Install 0\.1\.0-rc\.15 before|Update before/);
  const alert = { id: "UPDATE_DEADLINE", level: "AL4", code: "UPDATE_DEADLINE", cycle_day: null, message: `Install 0.1.0-rc.15 before ${L.dayDate(T + 5)}.`, raised_unix: NOW - 600, acknowledged: false };
  assert.match(P.alertText(alert, due), /^\*\*Going back to 0\.1\.0-rc\.14, because 0\.1\.0-rc\.15 didn't run properly\.\*\* The check takes up to 10 minutes\./);
});

test("Today gives the updater's sentence for the release it goes back from", () => {
  const s = S({ state: "INSTALLING", waiting_for: GOING_BACK }, { newer: true });
  const t = V.today(s, actions());
  assert.equal(textOf(all(t.main, "p.todayupd")[0]), GOING_BACK);
  assert.doesNotMatch(textOf(t.main), /is available\. See what's new/);
  const line = V.machineLines(s).find((l) => /Going back/.test(l[2]));
  assert.equal(line[0], "calm");
  assert.match(line[2], /· Going back to 0\.1\.0-rc\.14, because 0\.1\.0-rc\.15 didn't run properly$/);
});

test("Windows going back with a newer release out: the machine line names the way back, never an install", () => {
  const s = S({ state: "INSTALLING", waiting_for: BACK_RESTART }, { newer: true, u: { current: "0.1.0-rc.15", latest: "0.1.0-rc.16" } });
  assert.equal(V.holderStep(s), "auto");
  const line = V.machineLines(s).find((l) => /Restart Windows/.test(l[2]));
  assert.equal(line[0], "you");
  assert.match(line[2], /· Restart Windows to finish going back to 0\.1\.0-rc\.14$/);
  assert.doesNotMatch(textOf(V.today(s, actions()).main), /finish installing/);
});

test("An urgent release with no step: the strip only once this release no longer signs, its Update secondary", () => {
  // Busy with the release before after its date: the strip, with no
  // install step, and a secondary Update.
  const s = S({ state: "INSTALLING", waiting_for: GOING_BACK }, { newer: true, u: { state: "URGENT", severity: "urgent", deadline_unix: NOW - 60 } });
  assert.equal(V.urgentQuiet(s), false);
  assert.ok(ghostUpdate(V.updateBanner(s)).className.includes("btn-ghost"));
  assert.ok(ghostUpdate(all(V.today(s, actions()).main, "div.updateact")[0]).className.includes("btn-ghost"));
  // One to install by hand keeps the primary button.
  const hand = S({ on: false, state: "OFF" }, { newer: true, u: { state: "URGENT", severity: "urgent" } });
  assert.ok(ghostUpdate(V.updateBanner(hand)).className.includes("btn-primary"));
});

test("Cancel's line: the longest wait before the download starts again, from autodl.rs", () => {
  const src = rust("crates/validator/src/autodl.rs");
  const hold = rust("crates/node-api/src/install.rs");
  const secs = (re, text) => { const m = re.exec(text); return m ? m[1].split("*").reduce((x, n) => x * Number(n.replace(/_/g, "").trim()), 1) : null; };
  const retry = secs(/pub const RETRY: u64 = ([\d_ *]+);/, src);
  const held = secs(/pub const RESTART_SOON_SECS: u64 = ([\d_ *]+);/, hold) + secs(/pub const VOTE_DAY_SECS: u64 = ([\d_ *]+);/, hold);
  // A retry 1 to 2 hours later, or the release's own random time within
  // 30 minutes of the list, either one moved past the hold around the
  // vote: no time is promised.
  assert.ok(retry > 0 && held > 0);
  assert.match(rust("crates/validator/src/autodl.rs"), /pub const WAIT_MAX: u64 = 30 \* 60;/);
  assert.doesNotMatch(P.AUTO_AGAIN, /within|hours/);
});

test("The page gives each restart in tools/auto-restart.json as Today's step that needs you, in validator status's words", () => {
  const { cases } = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), "auto-restart.json"), "utf8"));
  assert.equal(cases.length, 5);
  for (const c of cases) {
    const s = S(c.auto, { newer: c.newer, u: { current: c.current, latest: c.latest } });
    assert.equal(V.holderStep(s), "auto", c.name);
    const t = V.today(s, actions());
    assert.equal(t.top.status, "need", c.name);
    assert.equal(textOf(all(all(t.main, "div.updateact")[0], "p")[0]), c.step, c.name);
  }
});

test("An urgent release that installs by itself, with no restart waiting, is a note; Windows' restart brings the step back", () => {
  const say = "This validator installs 0.1.0-rc.15 by itself, after the day's vote. Until then 0.1.0-rc.14 keeps signing.";
  const urgent = { state: "URGENT", severity: "urgent", reason: "Fixes a crash." };
  const s = S({ state: "WAITING", download_at: NOW + 600 }, { newer: true, u: urgent });
  assert.equal(V.urgentQuiet(s), true);
  assert.equal(V.updateBanner(s), null);
  assert.equal(V.holderStep(s), null);
  const t = V.today(s, actions());
  assert.notEqual(t.top.status, "need");
  assert.equal(textOf(all(t.main, "p.todayupd")[0]), say);
  // Installed, Windows' restart to come: the red strip and the step.
  const r = S({ state: "INSTALLING", waiting_for: RW15 }, { newer: true, u: urgent });
  assert.equal(V.urgentQuiet(r), false);
  assert.match(textOf(V.updateBanner(r)), /Restart Windows to finish installing 0\.1\.0-rc\.15\./);
  assert.equal(V.holderStep(r), "urgent");
  // Past this release's date: the strip again.
  assert.ok(V.updateBanner(S({ state: "WAITING", download_at: NOW + 600 }, { newer: true, u: { ...urgent, deadline_unix: NOW - 60 } })));
  // An unsafe release whose fix is installed, Windows' restart to come:
  // the Update page says so, never that it is installing.
  const u = words(P.update(S({ state: "INSTALLING", waiting_for: RW15 }, { newer: true, u: { state: "URGENT", severity: "urgent", unsafe_reason: "It stops reading blocks after the switch." } }), actions()));
  assert.match(u, /Restart Windows to finish installing 0\.1\.0-rc\.15\. Until then this computer runs 0\.1\.0-rc\.14\. It stops reading blocks after the switch\./);
  assert.doesNotMatch(u, /is installing 0\.1\.0-rc\.15 by itself now/);
});

test("Installs by itself past this release's date, or beside an unsafe release: Update now is the faster way", () => {
  // Past the list's date: Today's step says Update now; it keeps signing,
  // as no code stops it there (rc.25 review).
  const past = S({ state: "WAITING", download_at: NOW + 600 }, { newer: true, u: { deadline_unix: NOW - 60 } });
  assert.equal(V.holderStep(past), "due");
  // 0.31.1: past the date the update comes first, so no "after the day's
  // vote"; it keeps signing until it is in.
  assert.equal(V.updateStep(past), "This validator installs 0.1.0-rc.15 by itself. Until then 0.1.0-rc.14 keeps signing. Update now from the Update page.");
  assert.equal(V.autoSays(past), "This validator installs 0.1.0-rc.15 by itself. Until then 0.1.0-rc.14 keeps signing. Update now from the Update page.");
  // The chain stopped as this release is too old: the same, before any date.
  const old = S({ state: "WAITING", download_at: NOW + 600 }, { newer: true, u: { release_too_old: true } });
  assert.equal(V.autoSays(old), "This validator installs 0.1.0-rc.15 by itself. Until then 0.1.0-rc.14 keeps signing.");
  assert.ok(V.updateComesFirst(old) && V.updateComesFirst(past));
  // Before either: after the day's vote, as ever.
  const before = S({ state: "WAITING", download_at: NOW + 600 }, { newer: true });
  assert.ok(!V.updateComesFirst(before));
  assert.equal(V.autoSays(before), "This validator installs 0.1.0-rc.15 by itself, after the day's vote. Until then 0.1.0-rc.14 keeps signing.");
  assert.match(textOf(all(V.today(past, actions()).main, "div.updateact")[0]), /keeps signing\. Update now from the Update page\./);
  // Past the horizon, which stops them: no daily signatures (it still
  // votes until the block that applies that day).
  const gone = S({ state: "WAITING", download_at: NOW + 600 }, { newer: true });
  gone.status.update_by_unix = NOW - 60;
  assert.equal(V.updateStep(gone), "This validator installs 0.1.0-rc.15 by itself. Until then 0.1.0-rc.14 makes no daily signatures. Update now from the Update page.");
  // Unsafe for another reason than signing wrong: the same last sentence.
  const unsafe = S({ state: "WAITING", download_at: NOW + 600 }, { newer: true, u: { state: "URGENT", severity: "urgent", unsafe_reason: "It stops reading blocks after the switch." } });
  assert.match(V.updateStep(unsafe), /keeps signing\. Update now from the Update page\.$/);
});

test("A release that signs wrong, its fix installing or waiting for Windows' restart: pause, then what's left", () => {
  const wrong = { state: "URGENT", severity: "urgent", unsafe_reason: "It can sign a wrong result after a restart." };
  assert.equal(V.updateStep(S({ state: "INSTALLING", waiting_for: RW15 }, { newer: true, u: wrong })), "Press Pause signing now, then restart Windows to finish installing 0.1.0-rc.15. Until then this computer runs 0.1.0-rc.14.");
  assert.equal(V.updateStep(S({ state: "INSTALLING" }, { newer: true, u: wrong })), "Press Pause signing now. This validator is installing 0.1.0-rc.15 by itself.");
  // A newer release listed meanwhile: the restart names the one installed.
  const s = S({ state: "INSTALLING", waiting_for: RW15 }, { newer: true, u: { latest: "0.1.0-rc.16" } });
  assert.match(textOf(all(V.today(s, actions()).main, "div.updateact")[0]), /^Restart Windows to finish installing 0\.1\.0-rc\.15\./);
  // Once 0.1.0-rc.15 runs, nothing asks for the restart.
  assert.equal(V.autoRestart(S({ state: "INSTALLING", waiting_for: RW15 }, { newer: true, u: { current: "0.1.0-rc.15", latest: "0.1.0-rc.16" } })), false);
});

test("After the restart, with a newer release listed: the check of the one installed, never the newer one installing", () => {
  const s = S({ state: "INSTALLING", waiting_for: "Checking that 0.1.0-rc.15 runs properly." }, { newer: true, u: { current: "0.1.0-rc.15", latest: "0.1.0-rc.16" } });
  const v = P.update(s, actions());
  assert.equal(textOf(all(v.main, "h1")[0]), "Checking that 0.1.0-rc.15 runs properly.");
  assert.match(words(v), /The check takes up to 10 minutes\. There is nothing to do\./);
  assert.doesNotMatch(words(v) + textOf(V.today(s, actions()).main), /Installing 0\.1\.0-rc\.16|installing 0\.1\.0-rc\.16/);
  assert.equal(V.autoNextStep(s), false);
});

test("The Mac's Finder caption only for the two lines where Install now opens Finder", () => {
  const ready = { state: "READY", version: "0.1.0-rc.15", name: FILE.name, size: FILE.size, sha256: FILE.sha256, path: "/x.dmg", started_unix: NOW - 90, finished_unix: NOW - 5, error: null };
  const page = (blocked) => {
    const s = S({ state: "BLOCKED", blocked }, { newer: true, u: { download: ready } });
    s.session.app = true;
    win.ipc = { postMessage() {} };
    try { return words(P.update(s, actions())); } finally { delete win.ipc; }
  };
  assert.match(page(MAC_BLOCKED), /The download opens in Finder\./);
  assert.match(page("6529 Validator is on a different disk from this Mac account's home folder, so updates don't install by themselves. Install each one from the Update page."), /The download opens in Finder\./);
  assert.doesNotMatch(page("This computer's disk is full, so updates can't install by themselves. Free some space. The updater tries again within an hour."), /The download opens in Finder/);
  // The lines' starts are the updater's.
  const mac = rust("crates/validator/src/updater/macos.rs");
  assert.match(mac, /"This Mac account can't replace \{APP\} in \{name\}/);
  assert.match(mac, /"\{APP\} is on a different disk from this Mac account's home folder/);
});

test("Past this release's date while it installs now, or while the updater checks the release before: no step", () => {
  const past = { deadline_unix: NOW - 60 };
  const installing = S({ state: "INSTALLING" }, { newer: true, u: past });
  assert.equal(V.holderStep(installing), null);
  assert.notEqual(V.today(installing, actions()).top.status, "need");
  const busy = S({ state: "INSTALLING", waiting_for: GOING_BACK }, { newer: true, u: past });
  assert.equal(V.holderStep(busy), null);
  assert.doesNotMatch(textOf([V.today(busy, actions()).banner, V.today(busy, actions()).main].filter(Boolean)), /once you install 0\.1\.0-rc\.15/);
});

test("Round 13: the restart names its release; Go back to a release before automatic updates; paused; urgent past its date installing", () => {
  // rc.16 listed during rc.15's restart wait: History names rc.15.
  const s = S({ state: "INSTALLING", waiting_for: RW15 }, { newer: true, u: { latest: "0.1.0-rc.16" } });
  const avail = { id: "UPDATE_AVAILABLE", level: "AL4", code: "UPDATE_AVAILABLE", cycle_day: null, message: "Validator 0.1.0-rc.16 is available. Install it from 6529.io/validator when it suits you.", raised_unix: NOW - 600, acknowledged: false };
  assert.match(P.alertText(avail, s), /0\.1\.0-rc\.15 is installed\.\*\* Restart Windows to finish installing it\./);
  // Go back to a release before automatic updates: by hand from then on.
  const g = S({}, { u: { go_back: "0.1.0-rc.13", current: "0.1.0-rc.14", latest: "0.1.0-rc.14" } });
  g.appUpd = { previous: "0.1.0-rc.13" };
  g.session.app = true;
  win.ipc = { postMessage() {} };
  const w = words(P.update(g, actions()));
  delete win.ipc;
  assert.match(w, /0\.1\.0-rc\.13 came before automatic updates: once it runs, you install each update yourself\./);
  assert.doesNotMatch(w, /Automatic updates don't install/);
  // Paused: History says within 15 minutes.
  const p = S({ state: "READY", waiting_for: "It installs within 15 minutes." }, { newer: true });
  p.status.signing_paused = true;
  assert.match(P.alertText({ ...avail, message: "Validator 0.1.0-rc.15 is available. Install it from 6529.io/validator when it suits you." }, p), /It installs by itself within 15 minutes\./);
  // Urgent, past its date, installing now: a note.
  const u = S({ state: "INSTALLING" }, { newer: true, u: { state: "URGENT", severity: "urgent", deadline_unix: NOW - 60 } });
  assert.equal(V.urgentQuiet(u), true);
  assert.equal(V.updateBanner(u), null);
});

test("Round 14: the check off with Windows' restart to come; a newest release listed unsafe", () => {
  // The check of 6529.io off, the switch on, Windows' restart to come: the
  // restart, never "Install it when it suits you".
  const s = S({ state: "OFF", waiting_for: RW15 }, { newer: true, u: { check: false } });
  const v = P.update(s, actions());
  assert.equal(textOf(all(v.main, "h1")[0]), "0.1.0-rc.15 is installed.");
  assert.doesNotMatch(words(v), /when it suits you/);
  assert.equal(V.holderStep(s), "auto");
  // The newest release listed unsafe: the list's words, not "no file".
  const u = S({ state: "IDLE" }, { newer: true, u: { install_file: null, latest_unsafe: "it stops signing after a restart" } });
  const uv = P.update(u, actions());
  assert.equal(textOf(all(uv.main, "h1")[0]), "0.1.0-rc.15 is listed as unsafe.");
  assert.match(words(uv), /It stops signing after a restart\. It isn't installed, by itself or from this page\./);
  assert.equal(nextLine(u), null, "said once, in the headline");
  assert.equal(all(uv.main, "a").filter((a) => /^Get /.test(textOf(a))).length, 0, "no Get button");
  assert.doesNotMatch(words(uv), /is available|when it suits you/);
  const avail = { id: "UPDATE_AVAILABLE", level: "AL4", code: "UPDATE_AVAILABLE", cycle_day: null, message: "Validator 0.1.0-rc.15 is available. Install it from 6529.io/validator when it suits you.", raised_unix: NOW - 600, acknowledged: false };
  assert.equal(P.alertText(avail, u), "**0.1.0-rc.15 is listed as unsafe.** It stops signing after a restart. It isn't installed.");
});

test("Round 15: paused, History keeps no 'keeps signing'; past the date, paused, the step stays", () => {
  const avail = { id: "UPDATE_AVAILABLE", level: "AL4", code: "UPDATE_AVAILABLE", cycle_day: null, message: "Validator 0.1.0-rc.15 is available. Install it from 6529.io/validator when it suits you.", raised_unix: NOW - 600, acknowledged: false };
  const p = S({ state: "WAITING", download_at: NOW + 600 }, { newer: true });
  p.status.signing_paused = true;
  const t = P.alertText(avail, p);
  assert.match(t, /Signing stays paused until you resume it\.$/);
  assert.doesNotMatch(t, /keeps signing/);
  const past = S({ state: "WAITING", download_at: NOW + 600 }, { newer: true, u: { deadline_unix: NOW - 60 } });
  past.status.signing_paused = true;
  assert.match(V.updateStep(past), /Signing stays paused until you resume it\. Update now from the Update page\.$/);
});

test("REINSTALLED: the release that runs was installed again by hand; one by hand starts updates again", () => {
  const s = S({ state: "IDLE", refused: { version: "0.1.0-rc.15", why: "REINSTALLED" } }, { newer: true });
  assert.equal(nextLine(s), "6529 Validator was installed again by hand here, so 0.1.0-rc.15 doesn't install by itself. Update now installs it, and then updates install by themselves again.");
  const avail = { id: "UPDATE_AVAILABLE", level: "AL4", code: "UPDATE_AVAILABLE", cycle_day: null, message: "Validator 0.1.0-rc.15 is available. Install it from 6529.io/validator when it suits you.", raised_unix: NOW - 600, acknowledged: false };
  assert.match(P.alertText(avail, s), /6529 Validator was installed again by hand here, so it doesn't install by itself\. Update now installs it\./);
});

test("A newest release listed unsafe, with a deadline or urgent: nothing to install anywhere", () => {
  const unsafe = { install_file: null, latest_unsafe: "it stops signing after a restart" };
  const due = S({ on: false, state: "OFF" }, { newer: true, u: { ...unsafe, deadline_unix: (T + 5) * DAY } });
  assert.equal(V.deadlineNeeds(due), false);
  assert.equal(V.deadline(due).need, false);
  assert.equal(V.holderStep(due), null);
  const t = V.today(due, actions());
  assert.doesNotMatch(textOf([t.banner, t.main].filter(Boolean)), /Install 0\.1\.0-rc\.15/);
  const urgent = S({ on: false, state: "OFF" }, { newer: true, u: { ...unsafe, state: "URGENT", severity: "urgent" } });
  assert.equal(V.urgentUpdate(urgent), false);
  assert.equal(V.updateBanner(urgent), null);
  // Restarted, the updater's own time: no "The check takes up to 10 minutes".
  const w = "Windows has restarted, and 0.1.0-rc.14 still runs. The updater looks at it within 5 minutes.";
  const r = S({ state: "INSTALLING", waiting_for: w }, { newer: true });
  assert.doesNotMatch(words(P.update(r, actions())), /The check takes up to 10 minutes/);
});

test("Round 17: the running release and the newest both listed unsafe; past the date with an unsafe newest; the restarted line in History", () => {
  // Both unsafe, signing wrong: pause until a fixed release is out.
  const both = S({ on: false, state: "OFF" }, { newer: true, u: { install_file: null, latest_unsafe: "it stops signing", unsafe_reason: "It can sign a wrong result after a restart." } });
  assert.equal(V.updateStep(both), "Pause signing until a fixed release is out.");
  assert.doesNotMatch(V.updateStep(both, true), /install 0\.1\.0-rc\.15/i);
  // Unsafe for another reason: no install of the unsafe newest.
  const other = S({ on: false, state: "OFF" }, { newer: true, u: { install_file: null, latest_unsafe: "it stops signing", unsafe_reason: "It stops reading blocks." } });
  assert.doesNotMatch(V.updateStep(other), /0\.1\.0-rc\.15/);
  // Past the build's date with an unsafe newest: the card says nothing of
  // the date (rc.25: only the node's alert says it, and it has
  // nothing to name here) and names nothing to install.
  const past = S({ on: false, state: "OFF" }, { newer: true, u: { install_file: null, latest_unsafe: "it stops signing" } });
  past.status.update_by_unix = NOW - 60;
  const lines = V.machineLines(past).map((l) => l[2] || "").join(" | ");
  assert.doesNotMatch(lines, /signs nothing|can't read Ethereum|Install 0\.1\.0-rc\.15/, lines);
  // The restarted line in History's deadline row: its own time only.
  const w = "Windows has restarted, and 0.1.0-rc.14 still runs. The updater looks at it within 5 minutes.";
  const r = S({ state: "INSTALLING", waiting_for: w }, { newer: true, u: { deadline_unix: (T + 5) * DAY } });
  const alert = { id: "UPDATE_DEADLINE", level: "AL4", code: "UPDATE_DEADLINE", cycle_day: null, message: `Install 0.1.0-rc.15 before ${L.dayDate(T + 5)}.`, raised_unix: NOW - 600, acknowledged: false };
  assert.doesNotMatch(P.alertText(alert, r), /The check takes up to 10 minutes/);
});
