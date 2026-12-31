// The release check in the page (StatusSnapshot.update; node/src/updates.rs):
// the Update page in every state, the red strip, the top bar's notice, the
// Settings switch, and the deadline said once (tools/fixtures.mjs,
// tools/dom.mjs).
//
//   node --test crates/node-ui/tools/update.test.mjs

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

const APP = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "assets", "app.js"), "utf8");
const CSS = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "assets", "app.css"), "utf8");
const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;
const NOW = T * DAY + 19 * 3600 + 35 * 60;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const signedIn = (day) => rec(day, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 900 })], cert: cert(day, { final: true, acc: 5, signed: 5 }) });
const HEX = (n) => String(n).repeat(64).slice(0, 64);
const FILES = ["6529-Validator-0.1.1-x64.msi", "6529-Validator-0.1.1-x86_64.AppImage", "6529-Validator-0.1.1.dmg", "6529-validator_0.1.1_amd64.deb", "6529-validator_0.1.1_arm64.deb", "release.json",
  "validator-0.1.1-aarch64-apple-darwin.tar.gz", "validator-0.1.1-aarch64-unknown-linux-gnu.tar.gz", "validator-0.1.1-x86_64-apple-darwin.tar.gz", "validator-0.1.1-x86_64-pc-windows-msvc.zip", "validator-0.1.1-x86_64-unknown-linux-gnu.tar.gz"]
  .map((name, i) => ({ name, size: 18_000_000 + i * 1_000_000, sha256: HEX((i % 9) + 1).replace(/^./, "a") }));

// The node's UpdateView in a state: current (the default), available,
// urgent, unsafe, failed or off.
function upd(kind = "current", o = {}) {
  const base = {
    state: "CURRENT", check: true, url: "https://6529.io/validator/releases.json", current: "0.1.0-rc.5", listed: true, channel: "test",
    latest: "0.1.0-rc.5", newer: false, severity: null, reason: null, notes: null, notes_url: null, date: "2026-10-31", commit: null,
    download_url: "https://6529.io/validator", files: [], deadline_unix: null, deadline_reason: null, unsafe_reason: null,
    sequence: 14, source: "6529.io", received_unix: NOW - 5 * 3600, checked_unix: NOW - 4 * 60 - 12, attempted_unix: NOW - 4 * 60 - 12, next_check_unix: NOW + 41 * 60, error: null,
  };
  const newer = { latest: "0.1.1", newer: true, severity: "normal", notes: "Reads Ethereum's blocks after its next upgrade.\nA new install fetches the history faster.", notes_url: "https://6529.io/validator/releases/0.1.1", date: "2026-11-12", files: FILES, sequence: 15 };
  const k = {
    current: {},
    available: { state: "AVAILABLE", ...newer },
    urgent: { state: "URGENT", ...newer, severity: "urgent", reason: "Fixes a crash when Tor restarts while a vote is being sent." },
    unsafe: { state: "URGENT", ...newer, severity: "urgent", reason: "Fixes a vote sent for the wrong day.", unsafe_reason: "It can send a vote for the wrong day after a restart near midnight UTC." },
    failed: { state: "UNKNOWN", current: "0.1.0", listed: false, latest: null, date: null, sequence: null, source: null, received_unix: null, checked_unix: null, attempted_unix: NOW - 400, error: "the release list could not be reached (connection timed out)" },
    off: { check: false, source: "peers", checked_unix: null, attempted_unix: null, next_check_unix: null },
  }[kind];
  return { ...base, ...k, ...o };
}
function S(kind, o = {}) {
  store.clear();
  const st = status({ today: T, now: NOW, grantedFor: ACCOUNT, lastSigned: T, cycles: [signedIn(T), signedIn(T - 1)], alerts: o.alerts || [] });
  st.update_by_unix = o.horizon !== undefined ? o.horizon : V.FORK_HORIZON;
  st.update = kind === null ? undefined : upd(kind, o.u);
  if (o.devnet) { st.network.kind = "devnet"; st.update_by_unix = null; }
  return state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })], setup: o.setup, alerts: o.listAlerts || null });
}
const alert = (code, level, message) => ({ id: code, level, code, cycle_day: null, message, raised_unix: NOW - 1800, acknowledged: false });

// -------------------------------------------------------------- the Update page, state by state
// A tester's list held while Tor couldn't reach 6529.io named a release
// replaced since; its download got 404. The page says a newer release is
// out, asks to check again, and links the download page: never a broken
// update.
test("a download 6529.io no longer offers: a newer release is out, check again", () => {
  const u = { install: "mac", install_file: FILES[2], download: { state: "FAILED", version: "0.1.1", name: FILES[2].name, size: FILES[2].size, sha256: FILES[2].sha256, path: null, started_unix: NOW - 60, finished_unix: NOW - 30, error: "6529.io no longer offers this release's files, so a newer release is out", superseded: true } };
  const s = S("available", { u });
  const A = actions();
  const v = P.update(s, A);
  const t = words(v);
  assert.match(t, /Check again A newer release than 0\.1\.1 is out\. 6529\.io\/validator offers only the newest release's files\. Check again to see it, or get it from 6529\.io\/validator\./);
  assert.ok(!/Not downloaded|Try again|broken|failed/i.test(t), t);
  const get = all(v.main, "a").find((a) => /Get the newest on 6529\.io\/validator/.test(textOf(a)));
  assert.equal(get.getAttribute("href"), "https://6529.io/validator");
  all(v.main, "button").find((b) => textOf(b) === "Check again").click();
  assert.deepEqual(A.calls.find((c) => c[0] === "control"), ["control", { command: "check_updates" }]);
  // Any other failure still offers Try again, with its reason.
  const other = S("available", { u: { ...u, download: { ...u.download, error: "it took longer than 45 minutes", superseded: false } } });
  assert.match(words(P.update(other, actions())), /Try again Not downloaded: it took longer than 45 minutes\./);
});

// The full notes of every release since this one, before Install (rc.13,
// GET /api/v1/releases): the validator's own marks, newest first, in
// Today's What's new look (notes.js whatsNewNotes): the newest in full, the
// earlier ones folded, no box of its own to scroll.
test("available: the full notes of each newer release, newest first, before the download", () => {
  const rel = (version, o = {}) => ({ version, channel: "test", date: "2026-11-12", severity: null, reason: null, summary: `The summary of ${version}.`, notes_url: `https://6529.io/validator/releases/${version}`, full: "HELD", text: `# 6529 validator ${version}\n\n## Fixed\n\n- Something in ${version}.\n`, why: null, newer: true, ...o });
  const s = S("available");
  // Before the read: the list's summary, as before.
  let t = words(P.update(s, actions()));
  assert.match(t, /What's new in 0\.1\.1 · Thu 12 Nov Reads Ethereum's blocks after its next upgrade\. A new install fetches the history faster\. Full release notes on 6529\.io Get 0\.1\.1/);
  s.releases = { current: "0.1.0-rc.5", listed: true, channel: "test", sequence: 15, releases: [rel("0.1.1"), rel("0.1.0-rc.6", { full: "FAILED", text: null, why: "6529.io doesn't offer them" }), rel("0.1.0-rc.5", { newer: false })] };
  const v = P.update(s, actions());
  t = words(v);
  assert.match(t, /What's new in 0\.1\.1 · Thu 12 Nov The summary of 0\.1\.1\. Fixed Something in 0\.1\.1\. Full release notes on 6529\.io Earlier releases 0\.1\.0-rc\.6 ?· Thu 12 Nov The summary of 0\.1\.0-rc\.6\. Couldn't get the full notes: 6529\.io doesn't offer them\./);
  assert.ok(!t.includes("Something in 0.1.0-rc.5"), "this release's notes aren't new");
  // No box of its own to scroll; the earlier release folded, kept open across redraws by its key.
  assert.equal(all(v.main, "div").filter((x) => x.getAttribute("role") === "region" || x.classList.contains("relscroll")).length, 0);
  const fold = all(v.main, "details").find((x) => x.getAttribute("data-key") === "update-earlier");
  assert.ok(fold && !fold.hasAttribute("open"), "folded");
  assert.equal(textOf(all(fold, "summary")[0]), "Earlier releases");
  assert.deepEqual(all(v.main, "h2").map(textOf).slice(0, 1), ["The summary of 0.1.1."]);
  // The notes come before the download, and nothing of them is a download.
  assert.ok(t.indexOf("Something in 0.1.1") < t.indexOf("Get 0.1.1 on 6529.io"), t);
  // One release only: its notes, without a second 6529.io link.
  s.releases = { ...s.releases, releases: [rel("0.1.1", { full: "WAITING", text: null }), rel("0.1.0-rc.5", { newer: false })] };
  const one = P.update(s, actions());
  t = words(one);
  assert.match(t, /What's new in 0\.1\.1 · Thu 12 Nov The summary of 0\.1\.1\. The full notes come with the next check for new releases\./);
  assert.equal(all(one.main, "details").filter((d) => d.classList.contains("wnearlier")).length, 0, "nothing earlier to fold");
  assert.equal(all(one.main, "a").filter((a) => a.getAttribute("href") === "https://6529.io/validator/releases/0.1.1").length, 1);
});

test("available: the release by its version, its notes and date, the download in a new tab", () => {
  const v = P.update(S("available"), actions());
  const t = words(v);
  assert.equal(textOf(all(v.main, "h1")[0]), "0.1.1 is available.");
  // language round 6: a lede of 20 words
  assert.match(t, /0\.1\.1 is available\. It's a test version too\. It keeps your key, your authorization and your history\. Install it when it suits you\./);
  // how to install it and check it, as closed folds (language round 6)
  assert.equal(all(v.main, "details.foldcard").length, 2);
  assert.ok(all(v.main, "details.foldcard").some((d) => /^Check the download \(needs Terminal\)/.test(textOf(all(d, "summary")[0]))));
  // the date once, on the release's card, beside its version
  assert.equal((t.match(/Thu 12 Nov/g) || []).length, 1);
  assert.match(t, /What's new in 0\.1\.1 · Thu 12 Nov/);
  // a release with its tag never breaks at the hyphen
  assert.ok(all(v.main, "span.nw").some((x) => textOf(x) === "0.1.0-rc.5"));
  assert.match(t, /What's new in 0\.1\.1/);
  // the notes: the first line the headline, the rest under it
  assert.deepEqual(all(v.main, "h2").map(textOf).filter((x) => /Ethereum/.test(x)), ["Reads Ethereum's blocks after its next upgrade."]);
  assert.match(t, /Reads Ethereum's blocks after its next upgrade\. A new install fetches the history faster\./);
  // the download: 6529.io/validator, a new tab, no opener, no referrer
  // language round 4: the button says it opens the page, not a file
  const dl = all(v.main, "a.btn-primary").find((a) => /Get 0\.1\.1 on 6529\.io\/validator/.test(textOf(a)));
  assert.equal(dl.getAttribute("href"), "https://6529.io/validator");
  assert.equal(dl.getAttribute("target"), "_blank");
  assert.equal(dl.getAttribute("rel"), "noopener noreferrer");
  assert.equal(dl.getAttribute("data-nav"), null, "an external link is never routed in the page");
  assert.match(t, /Get 0\.1\.1 on 6529\.io\/validator Opens in a new tab\./);
  const notes = all(v.main, "a").find((a) => /Full release notes on 6529\.io/.test(textOf(a)));
  assert.equal(notes.getAttribute("rel"), "noopener noreferrer");
  assert.equal(notes.getAttribute("href"), "https://6529.io/validator/releases/0.1.1");
  // the promise and the system's own way, kept
  assert.match(t, /You install every update yourself\. Nobody else, 6529 included, can change the program on your computer\./);
  assert.match(t, /Open the download and drag the app to Applications/);
  // checked, and Check now
  assert.match(t, /Checked 4 minutes ago/);
  assert.ok(all(v.main, "button").some((b) => textOf(b) === "Check now"));
  // one primary action
  assert.equal(all(v.main, ".btn-primary").length, 1);
  // language round 4: the name Settings gives it
  assert.equal(v.top.crumb, "Updates");
  assert.equal(v.title, "Updates");
});

test("available: each file's SHA-256 to check a download, this system's file first, copyable, in groups", () => {
  const v = P.update(S("available"), actions());
  const lists = all(v.main, "ul.files");
  // a Mac: the app first; every file in the fold
  assert.deepEqual(all(lists[0], "li").map((li) => textOf(all(li, "b")[0])), ["6529-Validator-0.1.1.dmg"]);
  // This computer's file, and the release's own list; the full list is on
  // the download page (language round 2: a wall of codes).
  assert.deepEqual(all(lists[1], "li").map((li) => textOf(all(li, "b")[0])), ["release.json"]);
  // language round 5: no check by macOS is claimed, so on a Mac the
  // fingerprint is how to know the download is 6529's
  assert.match(textOf(v.main), /Check the download \(needs Terminal\)/);
  assert.match(textOf(v.main), /To know the download is 6529's, compare the file's SHA-256 with the one below/);

  assert.match(textOf(v.main), /The release's list of files/);
  const dmg = FILES[2];
  const row = all(lists[0], "li")[0];
  // groups of eight, no break inside one, the whole hash once more in Copy
  const groups = all(all(row, "code.sha")[0], "span").map(textOf);
  assert.equal(groups.length, 8);
  assert.equal(groups.join(""), dmg.sha256);
  assert.equal(all(row, "wbr").length, 7);
  const copy = all(row, "button.copy")[0];
  assert.equal(copy.getAttribute("aria-label"), "Copy the SHA-256 of 6529-Validator-0.1.1.dmg");
  assert.match(textOf(row), /55\.\d MB|19\.0 MB|20\.0 MB/);
  // how to see one, in this system's words, folded (round 5: no terminal needed)
  assert.ok(all(v.main, "code.cmd").some((c) => c.getAttribute("data-cmd") === "shasum -a 256 ~/Downloads/6529-Validator-0.1.1.dmg"));
  // Windows and a Pi: their own file and command
  const win = S("available", { setup: { detected_mode: "home", reason: "", os: "windows", headless: false, configurable: [] } });
  const vw = P.update(win, actions());
  assert.equal(textOf(all(all(vw.main, "ul.files")[0], "b")[0]), "6529-Validator-0.1.1-x64.msi");
  assert.ok(all(vw.main, "code.cmd").some((c) => /^certutil -hashfile .*6529-Validator-0\.1\.1-x64\.msi SHA256$/.test(c.getAttribute("data-cmd"))));
  const pi = S("available", { setup: { detected_mode: "home", reason: "", os: "linux", device: "Raspberry Pi 5", headless: true, configurable: [] } });
  pi.status.name = "Raspberry Pi 5";
  pi.status.keys[0].key.label = "Raspberry Pi 5";
  assert.equal(textOf(all(all(P.update(pi, actions()).main, "ul.files")[0], "b")[0]), "6529-validator_0.1.1_arm64.deb");
});

test("urgent: rose, the reason in plain words, install as soon as you can", () => {
  const v = P.update(S("urgent"), actions());
  const t = words(v);
  assert.equal(textOf(all(v.main, "h1")[0]), "0.1.1 is an urgent update.");
  // language round 5: urgent says to install, and that it keeps signing
  assert.match(t, /Fixes a crash when Tor restarts while a vote is being sent\. Install it as soon as you can\./);
  assert.doesNotMatch(t, /can't pause/);
  assert.ok(all(v.main, "span.tag.urgent").length === 1);
  assert.ok(all(v.main, "div.card.urgent").length === 1, "the release card is rose");
  assert.ok(all(v.main, "a.btn-primary").some((a) => /Get 0\.1\.1/.test(textOf(a))));
});

test("unsafe: the running release named unsafe with the reason, the newer one, and that it keeps signing", () => {
  const v = P.update(S("unsafe"), actions());
  const t = words(v);
  assert.equal(textOf(all(v.main, "h1")[0]), "0.1.0-rc.5 is listed as unsafe.");
  // what to do, said plainly (language round 3: a holder can't judge the reason)
  // language round 4: one instruction, why pausing is safe, the button here
  // language round 5: what to do and why it is safe, in the order a holder acts
  // language round 6: the step first, then why, beside the button
  assert.match(t, /0\.1\.0-rc\.5 is listed as unsafe\. Press Pause signing now, then install 0\.1\.1\. A paused day is never a fault\. Pause signing Why it's unsafe It can send a vote for the wrong day after a restart near midnight UTC\. Nothing installs or pauses by itself\./);
  // one primary button: Pause
  assert.equal(all(v.main, "a.btn-primary").length, 0);
  assert.ok(all(v.main, "button").some((b) => textOf(b) === "Pause signing"), "the button where the page asks for it");
  assert.doesNotMatch(t, /the reason above/);
  assert.equal(textOf(all(v.main, "span.tag.urgent")[0]), "Unsafe");
  // nothing newer yet: where the fix will be
  const none = P.update(S("unsafe", { u: { state: "URGENT", newer: false, latest: "0.1.0-rc.5", severity: null } }), actions());
  assert.match(words(none), /Press Pause signing now\. Check 6529\.io\/validator for a fixed release, and install it once it's out\./);
  assert.ok(all(none.main, "button").some((b) => textOf(b) === "Pause signing"));
  assert.equal(all(none.main, "a.btn-primary").length, 0, "no download of a release that isn't out");
});

test("current: you're on the latest release, checked when, the list's deadline when it has one, never the horizon", () => {
  const v = P.update(S("current"), actions());
  const t = words(v);
  assert.equal(textOf(all(v.main, "h1")[0]), "You're on the newest release.");
  // language round 6: when it was checked is the side card's row
  // rc.25: no horizon date here
  assert.match(t, /You're on the newest release\. When a newer one is out, this page says so\./);
  assert.match(t, /Checked 4 minutes ago/);
  assert.match(t, /Newest release 0\.1\.0-rc\.5, this one/);
  assert.match(t, /Next check In 41 minutes/);
  assert.equal(all(v.main, "a.btn-primary").length, 0);
  assert.match(t, /You install every update yourself\. Nobody else, 6529 included, can change the program on your computer\./);
  // rc.25: no "Signs until" row and no "Why it signs until then"
  assert.doesNotMatch(t, /Signs until|signs until|Why it signs|15 Jan/);
  assert.doesNotMatch(t, /writes its blocks in a new way/);
  // language round 6: "strangers send me updates?"
  assert.match(t, /News of a release can reach this validator from other validators\. It trusts only lists that 6529 signed, so nobody else can fake one\./);
  // 10 days before the horizon, and 1: still no date (rc.25)
  for (const days of [10, 1]) {
    const near = S("current");
    near.status.now_unix = V.FORK_HORIZON - days * DAY;
    near.status.update.checked_unix = near.status.now_unix - 120;
    assert.match(words(P.update(near, actions())), /You're on the newest release\. When a newer one is out, this page says so\./);
    assert.doesNotMatch(words(P.update(near, actions())), /15 Jan/);
    assert.match(words(P.update(near, actions())), /Checked 2 minutes ago/);
  }
  // the list's own deadline, with its reason
  const early = S("current", { u: { deadline_unix: V.FORK_HORIZON - 5 * DAY, deadline_reason: "0.1.0-rc.5 signs late on the new boundary" } });
  early.status.now_unix = V.FORK_HORIZON - 8 * DAY;
  const te = words(P.update(early, actions()));
  assert.match(te, /The release list asks for a newer release before Sun 10 Jan\. 0\.1\.0-rc\.5 signs late on the new boundary\./);
  assert.equal(V.dueDay(early), V.FORK_DAY - 5);
});

test("failed: couldn't check for updates, the plain reason, quiet, and it keeps working", () => {
  const v = P.update(S("failed"), actions());
  const t = words(v);
  assert.equal(textOf(all(v.main, "h1")[0]), "Couldn't check for updates.");
  assert.match(t, /6529\.io didn't answer\. Nothing is wrong with this validator\. It keeps working and signing, and tries again within the hour\./);
  assert.match(t, /Release list None yet Last tried 6 minutes ago Next check In 41 minutes/);
  assert.doesNotMatch(t, /Checked \d/);
  assert.ok(all(v.main, "button").some((b) => textOf(b) === "Check now"));
  // never alarming: no rose anywhere, no strip
  assert.equal(all(v.main, ".urgent, .bad-card, .tag.urgent, .g.bad").length, 0);
  assert.equal(V.updateBanner(S("failed")), null);
  // a held list and a last check that didn't work: the list, and a quiet note
  const held = P.update(S("current", { u: { checked_unix: NOW - 9 * 3600, attempted_unix: NOW - 300, error: "the release list could not be reached (Tor is blocked on this network)" } }), actions());
  assert.match(words(held), /You're on the newest release\./);
  assert.match(words(held), /The last check didn't work because the release list could not be reached \(Tor is blocked on this network\)\. This page shows the list it held from before\./);
  // never checked yet, no error
  const fresh = P.update(S("failed", { u: { attempted_unix: null, error: null } }), actions());
  assert.match(words(fresh), /Not checked yet\. This validator asks 6529\.io for the signed list of releases soon after it starts, then once an hour\./);
});

test("off: the check of 6529.io is off, other validators still pass lists on, a link to Settings", () => {
  const v = P.update(S("off"), actions());
  const t = words(v);
  assert.equal(textOf(all(v.main, "h1")[0]), "You're on the newest release.");
  // language round 4: what reached it, and that 6529's signature was checked
  // language round 6: "update news from a stranger's computer"
  assert.match(t, /6529's newest release list came 5 hours ago, passed on by another validator\. 6529's signature on it checks out\./);
  assert.match(t, /The check of 6529\.io is off\. Other validators still pass new release lists on, so this page still hears of a new release\./);
  const link = all(v.main, "a").find((a) => /Turn it on in Settings/.test(textOf(a)));
  assert.equal(link.getAttribute("href"), "/settings#update-check");
  // language round 5: "a stranger's list, how do I know it's genuine?"
  assert.match(t, /Release list From another validator, with 6529's signature checked Next check Off/);
  assert.match(t, /Check now asks 6529\.io once\./);
  // said first, above the rest
  assert.ok(t.indexOf("The check of 6529.io is off.") < t.indexOf("You install every update yourself"));
  // off and nothing passed on yet
  const none = P.update(S("failed", { u: { check: false, error: null, attempted_unix: null, next_check_unix: null } }), actions());
  assert.match(words(none), /Not checked yet\. The check of 6529\.io is off, so this validator waits for another validator to pass a release list on\./);
});

test("a build without the check (update null) keeps today's page, and no strip, notice or switch", () => {
  const s = S(null);
  const t = words(P.update(s, actions()));
  assert.match(t, /No update yet\./);
  // rc.25: no horizon date
  assert.match(t, /6529 publishes the next release on 6529\.io\/validator\. Install it once it's out\./);
  assert.doesNotMatch(t, /15 Jan|Signs until|reminds you/);
  assert.equal(V.updateBanner(s), null);
  assert.equal(V.updateAvailable(s), false);
  assert.equal(V.urgentUpdate(s), false);
  const set = P.settings(s, actions(), "");
  assert.equal(all(set.main, "#update-check").length, 0);
  assert.match(words(set), /Updates Only when you install them/);
  assert.ok(V.machineLines(s).some((l) => l[2] === "Validator 0.1.0"));
});

test("Check now asks the node and says what it found", async () => {
  const s = S("current");
  const A = actions();
  const found = upd("available", { checked_unix: NOW });
  A.control = async (c) => { A.calls.push(["control", c]); return { reply: "update", update: found }; };
  const v = P.update(s, A);
  const b = all(v.main, "button").find((x) => textOf(x) === "Check now");
  b.click();
  // busy while it asks
  assert.equal(s.updChecking, true);
  assert.match(words(P.update(s, A)), /Checking…/);
  assert.match(words(P.update(s, A)), /Through Tor it can take a minute or two\./);
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(A.calls[0], ["control", { command: "check_updates" }]);
  assert.equal(s.updChecking, false);
  assert.equal(s.status.update.latest, "0.1.1", "the answer shows at once");
  assert.deepEqual(A.calls[1], ["flash", "Checked just now. 0.1.1 is available."]);
  assert.match(words(P.update(s, A)), /0\.1\.1 is available\./);
});

// -------------------------------------------------------------- the red strip on every page
test("urgent or unsafe: one red strip with the version and the reason, Update as its button", () => {
  const u = V.updateBanner(S("urgent"));
  assert.ok(u.classList.contains("banner") && u.classList.contains("need"));
  assert.equal(u.getAttribute("role"), "alert");
  // language round 5: until then this release keeps working
  assert.equal(textOf(all(u, "span.long")[0]), "0.1.1 is an urgent update. Fixes a crash when Tor restarts while a vote is being sent. Install it as soon as you can. Meanwhile this release keeps signing.");
  assert.equal(textOf(all(u, "span.short")[0]), "0.1.1 is an urgent update.");
  const go = all(u, "a.btn")[0];
  assert.equal(textOf(go), "Update");
  assert.equal(go.getAttribute("href"), "/update");
  const x = V.updateBanner(S("unsafe"));
  // language rounds 5 and 6: the Pause button in the strip itself, primary,
  // and the step in one sentence; the cause and the cost are on Update
  assert.equal(textOf(all(x, "span.long")[0]), "0.1.0-rc.5 is listed as unsafe. Press Pause signing now, then install 0.1.1.");
  const pause = all(x, "button.btn")[0];
  assert.equal(textOf(pause), "Pause signing");
  assert.ok(pause.classList.contains("btn-primary"));
  assert.ok(all(x, "a.btn")[0].classList.contains("btn-ghost"), "one primary button");
  // On Today the action slot has the step and its buttons: the strip says
  // what and why only (14 Nov: the same sentence and button twice)
  const slot = V.updateBanner(S("urgent"), { noStep: true });
  assert.equal(textOf(all(slot, "span.long")[0]), "0.1.1 is an urgent update. Fixes a crash when Tor restarts while a vote is being sent.");
  assert.equal(all(slot, ".btn").length, 0);
  assert.equal(V.today(S("urgent"), actions()).top.updateInSlot, true, "Today's slot says the step");
  // available, current, failed: no strip
  for (const k of ["available", "current", "failed", "off"]) assert.equal(V.updateBanner(S(k)), null, k);
  // app.js draws it on every page but Update itself
  assert.match(APP, /if \(S\.status && S\.session\.mode === "node" && S\.path !== "\/update"\) \{\s*parts\.push\(updateBanner\(S, \{ noStep: !!\(view\.top && view\.top\.updateInSlot\) \}\), imageWarning\(S\)\);\s*\}/);
});

test("the red strip outranks the 11-day strip: Today draws one, and the pill needs you", () => {
  // 10 days before the list's deadline, an urgent update: Today's own strip steps aside
  const s = S("urgent", { u: { deadline_unix: V.FORK_HORIZON } });
  s.status.now_unix = V.FORK_HORIZON - 10 * DAY;
  assert.equal(V.deadline(s).show, true);
  const v = V.today(s, actions());
  assert.equal(v.banner, null, "the deadline strip isn't stacked under the red one");
  assert.equal(v.top.status, "need");
  // without the urgent update, the deadline strip as before, naming the newer release
  const a = S("available", { u: { deadline_unix: V.FORK_HORIZON } });
  a.status.now_unix = V.FORK_HORIZON - 10 * DAY;
  const va = V.today(a, actions());
  // language round 4: the day named
  assert.match(textOf(va.banner), /Install 0\.1\.1 before Fri 15 Jan\./);
  assert.doesNotMatch(textOf(va.banner), /signs until/);
  // rc.25: the horizon alone, 10 days away, is no strip
  const h = S("available");
  h.status.now_unix = V.FORK_HORIZON - 10 * DAY;
  assert.equal(V.today(h, actions()).banner, null);
  assert.equal(V.deadlineNeeds(h), false);
  // a newer release listed: it needs the holder, as the top bar counts it
  // and the node's UPDATE_DEADLINE says (AL2, needs_you), though the strip
  // turns red only in the last 3 days (review, slice 2b)
  assert.equal(va.top.status, "need");
  assert.equal(V.deadlineNeeds(a), true);
  // the nav dot doesn't count the deadline under the red strip
  // language round 5: the deadline needs the holder once a newer release is listed
  assert.match(APP, /deadlineNeeds\(S\) && !urgentUpdate\(S\)/);
});

// -------------------------------------------------------------- the top bar's notice
test("a newer release: a blue dot on Settings, the words where the bar has room, never on Update itself", () => {
  assert.equal(V.updateAvailable(S("available")), true);
  for (const k of ["urgent", "unsafe", "current", "failed", "off"]) assert.equal(V.updateAvailable(S(k)), false, k);
  // the bar keeps its places (B60): nothing joins its right end
  assert.match(APP, /h\("div\.topend", clock, pill, machinePill\(O, "", st \? status : null\), picker, h\("div\.menuwrap", menuBtn, panel\)\)/);
  assert.match(APP, /const upd = st && updateAvailable\(S\) && S\.path !== "\/update" \? st\.update\.latest : null;/);
  // language round 4: the pill says it on Update too
  assert.match(APP, /const updPill = st && updateAvailable\(S\) \? st\.update\.latest : null;/);
  // the dot on Settings, in the tabs and the menu (one tab builder), and in a phone's tab bar
  assert.match(APP, /t\.key === "settings" && upd \? updDot\(upd\) : null\);/);
  assert.match(APP, /function tabbar\(on\) \{[\s\S]*?dot: upd \? \(\) => updDot\(upd\) : null/);
  // language round 4: no brackets in the phone's menu
  assert.match(APP, /h\("span\.updot", \{ title: tr`\$\{v\} is available` \}, h\("span\.vh", " · ", tr`\$\{v\} is available`\)\)/);
  // the words, to Update: in the bar's middle and in the menu
  assert.match(APP, /T\.crumb \? h\("span\.crumb", T\.crumb\) : null, upd \? updateNotice\(upd\) : null\]/);
  assert.match(APP, /h\("a\.updnote", \{ href: "\/update", "data-nav": "" \}, icon\("down", ""\), h\("span", tr`\$\{v\} is available`\)\)/);
  assert.match(APP, /upd && !off \? h\("a\.updmenu", \{ href: "\/update", "data-nav": "" \}, icon\("down", ""\), tr`\$\{upd\} is available`\) : null/);
  // shown only where the tabs give way to the menu (the bar's measure,
  // app.js fitBar), and not on a phone
  assert.match(CSS, /\.updnote \{ display: none;/);
  assert.match(CSS, /@media \(min-width: 761px\) \{\n  \.topbar\.fold \.topmid \.updnote \{ display: inline-flex; \}/);
  // Today's machine card says it too, in blue, a link to Update; never rose
  const line = V.machineLines(S("available")).at(-1);
  assert.deepEqual(line, ["you", "down", "Validator 0.1.0-rc.5 · 0.1.1 is available", "/update"]);
  assert.deepEqual(V.machineLines(S("unsafe")).at(-1), ["bad", "down", "Validator 0.1.0-rc.5, listed as unsafe", "/update"]);
  assert.deepEqual(V.machineLines(S("current")).at(-1), ["calm", "down", "Validator 0.1.0-rc.5"]);
  // lean (docs/ui-words.md): the machine card, where Today shows it
  const card = V.macCard(S("available"), V.machine(S("available")));
  const link = all(card, "a").find((a) => textOf(a) === "Validator 0.1.0-rc.5 · 0.1.1 is available");
  assert.equal(link.getAttribute("href"), "/update");
  // and where Today starts, linked to Update (language round 3: the only
  // sign on a wide screen was a dot by Settings)
  const top = all(all(V.today(S("available"), actions()).main, "p.todayupd")[0], "a")[0];
  assert.equal(textOf(top), "0.1.1 is available. See what's new");
  assert.equal(top.getAttribute("href"), "/update");
});

// -------------------------------------------------------------- Settings: Check for new releases
test("Settings: the switch reads the node's check, writes update_check, in effect at once", async () => {
  const setup = { detected_mode: "home", reason: "", os: "macos", device: "Mac mini", headless: false, configurable: ["update_check"], settings: {} };
  const s = S("current", { setup });
  const A = actions();
  const v = P.settings(s, A, "");
  const row = all(v.main, "#update-check")[0];
  // language round 6: the fixed sentence in the row, the rest behind its How?
  assert.match(textOf(row), /^Check for new releases Asks 6529\.io for 6529's signed list of releases once an hour, through Tor at home\.$/);
  // rc.18: no How? in the row; "What the update check sends" is
  // the card's one link, at its foot
  assert.equal(all(row, "details").length, 0);
  const about = all(v.main, "#about")[0];
  assert.equal(textOf(about.children.at(-1)), "What the update check sends");
  const sw = all(row, "button[role=switch]")[0];
  assert.equal(sw.getAttribute("aria-checked"), "true");
  assert.equal(sw.getAttribute("aria-disabled"), null);
  // no restart words: it is in effect at once
  assert.doesNotMatch(textOf(row), /restart/i);
  sw.click();
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(A.calls[0], ["control", { command: "configure", update_check: false }]);
  assert.equal(s.updCheckPending, null);
  // off: the switch shows it
  const off = S("off", { setup });
  assert.equal(all(all(P.settings(off, A, "").main, "#update-check")[0], "button[role=switch]")[0].getAttribute("aria-checked"), "false");
  // a node that can't write it: read-only
  const ro = S("current");
  assert.equal(all(all(P.settings(ro, A, "").main, "#update-check")[0], "button[role=switch]")[0].getAttribute("aria-disabled"), "true");
  // About names the newest release, and the running one by the list's name
  const t = words(P.settings(S("available", { setup }), A, ""));
  assert.match(t, /Newest release 0\.1\.1 is available/);
  // language round 5: facts in the row, the disclaimer once on This computer
  // rc.25: no "Signs until" row
  assert.match(t, /Version Test version 0\.1\.0-rc\.5 Updates /);
  assert.doesNotMatch(t, /Signs until/);
  // language round 6: what rc.5 means is said on Updates, not here
  assert.doesNotMatch(t, /rc\.5 means/);
  assert.doesNotMatch(t, /Everyone who runs it now/);
  // when it was checked is Update's to say (language round 3)
  assert.match(words(v), /Newest release This one /);
  // a data center with Tor off: the same words, "at home" true of it
  const rack = S("current", { setup });
  rack.status.mode = "rack";
  rack.status.tor.enabled = false;
  assert.match(textOf(all(P.settings(rack, A, "").main, "#update-check")[0]), /once an hour, through Tor at home\./);
});

// -------------------------------------------------------------- History: the alerts, and the deadline once
test("the node's deadline alert replaces the page's own deadline line: one line, not two", () => {
  // The release list's deadline for this version (rc.25: the
  // horizon's line is another alert, horizon25.test.mjs).
  const due = { deadline_unix: V.FORK_HORIZON, deadline_reason: "0.1.0-rc.5 signs late on the new boundary" };
  const msg = "6529 publishes the next release before Fri 15 Jan 2027. 0.1.0-rc.5 signs late on the new boundary. Install it once it's on 6529.io/validator.";
  // nothing newer listed: the node raises it at AL4, a note (updates.rs)
  const s = S("current", { alerts: [alert("UPDATE_DEADLINE", "AL4", msg)], u: due });
  s.status.now_unix = V.FORK_HORIZON - 10 * DAY;
  const t = words(P.history(s, actions()));
  // in the strip's words, from the node's view
  // language round 5: before a newer release is listed, nothing "needs you"
  assert.match(t, /Before Fri 15 Jan Install a newer release before Fri 15 Jan\. 0\.1\.0-rc\.5 signs late on the new boundary\./);
  assert.doesNotMatch(t, /\d needs? you/);
  assert.doesNotMatch(t, /signs until/);
  const v = P.history(s, actions());

  assert.equal(all(v.main, "b").filter((b) => textOf(b) === "Install a newer release before Fri 15 Jan.").length, 1, "its first sentence bold");
  // past the day: the node's own words, its first clause bold
  const late = S("current", { alerts: [alert("UPDATE_DEADLINE", "AL4", "Install the next release now: 0.1.0-rc.5 signs late on the new boundary. It's on 6529.io/validator.")], u: due });
  late.status.now_unix = V.FORK_HORIZON + 3600;
  assert.ok(all(P.history(late, actions()).main, "b").some((b) => textOf(b) === "Install the next release now:"));
  // nothing to do yet: the row is a link to Update, with no button
  assert.equal(all(v.main, "a.btn").filter((a) => textOf(a) === "What to do").length, 0);
  assert.ok(all(v.main, "a.evrow").some((a) => a.getAttribute("href") === "/update"));
  // with a newer release listed it needs the holder
  const nmsg = "Install 0.1.1 from 6529.io/validator before Fri 15 Jan 2027. 0.1.0-rc.5 signs late on the new boundary.";
  const nw = S("available", { alerts: [alert("UPDATE_DEADLINE", "AL2", nmsg)], u: due });
  nw.status.now_unix = V.FORK_HORIZON - 10 * DAY;
  const tn = words(P.history(nw, actions()));
  assert.match(tn, /Before Fri 15 Jan Install a newer release before Fri 15 Jan\. 0\.1\.0-rc\.5 signs late on the new boundary\./);
  assert.match(tn, /1 needs you/);
  // the same from /alerts (S.alerts) as from the status: still one
  const s2 = S("current", { alerts: [alert("UPDATE_DEADLINE", "AL4", msg)], listAlerts: [alert("UPDATE_DEADLINE", "AL4", msg)], u: due });
  s2.status.now_unix = V.FORK_HORIZON - 10 * DAY;
  assert.equal((words(P.history(s2, actions())).match(/signs late on the new boundary/g) || []).length, 1);
  // an older node with no release check: no deadline, and no horizon line
  const old = S(null);
  old.status.now_unix = V.FORK_HORIZON - 10 * DAY;
  assert.doesNotMatch(words(P.history(old, actions())), /15 Jan|signs until|Install the next release/);

});

test("the four update alerts read as words, with the way to Update", () => {
  const urgentMsg = "0.1.1 is an urgent update: Fixes a crash when Tor restarts while a vote is being sent.. This validator runs 0.1.0-rc.5. Install 0.1.1 from 6529.io/validator as soon as you can; nothing installs by itself.";
  const unsafeMsg = "6529 lists 0.1.0-rc.5, the release this validator runs, as unsafe: It can send a vote for the wrong day after a restart near midnight UTC. Install 0.1.1 from 6529.io/validator as soon as you can.";
  const s = S("unsafe", { alerts: [alert("UNSAFE_RELEASE", "AL1", unsafeMsg), alert("UPDATE_URGENT", "AL1", urgentMsg)] });
  const v = P.history(s, actions());
  const t = words(v);
  // one thing to do: the unsafe line names the release that replaces it,
  // and the urgent alert for that same release isn't a second line
  // language round 4: one instruction, as Update says it
  // language round 5: the row pauses signing itself, in the strip's words
  // language round 6: the step first, then why
  assert.match(t, /0\.1\.0-rc\.5 is listed as unsafe\. Press Pause signing now, then install 0\.1\.1\. It can send a vote for the wrong day after a restart near midnight UTC\. Nothing installs or pauses by itself\./);
  assert.ok(all(v.main, "button").some((b) => textOf(b) === "Pause signing"), "the row's own Pause button");

  assert.doesNotMatch(t, /0\.1\.1 is an urgent update/);
  assert.match(t, /1 alert\. 1 needs you\./);
  assert.equal(all(v.main, "a.btn").filter((a) => textOf(a) === "Update" && a.getAttribute("href") === "/update").length, 1);
  // urgent alone: its own line, with Update
  const ur = P.history(S("urgent", { alerts: [alert("UPDATE_URGENT", "AL1", urgentMsg)] }), actions());
  assert.match(words(ur), /0\.1\.1 is an urgent update\. Fixes a crash when Tor restarts while a vote is being sent\. Install it as soon as you can\./);
  assert.equal(all(ur.main, "a.btn").filter((a) => textOf(a) === "Update").length, 1);
  // a newer release is a quiet row, a link to Update, no action button
  const availMsg = "Validator 0.1.1 is available. This one is 0.1.0-rc.5. Download it from 6529.io/validator and install it when it suits you; it keeps your key, your authorization and your history.";
  const a = P.history(S("available", { alerts: [alert("UPDATE_AVAILABLE", "AL4", availMsg)] }), actions());
  assert.match(words(a), /0\.1\.1 is available\. Install it when it suits you\. Until then 0\.1\.0-rc\.5 keeps signing\./);
  assert.match(words(a), /^History.*What your validator did each day\./, "a note, never 'things to know'");
  const row = all(a.main, "a.evrow").find((x) => /0\.1\.1 is available/.test(textOf(x)));
  assert.equal(row.getAttribute("href"), "/update");
  // without the node's view: its own message, never "no words for"
  assert.equal(P.alertText(alert("UPDATE_AVAILABLE", "AL4", availMsg)), `**Validator 0.1.1 is available.** This one is 0.1.0-rc.5. Download it from 6529.io/validator and install it when it suits you; it keeps your key, your authorization and your history.`);
  for (const c of ["UPDATE_AVAILABLE", "UPDATE_URGENT", "UNSAFE_RELEASE", "UPDATE_DEADLINE"]) assert.doesNotMatch(P.alertText(alert(c, "AL1", "x y")), /no words for/);
  // the red strip says urgent and unsafe: no nav dot for them
  assert.equal(P.needsYou([alert("UNSAFE_RELEASE", "AL1", unsafeMsg), alert("UPDATE_URGENT", "AL1", urgentMsg)]), 0);
});

// -------------------------------------------------------------- words
test("the list's words become the page's sentences; times say how long ago", () => {
  assert.equal(V.sentence("it fixes a crash when Tor restarts"), "It fixes a crash when Tor restarts.");
  assert.equal(V.sentence("Fixes a crash."), "Fixes a crash.");
  assert.equal(V.sentence(""), "");
  assert.equal(V.downloadPage({ download_url: "https://6529.io/validator/" }), "6529.io/validator");
  assert.equal(L.ago(NOW - 30, NOW), "just now");
  assert.equal(L.ago(NOW - 61, NOW), "a minute ago");
  assert.equal(L.ago(NOW - 252, NOW), "4 minutes ago");
  assert.equal(L.ago(NOW - 3700, NOW), "an hour ago");
  assert.equal(L.ago(NOW - 5 * 3600, NOW), "5 hours ago");
  assert.match(L.ago(NOW - 2 * DAY, NOW), /^on \w{3} \d{1,2} \w{3}, \d\d:\d\d (here|UTC)$/);
  // no filler, no exclamation marks, in any state's words
  for (const k of ["available", "urgent", "unsafe", "current", "failed", "off"]) {
    const t = words(P.update(S(k), actions()));
    assert.doesNotMatch(t, /!|seamless|robust|leverage|unlock|empower|elevate|delve|effortless|journey/i, k);
  }
  // a test network: no horizon in the aside
  assert.doesNotMatch(words(P.update(S("current", { devnet: true }), actions())), /Reads Ethereum until/);
});

// LB10: after the release's last day of reading Ethereum, nothing says
// "before" or "until" that day. rc.25: no strip or line of the
// page's own; the node's alert, with a newer release listed, says it in the
// past tense (horizon25.test.mjs).
test("after the update date: no strip or line of the page's own, and nothing needs you without the node's alert", () => {
  const s = S("available", { horizon: NOW - 2 * DAY });
  const v = V.today(s, actions());
  assert.equal(v.banner, null);
  const lines = V.machineLines(s).map((x) => x[2]).join(" | ");
  assert.doesNotMatch(lines, /signs until|after that day|Since|can't read/, lines);
  // past it this release makes no daily signatures: the newer release's
  // words say so
  assert.equal(V.signsNoMore(s), true);
  // none out yet: no step to take, nothing about the date
  const none = S("current", { horizon: NOW - 2 * DAY });
  const vn = V.today(none, actions());
  const ln = V.machineLines(none).map((x) => x[2]).join(" | ");
  assert.doesNotMatch(ln, /Install|Since|can't read/, ln);
  assert.equal(vn.banner, null);
  assert.notEqual(vn.top.status, "need");
  assert.equal(V.deadlineNeeds(none), false);
});

test("a list deadline that passed says now, never before a past day", () => {
  const s = S("available", { u: { deadline_unix: NOW - DAY, deadline_reason: "It fixes a crash when Tor restarts." } });
  const v = V.today(s, actions());
  const strip = textOf(v.banner);
  assert.match(strip, /Install 0\.1\.1 now\./, strip);
  assert.doesNotMatch(strip, /before/, strip);
  const lines = V.machineLines(s).map((x) => x[2]).join(" | ");
  assert.doesNotMatch(lines, /before/, lines);
  // Today's action slot when the day leaves it to the step: now
  assert.equal(textOf(all(V.dueAct(s), "p")[0]), "Install 0.1.1 now.");
  // with nothing newer listed (the deadline's own line, not "is available")
  const c = S("current", { u: { deadline_unix: NOW - DAY, deadline_reason: "It fixes a crash when Tor restarts." } });
  const lc = V.machineLines(c).map((x) => x[2]).join(" | ");
  assert.match(lc, /Install the next release now/, lc);
  // the strip on a phone too: never "Signs until" a day already gone
  const short = (x) => textOf(all(V.today(x, actions()).banner, "span.short")[0]);
  assert.equal(short(c), "Install the next release now.");
  const soon = S("current", { u: { deadline_unix: NOW + 5 * DAY, deadline_reason: "It fixes a crash when Tor restarts." } });
  assert.match(short(soon), /^Install the next release before [A-Z][a-z]{2} \d+ [A-Z][a-z]{2}\.$/);
  // History's row is dated since the day, never before it
  const h = words(P.history(s, actions()));
  assert.doesNotMatch(h, /Before [A-Z][a-z]{2} \d+ [A-Z][a-z]{2}/, h.slice(0, 400));
});
