// Language round 5, the merge: where two parts changed the same words, the
// one they now agree on, and what one part asked of another's files,
// each held by a test (setup, Today, the pages and the node).
//
//   node --test crates/node-ui/tools/merge8.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf } from "./dom.mjs";
import { ACCOUNT, rec, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const ASSETS = join(HERE, "..", "assets");
const src = (f) => readFileSync(join(ASSETS, f), "utf8");
const rust = (f) => readFileSync(join(HERE, "..", "..", f), "utf8");
const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;

test("one address for plain bridges, on Welcome, Today and Settings", () => {
  assert.equal(L.BRIDGES_AT, "bridges.torproject.org/bridges?transport=vanilla");
  // merge, language round 6: Welcome and Today show lib.js bridgesHow,
  // Settings its own row
  assert.match(src("lib.js"), /qrCode\(BRIDGES_AT, 4, BRIDGES_SHOWN\)/);
  // rc.7: Welcome shows Today's card of what to do (views.js torOptions)
  assert.match(src("views.js"), /bridgesHow\(\)/);
  assert.match(src("setup.js"), /torOptions\(S, A, O, w\)/);
  assert.match(src("pages.js"), /BRIDGES_AT/);
  for (const f of ["setup.js", "views.js", "pages.js"]) {
    assert.doesNotMatch(src(f), /transport=vanilla|BRIDGES_PAGE|BRIDGES_ADDRESS/, f);
  }
  // an address to copy, never "this link": it isn't one (assets.rs)
  assert.doesNotMatch(src("setup.js"), /open this link/);
});

test("Network and Today say a few accounts and the limit in one set of words", () => {
  assert.match(src("network.js"), /const FEW = V\.FEW_DECIDE;/);
  assert.match(src("network.js"), /const CAP_LATER = V\.CAP_STARTS;/);
  assert.doesNotMatch(src("network.js"), /the two the network holds/);
});

test("the unsafe release: the strip and History's row give one instruction", () => {
  const u = { state: "UNSAFE", current: "0.1.0-rc.5", latest: "0.1.1", newer: true, unsafe_reason: "It can sign the wrong day.", download_url: "https://6529.io/validator" };
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] });
  st.update = u;
  const t = P.alertText({ code: "UNSAFE_RELEASE", message: "6529 lists 0.1.0-rc.5 as unsafe" }, state(st));
  // language round 6: the step first, then why
  assert.match(t, /^\*\*0\.1\.0-rc\.5 is listed as unsafe\.\*\* Press Pause signing now, then install 0\.1\.1\. It can sign the wrong day\. Nothing installs or pauses by itself\.$/);
  st.signing_paused = true;
  assert.match(P.alertText({ code: "UNSAFE_RELEASE", message: "6529 lists 0.1.0-rc.5 as unsafe" }, state(st)), /^\*\*0\.1\.0-rc\.5 is listed as unsafe\.\*\* Signing is paused\. Next, install 0\.1\.1\. It can sign the wrong day\.$/);
});

test("a week without a signature and the days that stay, said once for every page", () => {
  // Language round 6: which day the account counts again, and the
  // validator never changes the TDH; one sentence for Today and every page
  // (merge, language round 6: both pages wrote the same words)
  assert.equal(P.WEEK_OFF, V.WEEK_WORDS);
  assert.match(V.WEEK_WORDS, /^If no key of yours signs for 7 days in a row, your identity stops counting toward agreement\. It counts again from the day it next signs\. The validator never changes your TDH\.$/);
  // the days that stay, public, with no six years (Leave), in Today's words
  assert.match(src("pages.js"), /const recordStays = certsStay;/);
  assert.equal(V.certsStay(1, "it"), "The one day it signed stays in the network's public record.");
});

test("Today and the peak check the history in the same words", () => {
  // language round 6: all five read the history check two or three times on
  // the peak; it is Today's steps' How?, and the peak doesn't say it
  assert.doesNotMatch(src("setup.js"), /CHECKPOINT_WORDS|into each release and into its release list/);
  assert.match(src("views.js"), /downloads the network's history from other validators\. \$\{CHECKPOINT_WORDS\} Then/);
});

test("a new computer: the key step, How keys work and the archived key guide name the choice the Authorize step shows", () => {
  // Language round 6: the choice by the label the Authorize step shows
  // (grant.js keepChoice; "keep the old key" and "keep only the new one"
  // read as two orders), the same on the key step, How keys work and
  // the archived key guide (merge, language round 6)
  const words = "Its Authorize step asks about your old key. Choose “Keep only this computer's key”.";
  assert.ok(U.keepFolder({ os: "mac" }).join(" ").includes(words));
  assert.deepEqual(U.freshWords({ os: "mac" }), ["On a new computer, install the validator fresh.", words]);
  assert.ok(src("pages.js").includes(words));
  assert.ok(rust(join("node-ui", "tests", "fixtures", "help", "keys.md")).replace(/\s+/g, " ").includes(words));
  assert.match(src("grant.js"), /"Keep only this computer's key"/);
  for (const f of ["pages.js", "views.js", "setup.js"]) assert.doesNotMatch(src(f), /Choose replace/, f);
  assert.equal(V.copyTraps, undefined, "the old words, which no page showed any more");
});

test("the certificate's commands name the day by its date, as validator cert export does", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] }));
  const c = V.certCommands(S, T);
  const date = L.isoDate(T);
  assert.equal(date, "2026-11-14");
  assert.equal(c.exportCmd, `validator cert export ${date}`);
  assert.equal(c.verify, `validator verify cert certificate-${date}.ce --roster roster-${date}.ce --grants grants-${date}.ce`);
  // the CLI's own names (verify.rs export_files)
  assert.match(rust(join("validator", "src", "verify.rs")), /format!\("certificate-\{date\}\.ce"\)/);
  assert.match(rust(join("validator", "src", "verify.rs")), /format!\("roster-\{date\}\.ce"\)/);
  assert.match(rust(join("validator", "src", "verify.rs")), /format!\("grants-\{date\}\.ce"\)/);
});

test("the footer: setup says where the one signature is, the CLI's sign page says it asks for it", () => {
  assert.match(src("app.js"), /f\.grant \? tr\("This page asks your wallet to sign one message\."\) : tr\("In setup, your wallet signs one message, on the Authorize step\."\)/);
  assert.match(src("grant.js"), /foot: own \? undefined : \{ setup: true, grant: true \}/);
});

test("the peak's bar says Authorized with the bar's own pill", () => {
  assert.match(src("setup.js"), /top: \{ plain: true, status: "authorized" \}/);
  assert.match(src("app.js"), /authorized: \["ok", "checkc", "Authorized"\]/);
});

test("DB-IP is credited once on Settings, in About, with the licence by name", () => {
  assert.match(src("pages.js"), /ipCredit\("p\.cap\.mt8", \{ about: true \}\)/);
  assert.match(textOf(U.ipCredit("p")), /^Country list by ?DB-IP\.com ?, under CC BY 4\.0\.$/);
});

test("the fake node signs a lone key as 10,000 and says the node's own update words", () => {
  const fake = rust(join("node-ui", "src", "fake.rs"));
  assert.match(fake, /vec!\[\(if self\.second\(\) \{ OTHER_KEY \} else \{ KEY \}\.into\(\), 10_000\)\]/);
  assert.match(fake, /node_api::updates::desired\(v, horizon, self\.s\(\)\.now\(\)\)/);
  assert.doesNotMatch(fake, /fn day_words/);
});

test("OWN_VOTE: the outbox still sends the signature, so the page never says it wasn't sent", () => {
  assert.doesNotMatch(P.alertText({ code: "OWN_VOTE" }), /wasn't sent/);
  assert.match(rust(join("node", "src", "driver.rs")), /The vote stays in own_votes and goes out/);
});

test("validator bootstrap's help says what Settings › Peers says", () => {
  const cli = rust(join("validator", "src", "cli.rs")).replace(/\\\r?\n\s*/g, "");
  for (const w of ["It needs no change to your router, and this computer's internet address stays hidden.", "Others will be able to recognise this computer's validator across restarts, but not where it is.", "If you have a spare computer, run this there, without a key.", "Turn it on only on a computer that stays on most of the time."]) {
    assert.ok(cli.includes(w), w);
    assert.ok(rust(join("node-ui", "src", "peers.rs")).replace(/\\\r?\n\s*/g, "").includes(w), w);
  }
  assert.doesNotMatch(cli, /a second computer without a key \(a Watcher\)/);
});
